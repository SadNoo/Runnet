// Package main is a C-callable wrapper around tailscale.com/tsnet: one
// userspace Tailscale node per process. Built with -buildmode=c-archive and
// linked into the Rust core by crates/runnet-tailscale/build.rs.
//
// Connections are handed to Rust as one end of a Unix socket pair; a
// goroutine copies between the other end and the tailnet connection.
package main

/*
#include <stdlib.h>
typedef void (*runnet_ts_log_fn)(int level, const char *msg);
static runnet_ts_log_fn runnet_ts_logger;
static void runnet_ts_set_logger_impl(runnet_ts_log_fn f) { runnet_ts_logger = f; }
static void runnet_ts_emit(int level, const char *msg) { if (runnet_ts_logger) runnet_ts_logger(level, msg); }
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

func main() {}

// Config is what Rust passes to runnet_ts_start, as JSON.
type Config struct {
	Dir          string `json:"dir"`
	Hostname     string `json:"hostname"`
	AuthKey      string `json:"auth_key"`
	ControlURL   string `json:"control_url"`
	Ephemeral    bool   `json:"ephemeral"`
	AcceptRoutes bool   `json:"accept_routes"`
	// Exit node by Tailscale IP or host name; empty = none.
	ExitNode string `json:"exit_node"`
	// Verbose backend logs at debug level.
	Debug bool `json:"debug"`
}

var (
	mu        sync.Mutex
	srv       *tsnet.Server
	lc        *local.Client
	cfg       Config
	cancelBg  context.CancelFunc
	latencyMu sync.Mutex
	latency   = map[string]float64{} // Tailscale IP -> last ping in ms
)

const (
	levelDebug = 0
	levelInfo  = 1
	levelWarn  = 2
	levelError = 3
)

func logAt(level int, format string, args ...any) {
	msg := C.CString(strings.TrimRight(fmt.Sprintf(format, args...), "\n"))
	C.runnet_ts_emit(C.int(level), msg)
	C.free(unsafe.Pointer(msg))
}

func cstr(s string) *C.char {
	if s == "" {
		return nil
	}
	return C.CString(s)
}

func errStr(err error) *C.char {
	if err == nil {
		return nil
	}
	return C.CString(err.Error())
}

// goLog sends the standard library logger (used by some Tailscale packages)
// to the debug log instead of stderr.
type goLog struct{}

func (goLog) Write(p []byte) (int, error) {
	logAt(levelDebug, "tailscale: %s", p)
	return len(p), nil
}

//export runnet_ts_set_logger
func runnet_ts_set_logger(f C.runnet_ts_log_fn) { C.runnet_ts_set_logger_impl(f) }

//export runnet_ts_free
func runnet_ts_free(p *C.char) { C.free(unsafe.Pointer(p)) }

// runnet_ts_start brings the node up in the background. It does not wait
// for login: with a saved login or an auth key the node connects by
// itself; otherwise the status reports NeedsLogin and login() starts the
// browser flow. Returns an error message or NULL.
//
//export runnet_ts_start
func runnet_ts_start(cfgJSON *C.char) *C.char {
	var c Config
	if err := json.Unmarshal([]byte(C.GoString(cfgJSON)), &c); err != nil {
		return errStr(fmt.Errorf("tailscale config: %w", err))
	}
	if c.Dir == "" {
		return errStr(errors.New("tailscale: no state directory"))
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return errStr(fmt.Errorf("tailscale state directory: %w", err))
	}
	// Never upload logs to Tailscale (also compiled out with ts_omit_logtail).
	os.Setenv("TS_NO_LOGS_NO_SUPPORT", "true")
	log.SetFlags(0)
	log.SetOutput(goLog{})

	mu.Lock()
	defer mu.Unlock()
	stopLocked()
	s := &tsnet.Server{
		Dir:        c.Dir,
		Hostname:   c.Hostname,
		AuthKey:    c.AuthKey,
		ControlURL: c.ControlURL,
		Ephemeral:  c.Ephemeral,
		UserLogf:   func(f string, a ...any) { logAt(levelInfo, "tailscale: "+f, a...) },
	}
	if c.Debug {
		s.Logf = func(f string, a ...any) { logAt(levelDebug, "tailscale: "+f, a...) }
	}
	if err := s.Start(); err != nil {
		return errStr(fmt.Errorf("tailscale: %w", err))
	}
	l, err := s.LocalClient()
	if err != nil {
		s.Close()
		return errStr(fmt.Errorf("tailscale: %w", err))
	}
	srv, lc, cfg = s, l, c
	ctx, cancel := context.WithCancel(context.Background())
	cancelBg = cancel
	go applyPrefs(ctx, l, c)
	go pingLoop(ctx, l)
	return nil
}

// applyPrefs sets route and exit node preferences once the node is running
// (they need the network map to resolve names).
func applyPrefs(ctx context.Context, l *local.Client, c Config) {
	for {
		st, err := l.Status(ctx)
		if ctx.Err() != nil {
			return
		}
		if err == nil && st.BackendState == ipn.Running.String() {
			mp := &ipn.MaskedPrefs{RouteAllSet: true, ExitNodeIPSet: true, ExitNodeIDSet: true}
			mp.RouteAll = c.AcceptRoutes
			if c.ExitNode != "" {
				ip, ok := findPeer(st, c.ExitNode)
				if !ok {
					logAt(levelWarn, "tailscale: exit node %q is not in the tailnet", c.ExitNode)
				}
				mp.ExitNodeIP = ip
			}
			if _, err := l.EditPrefs(ctx, mp); err != nil {
				logAt(levelWarn, "tailscale: setting preferences: %v", err)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func findPeer(st *ipnstate.Status, name string) (netip.Addr, bool) {
	if ip, err := netip.ParseAddr(name); err == nil {
		return ip, true
	}
	for _, p := range st.Peer {
		if strings.EqualFold(p.HostName, name) || strings.EqualFold(strings.Split(p.DNSName, ".")[0], name) ||
			strings.EqualFold(strings.TrimSuffix(p.DNSName, "."), strings.TrimSuffix(name, ".")) {
			if len(p.TailscaleIPs) > 0 {
				return p.TailscaleIPs[0], true
			}
		}
	}
	return netip.Addr{}, false
}

// pingLoop measures latency to online peers every 30 s (disco pings: no
// traffic reaches the peers' IP stacks).
func pingLoop(ctx context.Context, l *local.Client) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	first := time.After(3 * time.Second)
	for {
		select {
		case <-ctx.Done():
			return
		case <-first:
		case <-tick.C:
		}
		st, err := l.Status(ctx)
		if err != nil || st.BackendState != ipn.Running.String() {
			continue
		}
		n := 0
		for _, p := range st.Peer {
			if !p.Online || len(p.TailscaleIPs) == 0 || n >= 32 {
				continue
			}
			n++
			ip := p.TailscaleIPs[0]
			go func() {
				pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				if r, err := l.Ping(pctx, ip, tailcfg.PingDisco); err == nil && r.Err == "" {
					latencyMu.Lock()
					latency[ip.String()] = r.LatencySeconds * 1000
					latencyMu.Unlock()
				}
			}()
		}
	}
}

func stopLocked() {
	if cancelBg != nil {
		cancelBg()
		cancelBg = nil
	}
	if srv != nil {
		srv.Close()
		srv, lc = nil, nil
	}
	latencyMu.Lock()
	latency = map[string]float64{}
	latencyMu.Unlock()
}

//export runnet_ts_stop
func runnet_ts_stop() {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()
}

func client() (*tsnet.Server, *local.Client, error) {
	mu.Lock()
	defer mu.Unlock()
	if srv == nil {
		return nil, nil, errors.New("tailscale is not running")
	}
	return srv, lc, nil
}

// Status as JSON for the Rust side and the control API.
type Status struct {
	State          string   `json:"state"` // NoState, NeedsLogin, NeedsMachineAuth, Stopped, Starting, Running
	AuthURL        string   `json:"auth_url,omitempty"`
	Self           *Peer    `json:"self,omitempty"`
	User           string   `json:"user,omitempty"`
	Tailnet        string   `json:"tailnet,omitempty"`
	MagicDNSSuffix string   `json:"magic_dns_suffix,omitempty"`
	MagicDNS       bool     `json:"magic_dns"`
	ExitNode       string   `json:"exit_node,omitempty"`
	Health         []string `json:"health,omitempty"`
	Peers          []Peer   `json:"peers"`
	// Subnet routes served by online peers (only used when accept-routes is on).
	Routes []string `json:"routes"`
}

type Peer struct {
	Name     string   `json:"name"`
	DNSName  string   `json:"dns_name"`
	OS       string   `json:"os"`
	IPs      []string `json:"ips"`
	Online   bool     `json:"online"`
	Direct   string   `json:"direct,omitempty"` // endpoint when connected directly
	Relay    string   `json:"relay,omitempty"`  // DERP region code
	Routes   []string `json:"routes,omitempty"`
	ExitNode bool     `json:"exit_node,omitempty"`
	CanExit  bool     `json:"exit_node_option,omitempty"`
	LastSeen string   `json:"last_seen,omitempty"` // RFC 3339, offline peers only
	Latency  *float64 `json:"latency_ms,omitempty"`
}

func peerOf(p *ipnstate.PeerStatus) Peer {
	out := Peer{
		Name:     p.HostName,
		DNSName:  strings.TrimSuffix(p.DNSName, "."),
		OS:       p.OS,
		Online:   p.Online,
		Direct:   p.CurAddr,
		Relay:    p.Relay,
		ExitNode: p.ExitNode,
		CanExit:  p.ExitNodeOption,
	}
	if label := strings.Split(out.DNSName, ".")[0]; label != "" {
		out.Name = label
	}
	for _, ip := range p.TailscaleIPs {
		out.IPs = append(out.IPs, ip.String())
	}
	if p.PrimaryRoutes != nil {
		for _, r := range p.PrimaryRoutes.All() {
			out.Routes = append(out.Routes, r.String())
		}
	}
	if !p.Online && !p.LastSeen.IsZero() {
		out.LastSeen = p.LastSeen.UTC().Format(time.RFC3339)
	}
	if len(out.IPs) > 0 {
		latencyMu.Lock()
		if ms, ok := latency[out.IPs[0]]; ok {
			out.Latency = &ms
		}
		latencyMu.Unlock()
	}
	return out
}

func status(ctx context.Context) (*Status, error) {
	_, l, err := client()
	if err != nil {
		return nil, err
	}
	st, err := l.Status(ctx)
	if err != nil {
		return nil, err
	}
	out := &Status{State: st.BackendState, AuthURL: st.AuthURL, Health: st.Health, Peers: []Peer{}, Routes: []string{}}
	if st.Self != nil && len(st.Self.TailscaleIPs) > 0 {
		self := peerOf(st.Self)
		out.Self = &self
		if u, ok := st.User[st.Self.UserID]; ok {
			out.User = u.LoginName
		}
	}
	if t := st.CurrentTailnet; t != nil {
		out.Tailnet, out.MagicDNSSuffix, out.MagicDNS = t.Name, t.MagicDNSSuffix, t.MagicDNSEnabled
	}
	for _, p := range st.Peer {
		peer := peerOf(p)
		if p.ExitNode {
			out.ExitNode = peer.Name
		}
		if p.Online {
			out.Routes = append(out.Routes, peer.Routes...)
		}
		out.Peers = append(out.Peers, peer)
	}
	sort.Slice(out.Peers, func(i, j int) bool {
		if out.Peers[i].Online != out.Peers[j].Online {
			return out.Peers[i].Online
		}
		return out.Peers[i].Name < out.Peers[j].Name
	})
	return out, nil
}

// runnet_ts_status returns the status as JSON, or {"error": "..."}.
// Free the result with runnet_ts_free.
//
//export runnet_ts_status
func runnet_ts_status() *C.char {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := status(ctx)
	var b []byte
	if err != nil {
		b, _ = json.Marshal(map[string]string{"error": err.Error()})
	} else {
		b, _ = json.Marshal(st)
	}
	return C.CString(string(b))
}

// runnet_ts_login starts interactive login; the status then carries the
// auth URL to open in a browser.
//
//export runnet_ts_login
func runnet_ts_login() *C.char {
	_, l, err := client()
	if err != nil {
		return errStr(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Logout clears WantRunning and the control URL. Restart the backend
	// with both restored (what `tailscale login` does), then ask for a URL.
	prefs, err := l.GetPrefs(ctx)
	if err != nil {
		return errStr(err)
	}
	prefs.WantRunning = true
	mu.Lock()
	if cfg.ControlURL != "" {
		prefs.ControlURL = cfg.ControlURL
	}
	mu.Unlock()
	if err := l.Start(ctx, ipn.Options{UpdatePrefs: prefs}); err != nil {
		return errStr(err)
	}
	return errStr(l.StartLoginInteractive(ctx))
}

// runnet_ts_logout signs out and forgets the saved login.
//
//export runnet_ts_logout
func runnet_ts_logout() *C.char {
	_, l, err := client()
	if err != nil {
		return errStr(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return errStr(l.Logout(ctx))
}

// runnet_ts_ping pings a Tailscale IP once and returns
// {"latency_ms", "direct", "relay"} or {"error"} as JSON.
//
//export runnet_ts_ping
func runnet_ts_ping(ipStr *C.char, timeoutMs C.int) *C.char {
	reply := func(v any) *C.char { b, _ := json.Marshal(v); return C.CString(string(b)) }
	_, l, err := client()
	if err != nil {
		return reply(map[string]string{"error": err.Error()})
	}
	ip, err := netip.ParseAddr(C.GoString(ipStr))
	if err != nil {
		return reply(map[string]string{"error": "not an IP address"})
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	r, err := l.Ping(ctx, ip, tailcfg.PingDisco)
	if err == nil && r.Err != "" {
		err = errors.New(r.Err)
	}
	if err != nil {
		return reply(map[string]string{"error": err.Error()})
	}
	ms := r.LatencySeconds * 1000
	latencyMu.Lock()
	latency[ip.String()] = ms
	latencyMu.Unlock()
	return reply(map[string]any{"latency_ms": ms, "direct": r.Endpoint, "relay": r.DERPRegionCode})
}

// runnet_ts_dial connects to addr ("host:port"; host may be a MagicDNS
// name) over the tailnet and returns a file descriptor for the Rust side:
// a stream socket for "tcp", a datagram socket for "udp" (one datagram per
// packet, to and from addr only). Returns -1 and sets *errOut on failure.
//
//export runnet_ts_dial
func runnet_ts_dial(network, addr *C.char, timeoutMs C.int, errOut **C.char) C.int {
	fail := func(err error) C.int { *errOut = errStr(err); return -1 }
	s, _, err := client()
	if err != nil {
		return fail(err)
	}
	nw := C.GoString(network)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	conn, err := s.Dial(ctx, nw, C.GoString(addr))
	if err != nil {
		return fail(err)
	}
	typ := syscall.SOCK_STREAM
	if nw == "udp" {
		typ = syscall.SOCK_DGRAM
	}
	fds, err := syscall.Socketpair(syscall.AF_UNIX, typ, 0)
	if err != nil {
		conn.Close()
		return fail(err)
	}
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])
	f := os.NewFile(uintptr(fds[1]), "tailscale-bridge")
	local, err := net.FileConn(f) // dups the descriptor
	f.Close()
	if err != nil {
		syscall.Close(fds[0])
		conn.Close()
		return fail(err)
	}
	if nw == "udp" {
		go pumpPackets(local, conn)
	} else {
		go pumpStream(local, conn)
	}
	return C.int(fds[0])
}

type closeWriter interface{ CloseWrite() error }

// pumpStream copies both ways, passing half-closes through.
func pumpStream(a, b net.Conn) {
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}

// pumpPackets copies datagrams both ways until either side fails or the
// flow is idle for 3 minutes.
func pumpPackets(a, b net.Conn) {
	const idle = 3 * time.Minute
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		buf := make([]byte, 65535)
		for {
			src.SetReadDeadline(time.Now().Add(idle))
			n, err := src.Read(buf)
			if err != nil {
				break
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				break
			}
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	a.Close()
	b.Close()
}
