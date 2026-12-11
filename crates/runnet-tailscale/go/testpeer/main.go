// Command testpeer is a tailnet device for the end-to-end test
// (scripts/tailscale-e2e.sh): it echoes TCP and UDP on port 7777 and
// answers HTTP on port 80. Not shipped.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"

	"tailscale.com/tsnet"
)

func main() {
	dir := flag.String("dir", "", "state directory")
	control := flag.String("control", "", "control URL")
	key := flag.String("authkey", "", "pre-auth key")
	name := flag.String("hostname", "echo", "device name")
	flag.Parse()
	os.Setenv("TS_NO_LOGS_NO_SUPPORT", "true")
	s := &tsnet.Server{Dir: *dir, ControlURL: *control, AuthKey: *key, Hostname: *name, UserLogf: log.Printf}
	defer s.Close()
	st, err := s.Up(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("READY %s\n", st.TailscaleIPs[0])

	tcp, err := s.Listen("tcp", ":7777")
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	udp, err := s.ListenPacket("udp", fmt.Sprintf("%s:7777", st.TailscaleIPs[0]))
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			udp.WriteTo(buf[:n], from)
		}
	}()
	web, err := s.Listen("tcp", ":80")
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello from %s via tailnet\n", *name)
	})))
	_ = net.IPv4zero
}
