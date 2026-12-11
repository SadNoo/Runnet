import AppKit
import Foundation
import NetworkExtension
import SystemExtensions

@MainActor
final class AppModel: NSObject, ObservableObject {
    @Published var status: NEVPNStatus = .invalid
    @Published var message: String?
    @Published var snapshot = ControlAPI.Snapshot()
    @Published var mode = "rule"
    @Published var modes = ["rule", "global", "direct"]
    @Published var mixedPort: Int?
    @Published var speed = (up: 0, down: 0)
    @Published var extensionReady = false
    /// Open connections plus ones closed in the last `keepClosed` seconds, newest first.
    @Published var recent: [RecentConnection] = []
    /// Last 100 warnings / errors from the core.
    @Published var alerts: [Alert] = []
    /// Delay test results in ms; 0 = failed. Falls back to the core's history.
    @Published var delays: [String: Int] = [:]
    /// Names being tested right now.
    @Published var testing: Set<String> = []
    /// Short confirmation shown in the footer ("Copied", ...).
    @Published var toast: String?
    /// Total rate (up + down) of the last `historyLength` seconds, oldest first.
    @Published var speedHistory: [Int] = []
    /// While true the connection list keeps its rows (new data is dropped).
    @Published var connectionsPaused = false
    /// Tailscale state; nil until the native Tailscale integration exists.
    @Published var tailnet: Tailnet?

    static let historyLength = 60

    struct RecentConnection: Identifiable, Hashable {
        var conn: ControlAPI.Connection
        var closedAt: Date?
        var id: String { conn.id }
    }

    struct Alert: Identifiable, Hashable {
        let id = UUID()
        let time: Date
        let level: String
        let text: String
    }

    static let keepClosed: TimeInterval = 45

    /// The built-in Tailscale node, from the control API (`GET /tailscale`).
    struct Tailnet {
        struct Peer: Identifiable, Hashable {
            var id: String { name }
            let name: String
            let ip: String
            /// "linux", "macos", "ios", "windows", "server" or "".
            let os: String
            let online: Bool
            /// DERP region when relayed; nil = direct.
            let relay: String?
            let latency: Int?
            /// Subnet routes, or "exit node".
            let note: String?
        }
        /// NoState, NeedsLogin, NeedsMachineAuth, Stopped, Starting, Running.
        var state = "Running"
        var authURL: String?
        var deviceName = ""
        var ip = ""
        var login = ""
        var magicDNS = false
        var exitNode: String?
        var peers: [Peer] = []
        /// True when this is preview data, not a real tailnet.
        var sample = false

        var running: Bool { state == "Running" }
        var online: [Peer] { peers.filter(\.online) }
        /// The closest online peer, for the overview card.
        var nearest: Peer? { online.filter { $0.latency != nil }.min { $0.latency! < $1.latency! } }

        /// nil when the config has no Tailscale.
        init?(_ s: ControlAPI.TailscaleStatus) {
            guard let state = s.state, state != "Disabled" else { return nil }
            self.state = state
            authURL = s.auth_url.flatMap { $0.isEmpty ? nil : $0 }
            deviceName = s.device?.name ?? ""
            ip = s.device?.ips?.first ?? ""
            login = s.user ?? ""
            magicDNS = s.magic_dns ?? false
            exitNode = s.exit_node
            peers = (s.peers ?? []).map { p in
                let os: String = switch (p.os ?? "").lowercased() {
                case "linux": "linux"
                case "macos": "macos"
                case "ios": "ios"
                case "windows": "windows"
                default: ""
                }
                let note = p.routes.flatMap { $0.isEmpty ? nil : $0.joined(separator: ", ") }
                    ?? ((p.exit_node_option ?? false) ? "exit node" : nil)
                let direct = !(p.direct ?? "").isEmpty
                return Peer(name: p.name, ip: p.ips?.first ?? "", os: os, online: p.online ?? false,
                            relay: direct ? nil : (p.relay ?? ""), latency: p.latency_ms.map { max(1, Int($0.rounded())) },
                            note: note)
            }
        }

        init(state: String = "Running", deviceName: String, ip: String, login: String, magicDNS: Bool,
             exitNode: String?, peers: [Peer], sample: Bool) {
            self.state = state
            self.deviceName = deviceName
            self.ip = ip
            self.login = login
            self.magicDNS = magicDNS
            self.exitNode = exitNode
            self.peers = peers
            self.sample = sample
        }
    }

    /// The config has an enabled `tailscale:` section.
    @Published var tailscaleConfigured = false
    /// Open the sign-in page as soon as the node asks for it (after "Enable Tailscale").
    private var openSignInWhenReady = false

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var liveTasks: [Task<Void, Never>] = []
    private var testTask: Task<Void, Never>?

    let extensionID = Bundle.main.object(forInfoDictionaryKey: "RunnetExtensionID") as? String ?? ""

    var connected: Bool { status == .connected }

    override convenience init() {
        self.init(live: true)
    }

    /// `live: false` touches no system state (no extension, VPN profile or
    /// App Group): for previews and UI snapshots.
    init(live: Bool) {
        super.init()
        guard live else { return }
        ensureConfigFile()
        updateTailscaleConfigured()
        installExtension()
        Task { await loadManager() }
    }

    enum PreviewState { case disconnected, connected, error }

    /// Sample nodes, groups, connections and alerts for previews.
    func fillSample() {
        status = .connected
        extensionReady = true
        speed = (up: 186_000, down: 2_450_000)
        mixedPort = 7890
        func p(_ n: String, _ t: String, now: String? = nil, all: [String]? = nil, delay: Int? = nil) -> ControlAPI.Proxy {
            ControlAPI.Proxy(name: n, type: t, now: now, all: all, history: delay.map { [.init(delay: $0)] })
        }
        let nodes = ["香港 01", "香港 02", "日本 01", "新加坡 04", "美国 08"]
        let proxies = [
            p("香港 01", "Shadowsocks", delay: 42), p("香港 02", "Vless", delay: 58), p("日本 01", "Vless", delay: 68),
            p("新加坡 04", "AnyTLS", delay: 0), p("美国 08", "Hysteria2", delay: 151),
            p("DIRECT", "Direct"), p("REJECT", "Reject"),
            p("Proxy", "Selector", now: "Auto", all: ["Auto"] + nodes + ["DIRECT"]),
            p("Auto", "URLTest", now: "香港 01", all: nodes),
            p("Streaming", "Selector", now: "美国 08", all: ["美国 08", "日本 01", "Proxy"]),
            p("GLOBAL", "Selector", now: "Proxy", all: ["Proxy", "Auto", "Streaming", "DIRECT"]),
        ]
        snapshot.proxies = Dictionary(uniqueKeysWithValues: proxies.map { ($0.name, $0) })
        snapshot.groups = ["Proxy", "Auto", "Streaming", "GLOBAL"].compactMap { name in
            snapshot.proxies[name].map { ControlAPI.Group(name: $0.name, type: $0.type, now: $0.now ?? "", members: $0.all ?? []) }
        }
        func c(_ id: String, _ app: String, _ host: String, _ port: String, _ chain: [String], _ rule: String, _ payload: String,
               net: String = "tcp", up: Int, down: Int, start: String) -> ControlAPI.Connection {
            .init(id: id, metadata: .init(network: net, type: "tun", destinationIP: "", destinationPort: port, host: host,
                                          process: app, processPath: "/Applications/\(app).app/Contents/MacOS/\(app)"),
                  upload: up, download: down, start: start, chains: chain, rule: rule, rulePayload: payload)
        }
        let now = Date()
        recent = [
            .init(conn: c("6", "Safari", "www.youtube.com", "443", ["美国 08", "Streaming"], "DomainSuffix", "youtube.com",
                          net: "udp", up: 52_000, down: 8_900_000, start: "2026-12-11T09:30:06.000Z")),
            .init(conn: c("5", "Telegram", "149.154.167.51", "443", ["香港 01", "Auto", "Proxy"], "ProcessName", "Telegram",
                          up: 3_100, down: 12_400, start: "2026-12-11T09:30:05.000Z")),
            .init(conn: c("7", "ChatGPT", "ab.chatgpt.com", "443", ["日本 01", "Proxy"], "DomainSuffix", "chatgpt.com",
                          up: 8_000, down: 41_000, start: "2026-12-11T09:30:05.500Z")),
            .init(conn: c("3", "WeChat", "weixin.qq.com", "443", ["DIRECT"], "DomainSuffix", "qq.com",
                          up: 2_000, down: 6_000, start: "2026-12-11T09:30:03.000Z")),
            .init(conn: c("2", "Music", "aod.itunes.apple.com", "443", ["DIRECT"], "RuleSet", "apple",
                          up: 1_000, down: 980_000, start: "2026-12-11T09:30:02.000Z")),
            .init(conn: c("4", "curl", "api.github.com", "443", ["香港 01", "Auto", "Proxy"], "Match", "",
                          up: 900, down: 4_200, start: "2026-12-11T09:30:04.000Z"), closedAt: now),
        ]
        speedHistory = (0..<Self.historyLength).map { i in
            let wave = [0, 0, 1, 9, 2, 0, 0, 12, 3, 0, 4, 6, 1, 0, 0, 2, 1, 0, 5, 2][i % 20]
            return wave * 260_000 + (i * 7919 % 13) * 9_000
        }
        tailnet = Tailnet(
            deviceName: "macbook", ip: "100.101.12.7", login: "auth key", magicDNS: true, exitNode: nil,
            peers: [
                .init(name: "archlinux", ip: "100.88.4.21", os: "linux", online: true, relay: nil, latency: 6, note: "10.0.0.0/24"),
                .init(name: "nas", ip: "100.92.10.3", os: "server", online: true, relay: nil, latency: 3, note: nil),
                .init(name: "iphone", ip: "100.70.2.9", os: "ios", online: true, relay: "hkg", latency: 48, note: nil),
                .init(name: "vps-tokyo", ip: "100.64.8.1", os: "linux", online: true, relay: "tok", latency: 71, note: "exit node"),
                .init(name: "old-laptop", ip: "100.77.1.4", os: "windows", online: false, relay: nil, latency: nil, note: nil),
            ],
            sample: true)
        alerts = [
            .init(time: now, level: "warning", text: "tcp failed: www.example.com:443 via 新加坡 04: connection timed out"),
            .init(time: now.addingTimeInterval(-90), level: "error", text: "rule-set geosite-cn: download failed: HTTP 404"),
        ]
    }

    /// Sample data for SwiftUI previews and `apple/Snapshot`.
    static func preview(_ state: PreviewState) -> AppModel {
        let m = AppModel(live: false)
        switch state {
        case .disconnected:
            m.status = .disconnected
        case .connected:
            m.status = .connected
            m.extensionReady = true
            m.fillSample()
        case .error:
            m.status = .disconnected
            m.extensionReady = true
            m.message = "rules[3]: unknown policy `Proxyy` (did you mean `Proxy`?)"
        }
        return m
    }

    // MARK: - Config

    var configURL: URL { AppGroup.configURL }

    /// First launch: start from the bundled example.
    private func ensureConfigFile() {
        let fm = FileManager.default
        guard !fm.fileExists(atPath: configURL.path) else { return }
        if let example = Bundle.main.url(forResource: "example", withExtension: "yaml") {
            try? fm.copyItem(at: example, to: configURL)
        }
    }

    func editConfig() {
        NSWorkspace.shared.open(configURL)
    }

    func revealConfig() {
        NSWorkspace.shared.activateFileViewerSelecting([configURL])
    }

    /// Takes nodes, groups, rules and rule sets from a Clash / Surge /
    /// sing-box file or share links; keeps tun, dns, api... of the current
    /// config. The old file is kept as config.yaml.bak.
    func importConfig() {
        let panel = NSOpenPanel()
        panel.title = "Import Clash / Surge / sing-box config or share links"
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let url = panel.url else { return }
        guard let input = try? String(contentsOf: url, encoding: .utf8) else {
            message = "Cannot read \(url.lastPathComponent) as text."
            return
        }
        let r = Core.convert(input, base: readConfig())
        guard let out = r.output else {
            message = "Import failed: \(r.error ?? "unknown error")"
            return
        }
        let backup = configURL.appendingPathExtension("bak")
        do {
            try? FileManager.default.removeItem(at: backup)
            try? FileManager.default.copyItem(at: configURL, to: backup)
            try out.write(to: configURL, atomically: true, encoding: .utf8)
        } catch {
            message = "Cannot write config: \(error.localizedDescription)"
            return
        }
        let w = r.warnings ?? []
        message = w.isEmpty
            ? "Imported \(url.lastPathComponent). Previous config: config.yaml.bak"
            : "Imported with \(w.count) note(s):\n" + w.prefix(5).joined(separator: "\n")
                + (w.count > 5 ? "\n…" : "")
        updateTailscaleConfigured()
        if connected { reload() }
    }

    /// Writes the current config as Clash / Surge / sing-box / share links.
    func exportConfig(as format: String, ext: String) {
        guard let yaml = readConfig() else { return }
        let r = Core.convert(yaml, to: format)
        guard let out = r.output else {
            message = "Export failed: \(r.error ?? "unknown error")"
            return
        }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "runnet-\(format).\(ext)"
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try out.write(to: url, atomically: true, encoding: .utf8)
        } catch {
            message = "Cannot write \(url.lastPathComponent): \(error.localizedDescription)"
            return
        }
        let w = r.warnings ?? []
        message = w.isEmpty ? nil : "Exported; left out:\n" + w.prefix(5).joined(separator: "\n") + (w.count > 5 ? "\n…" : "")
    }

    private func readConfig() -> String? {
        try? String(contentsOf: configURL, encoding: .utf8)
    }

    private var api: ControlAPI? {
        guard let yaml = readConfig(), let t = Core.tunSettings(yaml), let addr = t.api,
              let url = URL(string: "http://\(addr)") else { return nil }
        return ControlAPI(base: url, secret: t.api_secret)
    }

    // MARK: - System extension

    func installExtension() {
        let req = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: extensionID, queue: .main)
        req.delegate = self
        OSSystemExtensionManager.shared.submitRequest(req)
    }

    // MARK: - VPN profile

    private func loadManager() async {
        do {
            let all = try await NETunnelProviderManager.loadAllFromPreferences()
            let m = all.first ?? NETunnelProviderManager()
            let proto = (m.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = extensionID
            proto.serverAddress = "Runnet"
            m.protocolConfiguration = proto
            m.localizedDescription = "Runnet"
            m.isEnabled = true
            try await m.saveToPreferences()
            try await m.loadFromPreferences() // required after saving, or the first start fails
            manager = m
            observe(m)
        } catch {
            message = "VPN profile: \(error.localizedDescription)"
        }
    }

    private func observe(_ m: NETunnelProviderManager) {
        status = m.connection.status
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: m.connection, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.statusChanged() }
        }
        statusChanged()
    }

    private func statusChanged() {
        guard let m = manager else { return }
        status = m.connection.status
        if status == .connected {
            startLiveUpdates()
        } else {
            stopLiveUpdates()
            if status == .disconnected {
                // Show why the extension stopped, if it said so.
                m.connection.fetchLastDisconnectError { [weak self] error in
                    Task { @MainActor in
                        if let error { self?.message = error.localizedDescription }
                    }
                }
            }
        }
    }

    func toggle() {
        connected || status == .connecting ? disconnect() : connect()
    }

    func connect() {
        message = nil
        guard let yaml = readConfig() else {
            message = "Cannot read \(configURL.path)"
            return
        }
        if let problem = Core.check(yaml) {
            message = problem
            return
        }
        guard Core.tunSettings(yaml)?.enabled == true else {
            message = "Add a `tun:` section (and dns.servers) to the config."
            return
        }
        do {
            try manager?.connection.startVPNTunnel()
        } catch {
            message = error.localizedDescription
        }
    }

    func disconnect() {
        manager?.connection.stopVPNTunnel()
    }

    /// Apply config changes: restart the tunnel.
    func reload() {
        guard connected else { return connect() }
        disconnect()
        Task {
            for _ in 0..<50 where status != .disconnected {
                try? await Task.sleep(nanoseconds: 100_000_000)
            }
            connect()
        }
    }

    // MARK: - Derived state

    var groups: [ControlAPI.Group] { snapshot.groups }

    func group(_ name: String) -> ControlAPI.Group? { snapshot.groups.first { $0.name == name } }

    /// Groups shown as exits on the overview, in config order: GLOBAL in
    /// global mode, none in direct mode, otherwise every select group plus
    /// the url-test / fallback groups no other group contains.
    var exits: [ControlAPI.Group] {
        switch mode {
        case "direct": return []
        case "global": return groups.filter { $0.name == "GLOBAL" }
        default:
            let nested = Set(groups.filter { $0.name != "GLOBAL" }.flatMap(\.members))
            return groups.filter { $0.name != "GLOBAL" && ($0.selectable || !nested.contains($0.name)) }
        }
    }

    /// The node a group currently ends up at (follows nested groups).
    func leaf(of name: String) -> String {
        var current = name
        for _ in 0..<8 {
            guard let g = group(current), !g.now.isEmpty else { break }
            current = g.now
        }
        return current
    }

    /// Delay in ms for a node (0 = failed), from our tests or the core's history.
    func delay(of name: String) -> Int? {
        delays[name] ?? snapshot.proxies[name]?.lastDelay
    }

    var alertCount: Int { alerts.count }

    /// `export ...` line for a terminal, using the mixed (HTTP + SOCKS5) port.
    var proxyCommand: String? {
        guard let p = mixedPort, p > 0 else { return nil }
        return "export https_proxy=http://127.0.0.1:\(p) http_proxy=http://127.0.0.1:\(p) all_proxy=socks5://127.0.0.1:\(p)"
    }

    func copyProxyCommand() {
        guard let cmd = proxyCommand else {
            message = "No mixed port: add `general.mixed` to the config."
            return
        }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(cmd, forType: .string)
        flash(String(localized: "Copied proxy command"))
    }

    func flash(_ text: String) {
        toast = text
        Task {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            if toast == text { toast = nil }
        }
    }

    func clearAlerts() { alerts.removeAll() }

    // MARK: - Live state from the control API

    private func startLiveUpdates() {
        guard let api else { return }
        stopLiveUpdates(clear: false)
        // Groups and mode: right away (the API comes up with the core), then every 5 s.
        liveTasks.append(Task { [weak self] in
            var interval: UInt64 = 250_000_000
            while !Task.isCancelled {
                if (try? await self?.refresh(api)) != nil { interval = 5_000_000_000 }
                try? await Task.sleep(nanoseconds: interval)
            }
        })
        liveTasks.append(follow { [weak self] in
            for try await t in api.traffic() { self?.addSpeed(up: t.up, down: t.down) }
        })
        liveTasks.append(follow { [weak self] in
            for try await c in api.connections() { self?.merge(c.connections ?? []) }
        })
        liveTasks.append(follow { [weak self] in
            for try await line in api.logs(level: "warning") { self?.addAlert(line) }
        })
        liveTasks.append(Task { [weak self] in
            while !Task.isCancelled {
                await self?.refreshTailnet(api)
                let fast = self?.tailnet.map { !$0.running } ?? true
                try? await Task.sleep(nanoseconds: fast ? 1_500_000_000 : 5_000_000_000)
            }
        })
    }

    /// Runs a stream reader, reconnecting after a second if it drops.
    private func follow(_ body: @escaping @MainActor () async throws -> Void) -> Task<Void, Never> {
        Task {
            while !Task.isCancelled {
                try? await body()
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    private func stopLiveUpdates(clear: Bool = true) {
        liveTasks.forEach { $0.cancel() }
        liveTasks = []
        testTask?.cancel()
        testing = []
        guard clear else { return }
        snapshot = ControlAPI.Snapshot()
        recent = []
        speed = (0, 0)
        speedHistory = []
        tailnet = nil
        mixedPort = nil
    }

    private func refresh(_ api: ControlAPI) async throws {
        let s = try await api.snapshot()
        let c = try await api.configs()
        snapshot = s
        mode = c.mode
        modes = c.modeList ?? ["rule", "global", "direct"]
        mixedPort = c.mixedPort
    }

    func refreshNow() {
        guard let api else { return }
        Task { try? await refresh(api) }
    }

    private func addSpeed(up: Int, down: Int) {
        speed = (up, down)
        speedHistory.append(up + down)
        if speedHistory.count > Self.historyLength { speedHistory.removeFirst(speedHistory.count - Self.historyLength) }
    }

    private func merge(_ open: [ControlAPI.Connection]) {
        guard !connectionsPaused else { return }
        let now = Date()
        let openIDs = Set(open.map(\.id))
        var byID = Dictionary(uniqueKeysWithValues: recent.map { ($0.id, $0) })
        for c in open { byID[c.id] = RecentConnection(conn: c, closedAt: nil) }
        for (id, r) in byID where r.closedAt == nil && !openIDs.contains(id) {
            byID[id]?.closedAt = now
        }
        recent = byID.values
            .filter { $0.closedAt.map { now.timeIntervalSince($0) < Self.keepClosed } ?? true }
            .sorted { $0.conn.start > $1.conn.start }
            .prefix(200)
            .map { $0 }
    }

    private func addAlert(_ line: ControlAPI.LogLine) {
        alerts.insert(Alert(time: Date(), level: line.type, text: line.payload), at: 0)
        if alerts.count > 100 { alerts.removeLast(alerts.count - 100) }
    }

    // MARK: - Tailscale

    func updateTailscaleConfigured() {
        tailscaleConfigured = readConfig().flatMap { Core.tunSettings($0)?.tailscale } ?? false
    }

    private func refreshTailnet(_ api: ControlAPI) async {
        guard let s = try? await api.tailscale() else { return }
        tailnet = Tailnet(s)
        if openSignInWhenReady, let t = tailnet {
            if t.running {
                openSignInWhenReady = false
            } else if t.state == "NeedsLogin" {
                openSignInWhenReady = false
                signInToTailscale()
            }
        }
    }

    /// Opens the Tailscale sign-in page in the browser. Only needed once:
    /// the login is saved and later starts sign in by themselves.
    func signInToTailscale() {
        guard let api else { return }
        Task {
            do {
                try await api.tailscaleLogin()
                for _ in 0..<40 {
                    if let s = try? await api.tailscale(), let t = Tailnet(s) {
                        tailnet = t
                        if t.running { return }
                        if let u = t.authURL, let url = URL(string: u) {
                            NSWorkspace.shared.open(url)
                            return
                        }
                    }
                    try await Task.sleep(nanoseconds: 250_000_000)
                }
                message = String(localized: "Tailscale did not return a sign-in link. Check the coordination server.")
            } catch {
                message = "Tailscale: \(error.localizedDescription)"
            }
        }
    }

    func signOutOfTailscale() {
        guard let api else { return }
        Task {
            do {
                try await api.tailscaleLogout()
                if let s = try? await api.tailscale() { tailnet = Tailnet(s) }
            } catch {
                message = "Tailscale: \(error.localizedDescription)"
            }
        }
    }

    /// Adds `tailscale:` to the config, restarts the VPN and opens the
    /// sign-in page once the node asks for it.
    func enableTailscale() {
        guard var yaml = readConfig() else {
            message = "Cannot read \(configURL.path)"
            return
        }
        if yaml.range(of: #"(?m)^tailscale:"#, options: .regularExpression) != nil {
            message = String(localized: "The config already has a `tailscale:` section; set `enabled: true` there.")
            editConfig()
            return
        }
        if !yaml.hasSuffix("\n") { yaml += "\n" }
        yaml += """

        # Built-in Tailscale (added by the app). Options: hostname, auth-key,
        # control-url (Headscale), exit-node, accept-routes, ephemeral.
        tailscale:
          enabled: true

        """
        do {
            try yaml.write(to: configURL, atomically: true, encoding: .utf8)
        } catch {
            message = "Cannot write config: \(error.localizedDescription)"
            return
        }
        updateTailscaleConfigured()
        openSignInWhenReady = true
        reload()
    }

    // MARK: - Actions

    func select(group: String, member: String) {
        guard let api else { return }
        testTask?.cancel()
        Task {
            do {
                try await api.select(group: group, member: member)
                try await refresh(api)
            } catch {
                message = error.localizedDescription
            }
        }
    }

    func setMode(_ newMode: String) {
        guard let api else { return }
        testTask?.cancel()
        Task {
            do {
                try await api.setMode(newMode)
                try await refresh(api)
            } catch {
                message = error.localizedDescription
            }
        }
    }

    /// Nodes a group can switch to directly (members that are not groups).
    func nodeMembers(of g: ControlAPI.Group) -> [String] {
        g.members.filter { group($0) == nil && $0 != "DIRECT" && $0 != "REJECT" }
    }

    /// Regions among a group's nodes, in `Region.all` order.
    func regions(of g: ControlAPI.Group) -> [Region] {
        let found = Set(nodeMembers(of: g).compactMap { Region.of($0)?.code })
        return Region.all.filter { found.contains($0.code) }
    }

    /// The url-test / fallback member of a select group, if it has one.
    func autoMember(of g: ControlAPI.Group) -> String? {
        g.members.first { group($0).map { !$0.selectable } ?? false }
    }

    /// nil = "Auto" (the group uses its auto member); otherwise the region of its node.
    func currentRegion(of g: ControlAPI.Group) -> Region? {
        if let a = autoMember(of: g), g.now == a { return nil }
        return Region.of(leaf(of: g.name))
    }

    /// Switches a select group to its auto member (region nil) or to the
    /// fastest known node of a region.
    func choose(region: Region?, in g: ControlAPI.Group) {
        guard g.selectable else { return }
        if let region {
            let nodes = nodeMembers(of: g).filter { Region.of($0)?.code == region.code }
            let ranked = nodes.sorted { (rank($0), nodes.firstIndex(of: $0)!) < (rank($1), nodes.firstIndex(of: $1)!) }
            if let best = ranked.first, best != g.now { select(group: g.name, member: best) }
        } else if let a = autoMember(of: g), a != g.now {
            select(group: g.name, member: a)
        }
    }

    /// Sort key for picking a node: tested and working first, fastest first.
    private func rank(_ node: String) -> Int {
        guard let d = delay(of: node) else { return 100_000 }
        return d == 0 ? 200_000 : d
    }

    /// Tests each node once (groups resolve to their current node), at most 4 at a time.
    func testDelays(_ names: [String]) {
        guard let api else { return }
        var seen = Set<String>()
        let nodes = names.map { leaf(of: $0) }.filter { seen.insert($0).inserted && $0 != "DIRECT" && $0 != "REJECT" }
        testTask?.cancel()
        testing = Set(nodes)
        testTask = Task { [weak self] in
            await withTaskGroup(of: (String, Int?).self) { group in
                var queue = nodes[...]
                func next() {
                    guard let n = queue.popFirst() else { return }
                    group.addTask { (n, await api.delay(n)) }
                }
                for _ in 0..<4 { next() }
                while let (name, ms) = await group.next() {
                    if Task.isCancelled { group.cancelAll(); break }
                    self?.delays[name] = ms ?? 0
                    self?.testing.remove(name)
                    next()
                }
            }
            self?.testing = []
        }
    }

    func openDashboard() {
        guard let yaml = readConfig(), let t = Core.tunSettings(yaml), let addr = t.api else {
            message = "Enable `api:` in the config to use a dashboard."
            return
        }
        let parts = addr.split(separator: ":")
        var url = "https://metacubex.github.io/metacubexd/#/setup?http=true&hostname=\(parts.first ?? "127.0.0.1")&port=\(parts.last ?? "9090")"
        if let s = t.api_secret, let enc = s.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) {
            url += "&secret=\(enc)"
        }
        if let u = URL(string: url) { NSWorkspace.shared.open(u) }
    }
}

extension AppModel: OSSystemExtensionRequestDelegate {
    nonisolated func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        Task { @MainActor in
            self.message = "Allow the Runnet extension in System Settings → Privacy & Security (or General → Login Items & Extensions)."
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        Task { @MainActor in
            self.extensionReady = true
            if result == .willCompleteAfterReboot { self.message = "Restart your Mac to finish installing the extension." }
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        Task { @MainActor in
            self.message = "Extension: \(error.localizedDescription). The app must run from /Applications."
        }
    }
}
