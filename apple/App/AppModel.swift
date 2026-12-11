import AppKit
import Foundation
import NetworkExtension
import SystemExtensions

@MainActor
final class AppModel: NSObject, ObservableObject {
    @Published var status: NEVPNStatus = .invalid
    @Published var message: String?
    @Published var groups: [ControlAPI.Group] = []
    @Published var mode = "rule"
    @Published var speed = (up: 0, down: 0)
    @Published var extensionReady = false

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var trafficTask: Task<Void, Never>?
    private var refreshTask: Task<Void, Never>?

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
        installExtension()
        Task { await loadManager() }
    }

    enum PreviewState { case disconnected, connected, error }

    /// Sample data for SwiftUI previews and `apple/Snapshot`.
    static func preview(_ state: PreviewState) -> AppModel {
        let m = AppModel(live: false)
        switch state {
        case .disconnected:
            m.status = .disconnected
        case .connected:
            m.status = .connected
            m.extensionReady = true
            m.speed = (up: 186_000, down: 2_450_000)
            m.groups = [
                .init(name: "Proxy", now: "jp-vless", members: ["Auto", "hk-ss", "jp-vless", "us-hy2", "DIRECT"], selectable: true),
                .init(name: "Auto", now: "hk-ss", members: ["hk-ss", "jp-vless", "us-hy2"], selectable: false),
                .init(name: "Streaming", now: "us-hy2", members: ["us-hy2", "jp-vless"], selectable: true),
            ]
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

    // MARK: - Live state from the control API

    private func startLiveUpdates() {
        guard let api else { return }
        refreshTask?.cancel()
        refreshTask = Task { [weak self] in
            // The API comes up together with the core; retry briefly.
            for _ in 0..<20 {
                if Task.isCancelled { return }
                if (try? await self?.refresh(api)) != nil { return }
                try? await Task.sleep(nanoseconds: 250_000_000)
            }
        }
        trafficTask?.cancel()
        trafficTask = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    for try await t in api.traffic() {
                        self?.speed = t
                    }
                } catch {}
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    private func stopLiveUpdates() {
        refreshTask?.cancel()
        trafficTask?.cancel()
        groups = []
        speed = (0, 0)
    }

    private func refresh(_ api: ControlAPI) async throws {
        let g = try await api.groups()
        let m = try await api.mode()
        groups = g
        mode = m
    }

    func select(group: String, member: String) {
        guard let api else { return }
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
        Task {
            do {
                try await api.setMode(newMode)
                try await refresh(api)
            } catch {
                message = error.localizedDescription
            }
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
