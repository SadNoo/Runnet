import Foundation

/// Client for the core's Clash-compatible control API (running inside the extension).
struct ControlAPI {
    let base: URL
    let secret: String?

    // MARK: - Data

    struct Proxy: Decodable {
        struct Delay: Decodable { let delay: Int }
        let name: String
        let type: String
        let now: String?
        let all: [String]?
        let history: [Delay]?

        /// Last test result in ms; 0 = failed, nil = never tested.
        var lastDelay: Int? { history?.last?.delay }
    }

    struct Group: Identifiable, Hashable {
        var id: String { name }
        let name: String
        /// "Selector", "URLTest" or "Fallback".
        let type: String
        let now: String
        let members: [String]
        /// Only select groups can be switched by hand; url-test / fallback pick automatically.
        var selectable: Bool { type == "Selector" }
    }

    /// All outbounds by name, plus the groups in config order (GLOBAL last).
    struct Snapshot {
        var proxies: [String: Proxy] = [:]
        var groups: [Group] = []
    }

    struct Configs: Decodable {
        let mode: String
        let modeList: [String]?
        let mixedPort: Int?

        enum CodingKeys: String, CodingKey {
            case mode
            case modeList = "mode-list"
            case mixedPort = "mixed-port"
        }
    }

    struct Connection: Decodable, Identifiable, Hashable {
        struct Metadata: Decodable, Hashable {
            let network: String
            let type: String
            let destinationIP: String
            let destinationPort: String
            let host: String
            let process: String?
            let processPath: String?
        }
        let id: String
        let metadata: Metadata
        let upload: Int
        let download: Int
        let start: String
        /// Leaf first, e.g. ["jp-vless", "Proxy"].
        let chains: [String]
        let rule: String
        let rulePayload: String
    }

    struct LogLine: Decodable {
        let type: String
        let payload: String
    }

    // MARK: - Requests

    private func request(_ path: String, method: String = "GET", query: [URLQueryItem] = [], body: [String: String]? = nil) -> URLRequest {
        var comps = URLComponents(url: base.appendingPathComponent(path), resolvingAgainstBaseURL: false)!
        if !query.isEmpty { comps.queryItems = query }
        var req = URLRequest(url: comps.url!)
        req.httpMethod = method
        req.timeoutInterval = 5
        if let secret { req.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization") }
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try? JSONEncoder().encode(body)
        }
        return req
    }

    private func send(_ req: URLRequest) async throws -> Data {
        let (data, resp) = try await URLSession.shared.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let msg = (try? JSONDecoder().decode([String: String].self, from: data))?["message"] ?? "HTTP \(status)"
            throw TunnelError(message: msg)
        }
        return data
    }

    func snapshot() async throws -> Snapshot {
        struct All: Decodable { let proxies: [String: Proxy] }
        let all = try JSONDecoder().decode(All.self, from: try await send(request("proxies"))).proxies
        // The API returns a JSON object; order by the GLOBAL group's member list.
        let order = all["GLOBAL"]?.all ?? []
        let rank = { (name: String) in name == "GLOBAL" ? Int.max : (order.firstIndex(of: name) ?? Int.max - 1) }
        let groups = all.values
            .filter { ["Selector", "URLTest", "Fallback"].contains($0.type) }
            .sorted { (rank($0.name), $0.name) < (rank($1.name), $1.name) }
            .map { Group(name: $0.name, type: $0.type, now: $0.now ?? "", members: $0.all ?? []) }
        return Snapshot(proxies: all, groups: groups)
    }

    func select(group: String, member: String) async throws {
        _ = try await send(request("proxies/\(group)", method: "PUT", body: ["name": member]))
    }

    func configs() async throws -> Configs {
        try JSONDecoder().decode(Configs.self, from: try await send(request("configs")))
    }

    func setMode(_ mode: String) async throws {
        _ = try await send(request("configs", method: "PATCH", body: ["mode": mode]))
    }

    /// Delay in ms through `name`; nil if the test failed.
    func delay(_ name: String, url: String = "https://www.gstatic.com/generate_204", timeoutMs: Int = 5000) async -> Int? {
        var req = request("proxies/\(name)/delay", query: [
            URLQueryItem(name: "url", value: url), URLQueryItem(name: "timeout", value: String(timeoutMs)),
        ])
        req.timeoutInterval = Double(timeoutMs) / 1000 + 2
        struct R: Decodable { let delay: Int }
        guard let data = try? await send(req), let r = try? JSONDecoder().decode(R.self, from: data) else { return nil }
        return r.delay > 0 ? r.delay : nil
    }

    // MARK: - Tailscale

    /// `GET /tailscale`: the built-in Tailscale node.
    struct TailscaleStatus: Decodable {
        struct Peer: Decodable {
            let name: String
            let dns_name: String?
            let os: String?
            let ips: [String]?
            let online: Bool?
            /// Endpoint when connected directly.
            let direct: String?
            /// DERP region code.
            let relay: String?
            let routes: [String]?
            let exit_node: Bool?
            let exit_node_option: Bool?
            let last_seen: String?
            let latency_ms: Double?
        }
        /// Disabled, NoState, NeedsLogin, NeedsMachineAuth, Stopped, Starting, Running.
        let state: String?
        let error: String?
        let auth_url: String?
        /// This device (`self` in the JSON).
        let device: Peer?
        let user: String?
        let tailnet: String?
        let magic_dns_suffix: String?
        let magic_dns: Bool?
        let exit_node: String?
        let health: [String]?
        let peers: [Peer]?

        enum CodingKeys: String, CodingKey {
            case state, error, auth_url, user, tailnet, magic_dns_suffix, magic_dns, exit_node, health, peers
            case device = "self"
        }
    }

    func tailscale() async throws -> TailscaleStatus {
        try JSONDecoder().decode(TailscaleStatus.self, from: try await send(request("tailscale")))
    }

    func tailscaleLogin() async throws {
        _ = try await send(request("tailscale/login", method: "POST"))
    }

    func tailscaleLogout() async throws {
        _ = try await send(request("tailscale/logout", method: "POST"))
    }

    // MARK: - Streams (WebSocket)

    /// Decodes each text frame of a WebSocket endpoint as `T`, until cancelled.
    func stream<T: Decodable>(_ path: String, _ type: T.Type, query: [URLQueryItem] = []) -> AsyncThrowingStream<T, Error> {
        var comps = URLComponents(url: base.appendingPathComponent(path), resolvingAgainstBaseURL: false)!
        comps.scheme = base.scheme == "https" ? "wss" : "ws"
        var items = query
        if let secret { items.append(URLQueryItem(name: "token", value: secret)) }
        if !items.isEmpty { comps.queryItems = items }
        let task = URLSession.shared.webSocketTask(with: comps.url!)
        return AsyncThrowingStream { continuation in
            task.resume()
            let reader = Task {
                do {
                    while !Task.isCancelled {
                        if case .string(let s) = try await task.receive(),
                           let v = try? JSONDecoder().decode(T.self, from: Data(s.utf8)) {
                            continuation.yield(v)
                        }
                    }
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }
            continuation.onTermination = { _ in
                reader.cancel()
                task.cancel(with: .goingAway, reason: nil)
            }
        }
    }

    struct Traffic: Decodable { let up: Int; let down: Int }
    struct Connections: Decodable { let connections: [Connection]? }

    /// Bytes per second, once per second.
    func traffic() -> AsyncThrowingStream<Traffic, Error> { stream("traffic", Traffic.self) }

    /// All open connections, every `intervalMs`.
    func connections(intervalMs: Int = 1000) -> AsyncThrowingStream<Connections, Error> {
        stream("connections", Connections.self, query: [URLQueryItem(name: "interval", value: String(intervalMs))])
    }

    /// Log lines at `level` or more severe ("warning" = warnings and errors).
    func logs(level: String = "warning") -> AsyncThrowingStream<LogLine, Error> {
        stream("logs", LogLine.self, query: [URLQueryItem(name: "level", value: level)])
    }
}
