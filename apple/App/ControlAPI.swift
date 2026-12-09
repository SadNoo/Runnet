import Foundation

/// Client for the core's Clash-compatible control API (running inside the extension).
struct ControlAPI {
    let base: URL
    let secret: String?

    struct Proxy: Decodable {
        let name: String
        let type: String
        let now: String?
        let all: [String]?
    }

    struct Group: Identifiable, Hashable {
        var id: String { name }
        let name: String
        let now: String
        let members: [String]
        /// Only select groups can be switched by hand; url-test / fallback pick automatically.
        let selectable: Bool
    }

    private func request(_ path: String, method: String = "GET", body: [String: String]? = nil) -> URLRequest {
        var req = URLRequest(url: base.appendingPathComponent(path))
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

    /// Groups (select, url-test, fallback) in config order (GLOBAL last).
    func groups() async throws -> [Group] {
        struct All: Decodable { let proxies: [String: Proxy] }
        let all = try JSONDecoder().decode(All.self, from: try await send(request("proxies")))
        // The API returns a JSON object; order by the GLOBAL group's member list.
        let order = all.proxies["GLOBAL"]?.all ?? []
        let groups = all.proxies.values.filter { ["Selector", "URLTest", "Fallback"].contains($0.type) }
        return groups
            .sorted { (order.firstIndex(of: $0.name) ?? Int.max, $0.name) < (order.firstIndex(of: $1.name) ?? Int.max, $1.name) }
            .map { Group(name: $0.name, now: $0.now ?? "", members: $0.all ?? [], selectable: $0.type == "Selector") }
    }

    func select(group: String, member: String) async throws {
        _ = try await send(request("proxies/\(group)", method: "PUT", body: ["name": member]))
    }

    func mode() async throws -> String {
        struct Configs: Decodable { let mode: String }
        return try JSONDecoder().decode(Configs.self, from: try await send(request("configs"))).mode
    }

    func setMode(_ mode: String) async throws {
        _ = try await send(request("configs", method: "PATCH", body: ["mode": mode]))
    }

    /// Bytes per second, once per second, until cancelled.
    func traffic() -> AsyncThrowingStream<(up: Int, down: Int), Error> {
        var comps = URLComponents(url: base.appendingPathComponent("traffic"), resolvingAgainstBaseURL: false)!
        comps.scheme = base.scheme == "https" ? "wss" : "ws"
        if let secret { comps.queryItems = [URLQueryItem(name: "token", value: secret)] }
        let task = URLSession.shared.webSocketTask(with: comps.url!)
        return AsyncThrowingStream { continuation in
            struct Tick: Decodable { let up: Int; let down: Int }
            task.resume()
            let reader = Task {
                do {
                    while !Task.isCancelled {
                        if case .string(let s) = try await task.receive(),
                           let t = try? JSONDecoder().decode(Tick.self, from: Data(s.utf8)) {
                            continuation.yield((t.up, t.down))
                        }
                    }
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
}
