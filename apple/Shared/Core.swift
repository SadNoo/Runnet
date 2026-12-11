import Foundation

/// Swift view of the Rust core's C API (apple/Core/runnet_ffi.h).
enum Core {
    static var version: String {
        guard let p = runnet_version() else { return "?" }
        defer { runnet_string_free(p) }
        return String(cString: p)
    }

    /// nil if valid, otherwise the error message.
    static func check(_ yaml: String) -> String? {
        var buf = [CChar](repeating: 0, count: 4096)
        return runnet_check_config(yaml, &buf, buf.count) == 0 ? nil : String(cString: buf)
    }

    struct TunSettings: Decodable {
        let enabled: Bool?
        let error: String?
        let address: String?
        let netmask: String?
        let dns: String?
        let mtu: Int?
        let auto_route: Bool?
        let include_routes_v4: [[String]]?
        let exclude_routes_v4: [[String]]?
        let include_routes_v6: [ExcludeV6]?
        let exclude_routes_v6: [ExcludeV6]?
        let api: String?
        let api_secret: String?
        /// The config has an enabled `tailscale:` section.
        let tailscale: Bool?
    }

    /// `["fc00::", 7]`: address string and prefix length (IPv6 routes).
    struct ExcludeV6: Decodable {
        let address: String
        let prefix: Int
        init(from decoder: Decoder) throws {
            var c = try decoder.unkeyedContainer()
            address = try c.decode(String.self)
            prefix = try c.decode(Int.self)
        }
    }

    static func tunSettings(_ yaml: String) -> TunSettings? {
        guard let p = runnet_tun_settings_json(yaml) else { return nil }
        defer { runnet_string_free(p) }
        return try? JSONDecoder().decode(TunSettings.self, from: Data(String(cString: p).utf8))
    }

    struct Converted: Decodable {
        let output: String?
        let warnings: [String]?
        let error: String?
    }

    /// Converts `input` (format detected) to `to` ("runnet", "clash", "surge",
    /// "sing-box", "links"). With `base`, returns `base` with the proxy
    /// content (nodes, groups, rules, rule sets) of `input`.
    static func convert(_ input: String, to: String = "runnet", base: String? = nil) -> Converted {
        let p: UnsafeMutablePointer<CChar>? = if let base {
            runnet_convert_json(input, nil, to, base)
        } else {
            runnet_convert_json(input, nil, to, nil)
        }
        guard let p else { return Converted(output: nil, warnings: nil, error: "conversion failed") }
        defer { runnet_string_free(p) }
        return (try? JSONDecoder().decode(Converted.self, from: Data(String(cString: p).utf8)))
            ?? Converted(output: nil, warnings: nil, error: "bad reply from core")
    }
}
