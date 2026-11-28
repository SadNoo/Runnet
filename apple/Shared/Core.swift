import Foundation

/// Swift view of the Rust core's C API (apple/Core/tv_ffi.h).
enum Core {
    static var version: String {
        guard let p = tv_version() else { return "?" }
        defer { tv_string_free(p) }
        return String(cString: p)
    }

    /// nil if valid, otherwise the error message.
    static func check(_ yaml: String) -> String? {
        var buf = [CChar](repeating: 0, count: 4096)
        return tv_check_config(yaml, &buf, buf.count) == 0 ? nil : String(cString: buf)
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
        let exclude_routes_v6: [ExcludeV6]?
        let api: String?
        let api_secret: String?
    }

    /// `["fc00::", 7]`: address string and prefix length.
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
        guard let p = tv_tun_settings_json(yaml) else { return nil }
        defer { tv_string_free(p) }
        return try? JSONDecoder().decode(TunSettings.self, from: Data(String(cString: p).utf8))
    }
}
