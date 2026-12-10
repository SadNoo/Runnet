import Foundation

/// Files shared between the app and the tunnel extension.
enum AppGroup {
    static let id: String = Bundle.main.object(forInfoDictionaryKey: "RunnetAppGroup") as? String ?? ""

    static var container: URL {
        guard let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: id) else {
            fatalError("App Group \(id) is not available; check RUNNET_APP_GROUP and the entitlements")
        }
        return url
    }

    /// The active configuration (YAML), edited by the user.
    static var configURL: URL { container.appendingPathComponent("config.yaml") }
}
