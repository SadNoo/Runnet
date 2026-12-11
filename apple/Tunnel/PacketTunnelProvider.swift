import Foundation
import Network
import NetworkExtension
import os

/// Logs from the Rust core end up in Console.app (subsystem "runnet").
private let coreLog = Logger(subsystem: "runnet", category: "core")
private let tunnelLog = Logger(subsystem: "runnet", category: "tunnel")

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var instance: OpaquePointer?
    /// Tracks the physical interface; the core binds its own sockets to it so
    /// they never loop back into the tunnel.
    private let monitor = NWPathMonitor(prohibitedInterfaceTypes: [.other])
    private let monitorQueue = DispatchQueue(label: "runnet.path")

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        runnet_set_log_callback({ _, level, message in
            guard let message else { return }
            let text = String(cString: message)
            switch level {
            case 0: coreLog.error("\(text, privacy: .public)")
            case 1: coreLog.warning("\(text, privacy: .public)")
            case 2: coreLog.info("\(text, privacy: .public)")
            default: coreLog.debug("\(text, privacy: .public)")
            }
        }, nil)

        // Rule sets / GeoIP downloads are cached next to the config.
        runnet_set_data_dir(AppGroup.container.path)

        let yaml: String
        do {
            yaml = try String(contentsOf: AppGroup.configURL, encoding: .utf8)
        } catch {
            completionHandler(TunnelError(message: "Cannot read \(AppGroup.configURL.path): \(error.localizedDescription)"))
            return
        }
        if let problem = Core.check(yaml) {
            completionHandler(TunnelError(message: "Invalid config: \(problem)"))
            return
        }
        guard let tun = Core.tunSettings(yaml), tun.error == nil else {
            completionHandler(TunnelError(message: Core.tunSettings(yaml)?.error ?? "Cannot read tun settings"))
            return
        }
        guard tun.enabled == true else {
            completionHandler(TunnelError(message: "The config has no `tun:` section; the app needs it to route traffic."))
            return
        }

        monitor.pathUpdateHandler = { path in
            let name = path.availableInterfaces.first?.name
            tunnelLog.info("default interface: \(name ?? "none", privacy: .public)")
            runnet_set_interface(name)
        }
        monitor.start(queue: monitorQueue)

        setTunnelNetworkSettings(Self.networkSettings(tun)) { [weak self] error in
            guard let self else { return }
            if let error {
                completionHandler(error)
                return
            }
            let interface = self.monitor.currentPath.availableInterfaces.first?.name
            var buf = [CChar](repeating: 0, count: 4096)
            // -1: the core finds this provider's utun file descriptor itself.
            guard let inst = runnet_start(yaml, -1, interface, &buf, buf.count) else {
                completionHandler(TunnelError(message: String(cString: buf)))
                return
            }
            self.instance = inst
            tunnelLog.info("tunnel started, core \(Core.version, privacy: .public)")
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        monitor.cancel()
        runnet_stop(instance)
        instance = nil
        tunnelLog.info("tunnel stopped (reason \(reason.rawValue))")
        completionHandler()
    }

    static func networkSettings(_ t: Core.TunSettings) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let autoRoute = t.auto_route ?? true

        let v4 = NEIPv4Settings(addresses: [t.address ?? "172.19.0.1"], subnetMasks: [t.netmask ?? "255.255.255.252"])
        var included: [NEIPv4Route] = autoRoute ? [NEIPv4Route.default()] : []
        for r in t.include_routes_v4 ?? [] where r.count == 2 {
            included.append(NEIPv4Route(destinationAddress: r[0], subnetMask: r[1]))
        }
        v4.includedRoutes = included
        v4.excludedRoutes = (t.exclude_routes_v4 ?? []).filter { $0.count == 2 }.map {
            NEIPv4Route(destinationAddress: $0[0], subnetMask: $0[1])
        }
        settings.ipv4Settings = v4

        // Route IPv6 into the tunnel too, otherwise it would bypass the proxy.
        let include6 = (t.include_routes_v6 ?? []).map {
            NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.prefix))
        }
        if autoRoute || !include6.isEmpty {
            let v6 = NEIPv6Settings(addresses: ["fdfe:dcba:9876::1"], networkPrefixLengths: [126])
            v6.includedRoutes = (autoRoute ? [NEIPv6Route.default()] : []) + include6
            v6.excludedRoutes = (t.exclude_routes_v6 ?? []).map {
                NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.prefix))
            }
            settings.ipv6Settings = v6
        }

        let dns = NEDNSSettings(servers: [t.dns ?? "172.19.0.2"])
        dns.matchDomains = [""] // all queries
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: t.mtu ?? 1500)
        return settings
    }
}
