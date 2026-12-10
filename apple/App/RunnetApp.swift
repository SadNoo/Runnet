import NetworkExtension
import SwiftUI

@main
struct RunnetApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        MenuBarExtra {
            MenuView(model: model)
        } label: {
            Image(systemName: model.connected ? "bolt.horizontal.circle.fill" : "bolt.horizontal.circle")
        }
        .menuBarExtraStyle(.window)
    }
}

struct MenuView: View {
    @ObservedObject var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Runnet").font(.headline)
                    Text(statusText).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Toggle("", isOn: Binding(get: { model.connected || model.status == .connecting },
                                         set: { _ in model.toggle() }))
                    .toggleStyle(.switch)
                    .labelsHidden()
            }

            if model.connected {
                HStack(spacing: 16) {
                    Label(Self.rate(model.speed.up), systemImage: "arrow.up")
                    Label(Self.rate(model.speed.down), systemImage: "arrow.down")
                }
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)

                Picker("Mode", selection: Binding(get: { model.mode }, set: { model.setMode($0) })) {
                    Text("Rule").tag("rule")
                    Text("Global").tag("global")
                    Text("Direct").tag("direct")
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                ForEach(model.groups.filter { $0.name != "GLOBAL" || model.mode == "global" }) { g in
                    if g.selectable {
                        Picker(g.name, selection: Binding(get: { g.now }, set: { model.select(group: g.name, member: $0) })) {
                            ForEach(g.members, id: \.self) { Text($0).tag($0) }
                        }
                    } else {
                        HStack {
                            Text(g.name)
                            Spacer()
                            Text(g.now).foregroundStyle(.secondary)
                            Image(systemName: "gauge.with.dots.needle.67percent").foregroundStyle(.secondary)
                        }
                    }
                }
            }

            if let msg = model.message {
                Text(msg).font(.caption).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }

            Divider()
            Button("Edit Config…") { model.editConfig() }
            Button("Show Config in Finder") { model.revealConfig() }
            Button("Reload Config") { model.reload() }
            Button("Import Config…") { model.importConfig() }
            Menu("Export Config As") {
                Button("Clash / mihomo") { model.exportConfig(as: "clash", ext: "yaml") }
                Button("Surge") { model.exportConfig(as: "surge", ext: "conf") }
                Button("sing-box") { model.exportConfig(as: "sing-box", ext: "json") }
                Button("Share Links") { model.exportConfig(as: "links", ext: "txt") }
            }
            Button("Open Dashboard") { model.openDashboard() }
            if !model.extensionReady {
                Button("Install Extension") { model.installExtension() }
            }
            Divider()
            HStack {
                Text("core \(Core.version)").font(.caption2).foregroundStyle(.tertiary)
                Spacer()
                Button("Quit") { NSApplication.shared.terminate(nil) }
            }
        }
        .padding(12)
        .frame(width: 300)
    }

    private var statusText: String {
        switch model.status {
        case .connected: "Connected"
        case .connecting: "Connecting…"
        case .disconnecting: "Disconnecting…"
        case .reasserting: "Reconnecting…"
        case .disconnected: "Disconnected"
        case .invalid: "Not configured"
        @unknown default: "Unknown"
        }
    }

    static func rate(_ bytes: Int) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .binary) + "/s"
    }
}
