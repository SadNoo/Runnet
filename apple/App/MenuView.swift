import AppKit
import SwiftUI

/// The panel shown from the menu bar icon.
struct MenuView: View {
    enum Tab: String, CaseIterable, Identifiable {
        case overview, connections, alerts
        var id: Self { self }
    }

    @ObservedObject var model: AppModel
    @State var tab: Tab = .overview
    /// Group whose node list is open; nil = the tabs.
    @State var openGroup: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Header(model: model)
                .padding(.horizontal, 14).padding(.top, 12).padding(.bottom, 10)
            Divider()
            Group {
                if let name = openGroup, let g = model.group(name) {
                    NodePage(model: model, group: g) { openGroup = nil }
                } else {
                    tabs
                }
            }
            .frame(maxWidth: .infinity, alignment: .topLeading)
            if let msg = model.message {
                Divider()
                Text(msg)
                    .font(.caption).foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 14).padding(.vertical, 8)
            }
            Divider()
            Footer(model: model).padding(.horizontal, 10).padding(.vertical, 8)
        }
        .frame(width: 340)
        .onExitCommand {
            // Esc: back from a node list, else close the panel.
            if openGroup != nil { openGroup = nil } else { NSApp.keyWindow?.close() }
        }
    }

    @ViewBuilder private var tabs: some View {
        if model.connected {
            VStack(spacing: 0) {
                Picker("", selection: $tab) {
                    Text("Overview").tag(Tab.overview)
                    Text("Connections").tag(Tab.connections)
                    Text(model.alertCount > 0 ? "Alerts (\(model.alertCount))" : "Alerts").tag(Tab.alerts)
                }
                .pickerStyle(.segmented).labelsHidden()
                .padding(.horizontal, 14).padding(.vertical, 10)
                switch tab {
                case .overview: Overview(model: model) { openGroup = $0 }
                case .connections: ConnectionList(model: model)
                case .alerts: AlertList(model: model)
                }
            }
        } else {
            Disconnected(model: model)
        }
    }
}

// MARK: - Header

private struct Header: View {
    @ObservedObject var model: AppModel

    var body: some View {
        HStack(spacing: 10) {
            Image("MenuBarIcon").renderingMode(.template)
                .foregroundStyle(model.connected ? Color.accentColor : .secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text("Runnet").font(.headline)
                Text(statusText).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Toggle("", isOn: Binding(get: { model.connected || model.status == .connecting },
                                     set: { _ in model.toggle() }))
                .toggleStyle(.switch).labelsHidden()
        }
    }

    private var statusText: String {
        switch model.status {
        case .connected: String(localized: "Connected")
        case .connecting: String(localized: "Connecting…")
        case .disconnecting: String(localized: "Disconnecting…")
        case .reasserting: String(localized: "Reconnecting…")
        case .disconnected: String(localized: "Disconnected")
        case .invalid: String(localized: "Not configured")
        @unknown default: String(localized: "Unknown")
        }
    }
}

// MARK: - Overview

private struct Overview: View {
    @ObservedObject var model: AppModel
    let open: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if model.modes.count > 1 {
                Picker("", selection: Binding(get: { model.mode }, set: { model.setMode($0) })) {
                    ForEach(model.modes, id: \.self) { Text(modeName($0)).tag($0) }
                }
                .pickerStyle(.segmented).labelsHidden()
            }
            SpeedRow(up: model.speed.up, down: model.speed.down)
            if model.mode == "direct" {
                Card {
                    Label("All traffic goes direct", systemImage: "arrow.right.circle")
                        .foregroundStyle(.secondary)
                }
            } else if model.exits.isEmpty {
                Card { Text("No proxy groups in the config").foregroundStyle(.secondary) }
            } else {
                ForEach(model.exits) { g in
                    ExitCard(model: model, group: g) { open(g.name) }
                }
                HStack {
                    Spacer()
                    TestButton(model: model, names: model.exits.map(\.name), label: "Test exits")
                }
            }
        }
        .padding(.horizontal, 14).padding(.bottom, 12)
    }
}

func modeName(_ m: String) -> String {
    switch m {
    case "rule": String(localized: "Rule")
    case "global": String(localized: "Global")
    case "direct": String(localized: "Direct")
    default: m.capitalized
    }
}

private struct SpeedRow: View {
    let up: Int
    let down: Int
    var body: some View {
        HStack(spacing: 18) {
            Label(rate(up), systemImage: "arrow.up")
            Label(rate(down), systemImage: "arrow.down")
            Spacer()
        }
        .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
    }
}

/// A rounded box used for exits and list rows.
struct Card<Content: View>: View {
    @ViewBuilder let content: Content
    var body: some View {
        content
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 8).fill(Color.primary.opacity(0.05)))
    }
}

private struct ExitCard: View {
    @ObservedObject var model: AppModel
    let group: ControlAPI.Group
    let open: () -> Void

    var body: some View {
        Button(action: open) {
            Card {
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(group.name).font(.subheadline.weight(.semibold))
                            TypeBadge(type: group.type)
                        }
                        Text(path).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    }
                    Spacer()
                    DelayText(model: model, node: model.leaf(of: group.name))
                    Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    /// "Auto → hk-ss" for nested groups, else just the node.
    private var path: String {
        let leaf = model.leaf(of: group.name)
        return group.now == leaf ? leaf : "\(group.now) → \(leaf)"
    }
}

private struct TypeBadge: View {
    let type: String
    var body: some View {
        Text(label)
            .font(.caption2).foregroundStyle(.secondary)
            .padding(.horizontal, 5).padding(.vertical, 1)
            .background(Capsule().strokeBorder(Color.secondary.opacity(0.4)))
    }
    private var label: String {
        switch type {
        case "Selector": String(localized: "Manual")
        case "URLTest": String(localized: "Auto")
        case "Fallback": String(localized: "Fallback")
        default: type
        }
    }
}

struct DelayText: View {
    @ObservedObject var model: AppModel
    let node: String
    var body: some View {
        Group {
            if model.testing.contains(node) {
                ProgressView().controlSize(.small)
            } else if let ms = model.delay(of: node) {
                Text(ms == 0 ? String(localized: "Timeout") : "\(ms) ms")
                    .foregroundStyle(ms == 0 ? .red : ms < 150 ? .green : ms < 400 ? .orange : .red)
            } else {
                Text("—").foregroundStyle(.tertiary)
            }
        }
        .font(.caption.monospacedDigit())
        .frame(minWidth: 50, alignment: .trailing)
    }
}

private struct TestButton: View {
    @ObservedObject var model: AppModel
    let names: [String]
    let label: LocalizedStringKey
    var body: some View {
        Button {
            model.testDelays(names)
        } label: {
            if model.testing.isEmpty {
                Label(label, systemImage: "speedometer")
            } else {
                Label("Testing… \(model.testing.count) left", systemImage: "speedometer")
            }
        }
        .buttonStyle(.borderless).font(.caption)
        .disabled(!model.testing.isEmpty)
    }
}

// MARK: - Node list of one group

private struct NodePage: View {
    @ObservedObject var model: AppModel
    let group: ControlAPI.Group
    let back: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Button(action: back) { Label("Back", systemImage: "chevron.left") }
                    .buttonStyle(.borderless)
                Spacer()
                Text(group.name).font(.subheadline.weight(.semibold))
                TypeBadge(type: group.type)
                Spacer()
                TestButton(model: model, names: group.members, label: "Test")
            }
            if !group.selectable {
                Text("Chosen automatically by delay tests.").font(.caption).foregroundStyle(.secondary)
            }
            ScrollView {
                VStack(spacing: 4) {
                    ForEach(group.members, id: \.self) { m in
                        NodeRow(model: model, group: group, member: m)
                    }
                }
            }
            .frame(height: min(CGFloat(group.members.count) * 44, 360))
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
    }
}

private struct NodeRow: View {
    @ObservedObject var model: AppModel
    let group: ControlAPI.Group
    let member: String

    var body: some View {
        let isCurrent = group.now == member
        let isGroup = model.group(member) != nil
        Button {
            if group.selectable && !isCurrent { model.select(group: group.name, member: member) }
        } label: {
            HStack(spacing: 8) {
                Image(systemName: isCurrent ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(isCurrent ? Color.accentColor : Color.secondary.opacity(0.5))
                VStack(alignment: .leading, spacing: 1) {
                    Text(member).lineLimit(1)
                    if isGroup {
                        Text("→ \(model.leaf(of: member))").font(.caption2).foregroundStyle(.secondary)
                    } else if let t = model.snapshot.proxies[member]?.type {
                        Text(t).font(.caption2).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                DelayText(model: model, node: model.leaf(of: member))
            }
            .padding(.horizontal, 8).padding(.vertical, 6)
            .background(RoundedRectangle(cornerRadius: 6).fill(isCurrent ? Color.accentColor.opacity(0.12) : .clear))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!group.selectable)
    }
}

// MARK: - Connections

private struct ConnectionList: View {
    @ObservedObject var model: AppModel
    @State private var expanded: String?

    var body: some View {
        if model.recent.isEmpty {
            Text("No connections yet").foregroundStyle(.secondary)
                .frame(maxWidth: .infinity).padding(.vertical, 30)
        } else {
            ScrollView {
                LazyVStack(spacing: 4) {
                    ForEach(model.recent) { r in
                        ConnectionRow(r: r, expanded: expanded == r.id)
                            .onTapGesture { expanded = expanded == r.id ? nil : r.id }
                    }
                }
                .padding(.horizontal, 14).padding(.bottom, 12)
            }
            // A ScrollView in a menu bar window has no height of its own.
            .frame(height: min(CGFloat(model.recent.count) * 48 + (expanded == nil ? 12 : 80), 380))
        }
    }
}

private struct ConnectionRow: View {
    let r: AppModel.RecentConnection
    let expanded: Bool

    var body: some View {
        let m = r.conn.metadata
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                AppIcon(path: m.processPath)
                VStack(alignment: .leading, spacing: 1) {
                    Text(m.host.isEmpty ? m.destinationIP : m.host).lineLimit(1).truncationMode(.middle)
                    Text(appName).font(.caption2).foregroundStyle(.secondary)
                }
                Spacer()
                Text(r.conn.chains.first ?? "").font(.caption)
                    .foregroundStyle(r.conn.chains.first == "DIRECT" ? .secondary : Color.accentColor)
                    .lineLimit(1)
            }
            if expanded {
                VStack(alignment: .leading, spacing: 2) {
                    detail("Route", r.conn.chains.reversed().joined(separator: " → "))
                    detail("Rule", r.conn.rulePayload.isEmpty ? r.conn.rule : "\(r.conn.rule) (\(r.conn.rulePayload))")
                    detail("Protocol", "\(m.network.uppercased()) :\(m.destinationPort) · \(m.type)")
                    detail("Traffic", "↑ \(bytes(r.conn.upload))  ↓ \(bytes(r.conn.download))")
                }
                .font(.caption2).padding(.leading, 26)
            }
        }
        .padding(8)
        .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.04)))
        .opacity(r.closedAt == nil ? 1 : 0.5)
        .contentShape(Rectangle())
    }

    private var appName: String {
        let p = r.conn.metadata.process ?? ""
        return p.isEmpty ? String(localized: "Unknown app") : p
    }

    private func detail(_ k: LocalizedStringKey, _ v: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(k).foregroundStyle(.secondary).frame(width: 52, alignment: .leading)
            Text(v).textSelection(.enabled)
        }
    }
}

/// The app's icon from its executable path, or a generic one.
private struct AppIcon: View {
    let path: String?
    var body: some View {
        Image(nsImage: icon).resizable().frame(width: 18, height: 18)
    }
    private var icon: NSImage {
        if let path, !path.isEmpty, let app = bundle(of: path) {
            return NSWorkspace.shared.icon(forFile: app)
        }
        return NSImage(systemSymbolName: "app.dashed", accessibilityDescription: nil) ?? NSImage()
    }
    /// `/Applications/Foo.app/Contents/MacOS/Foo` -> `/Applications/Foo.app`.
    private func bundle(of path: String) -> String? {
        guard let r = path.range(of: ".app/", options: .backwards) else {
            return FileManager.default.fileExists(atPath: path) ? path : nil
        }
        return String(path[..<r.lowerBound]) + ".app"
    }
}

// MARK: - Alerts

private struct AlertList: View {
    @ObservedObject var model: AppModel

    var body: some View {
        if model.alerts.isEmpty {
            Label("No warnings or errors", systemImage: "checkmark.seal")
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity).padding(.vertical, 30)
        } else {
            VStack(spacing: 6) {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 4) {
                        ForEach(model.alerts) { a in
                            HStack(alignment: .top, spacing: 8) {
                                Image(systemName: a.level == "error" ? "xmark.octagon.fill" : "exclamationmark.triangle.fill")
                                    .foregroundStyle(a.level == "error" ? .red : .orange)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(a.text).font(.caption).textSelection(.enabled)
                                        .fixedSize(horizontal: false, vertical: true)
                                    Text(a.time, style: .time).font(.caption2).foregroundStyle(.secondary)
                                }
                            }
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.04)))
                        }
                    }
                }
                .frame(height: min(CGFloat(model.alerts.count) * 62, 360))
                HStack {
                    Spacer()
                    Button("Clear") { model.clearAlerts() }.buttonStyle(.borderless).font(.caption)
                }
            }
            .padding(.horizontal, 14).padding(.bottom, 10)
        }
    }
}

// MARK: - Disconnected

private struct Disconnected: View {
    @ObservedObject var model: AppModel
    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: "power.circle").font(.system(size: 30)).foregroundStyle(.tertiary)
            Text("Turn on Runnet to see exits, connections and alerts.")
                .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
            if !model.extensionReady {
                Button("Install Extension") { model.installExtension() }
            }
        }
        .frame(maxWidth: .infinity).padding(.vertical, 24).padding(.horizontal, 14)
    }
}

// MARK: - Footer

private struct Footer: View {
    @ObservedObject var model: AppModel
    @AppStorage("menuBarShowsSpeed") private var showsSpeed = true

    var body: some View {
        HStack(spacing: 2) {
            Button { model.copyProxyCommand() } label: { Image(systemName: "terminal") }
                .help("Copy terminal proxy command")
                .disabled(model.proxyCommand == nil)
            Button { model.refreshNow() } label: { Image(systemName: "arrow.clockwise") }
                .help("Refresh")
                .disabled(!model.connected)
            Menu {
                Button("Edit Config…") { model.editConfig() }
                Button("Show Config in Finder") { model.revealConfig() }
                Button("Reload Config") { model.reload() }
                Divider()
                Button("Import Config…") { model.importConfig() }
                Menu("Export Config As") {
                    Button("Clash / mihomo") { model.exportConfig(as: "clash", ext: "yaml") }
                    Button("Surge") { model.exportConfig(as: "surge", ext: "conf") }
                    Button("sing-box") { model.exportConfig(as: "sing-box", ext: "json") }
                    Button("Share Links") { model.exportConfig(as: "links", ext: "txt") }
                }
                Divider()
                Button("Open Dashboard") { model.openDashboard() }
                Toggle("Show Speed in Menu Bar", isOn: $showsSpeed)
            } label: {
                Image(systemName: "gearshape")
            }
            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
            .help("Config and settings")
            Spacer()
            if let t = model.toast {
                Text(t).font(.caption).foregroundStyle(.secondary).transition(.opacity)
            } else {
                Text("core \(Core.version)").font(.caption2).foregroundStyle(.tertiary)
            }
            Spacer()
            Button { NSApplication.shared.terminate(nil) } label: { Image(systemName: "power") }
                .help("Quit Runnet (the VPN keeps its current state)")
        }
        .buttonStyle(.borderless)
        .imageScale(.medium)
    }
}

// MARK: - Formatting

func rate(_ bytesPerSecond: Int) -> String { bytes(bytesPerSecond) + "/s" }

func bytes(_ n: Int) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(n), countStyle: .binary)
}

#if DEBUG
#Preview("Overview") { MenuView(model: .preview(.connected)) }
#Preview("Nodes") { MenuView(model: .preview(.connected), openGroup: "Proxy") }
#Preview("Connections") { MenuView(model: .preview(.connected), tab: .connections) }
#Preview("Alerts") { MenuView(model: .preview(.connected), tab: .alerts) }
#Preview("Disconnected") { MenuView(model: .preview(.disconnected)) }
#endif
