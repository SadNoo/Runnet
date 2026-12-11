import AppKit
import SwiftUI

/// The panel shown from the menu bar icon: Overview, Connections (with the
/// core's warnings and errors under the Errors filter) and Tailnet.
struct MenuView: View {
    enum Tab: Hashable { case overview, connections, tailnet }

    @ObservedObject var model: AppModel
    @State var tab: Tab = .overview
    /// Group whose node list is open; nil = the tabs.
    @State var openGroup: String?
    @State var filter: ConnectionFilter = .all
    /// Connection whose details are shown on the Connections tab.
    @State var expanded: String?

    static let width: CGFloat = 380

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Header(model: model)
            if let name = openGroup, let g = model.group(name) {
                NodePage(model: model, group: g) { openGroup = nil }
            } else {
                TabBar(tab: $tab)
                page
            }
            if let msg = model.message {
                Text(msg)
                    .font(.caption).foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
            Divider()
            Footer(model: model)
        }
        .padding(14)
        .frame(width: Self.width)
        .onExitCommand {
            // Esc: back from a node list, else close the panel.
            if openGroup != nil { openGroup = nil } else { NSApp.keyWindow?.close() }
        }
    }

    @ViewBuilder private var page: some View {
        switch tab {
        case .tailnet:
            TailnetPage(model: model)
        case _ where !model.connected:
            Disconnected(model: model)
        case .overview:
            Overview(model: model, filter: $filter, open: { openGroup = $0 }, showTailnet: { tab = .tailnet }) { id in
                expanded = id
                tab = .connections
            }
        case .connections:
            ConnectionsPage(model: model, filter: $filter, expanded: $expanded)
        }
    }
}

// MARK: - Shared pieces

/// Rounded background used by cards and lists.
private struct Panel<Content: View>: View {
    var padding: CGFloat = 10
    @ViewBuilder let content: Content
    var body: some View {
        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 11, style: .continuous).fill(Color.primary.opacity(0.05)))
    }
}

/// Small upper-case caption ("PROXY · AUTO").
private struct Caption: View {
    let text: String
    var body: some View {
        Text(text.uppercased())
            .font(.system(size: 10, weight: .semibold)).tracking(0.5)
            .foregroundStyle(.secondary).lineLimit(1)
    }
}

func delayColor(_ ms: Int) -> Color {
    ms == 0 ? .red : ms < 150 ? .green : ms < 400 ? .orange : .red
}

func modeName(_ m: String) -> String {
    switch m {
    case "rule": String(localized: "Rule")
    case "global": String(localized: "Global")
    case "direct": String(localized: "Direct")
    default: m.capitalized
    }
}

private func groupTypeName(_ type: String) -> String {
    switch type {
    case "Selector": String(localized: "Manual")
    case "URLTest": String(localized: "Auto")
    case "Fallback": String(localized: "Fallback")
    default: type
    }
}

/// "🇭🇰 香港 01"; "Direct" for DIRECT.
private func nodeTitle(_ name: String) -> String {
    switch name {
    case "DIRECT": String(localized: "Direct")
    case "REJECT": String(localized: "Reject")
    default: Region.display(name)
    }
}

struct DelayText: View {
    @ObservedObject var model: AppModel
    let node: String
    var body: some View {
        Group {
            if model.testing.contains(node) {
                ProgressView().controlSize(.mini)
            } else if let ms = model.delay(of: node) {
                Text(ms == 0 ? String(localized: "Timeout") : "\(ms) ms").foregroundStyle(delayColor(ms))
            } else {
                Text("—").foregroundStyle(.tertiary)
            }
        }
        .font(.caption.monospacedDigit())
    }
}

private struct TestButton: View {
    @ObservedObject var model: AppModel
    let names: [String]
    var body: some View {
        Button {
            model.testDelays(names)
        } label: {
            HStack(spacing: 3) {
                Image(systemName: "bolt.fill")
                Text(model.testing.isEmpty ? String(localized: "Test") : String(localized: "\(model.testing.count) left"))
            }
            .font(.caption.weight(.semibold))
        }
        .buttonStyle(.borderless)
        .disabled(!model.testing.isEmpty || names.isEmpty)
    }
}

private struct Chip: Identifiable {
    let id: String
    let label: String
}

/// Horizontal row of capsule chips with one selected.
private struct Chips: View {
    let items: [Chip]
    let selected: String
    let pick: (String) -> Void
    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 3) {
                ForEach(items) { item in
                    Button { pick(item.id) } label: {
                        Text(item.label)
                            .font(.caption.weight(.medium)).lineLimit(1)
                            .padding(.horizontal, 10).padding(.vertical, 4)
                            .frame(minWidth: 52)
                            .background(Capsule().fill(item.id == selected ? Color.accentColor.opacity(0.18) : .clear))
                            .foregroundStyle(item.id == selected ? Color.accentColor : .primary)
                            .contentShape(Capsule())
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(3)
        }
        .background(Capsule().fill(Color.primary.opacity(0.05)))
    }
}

/// Full-width segmented tabs (the system segmented control only fits its content).
private struct TabBar: View {
    @Binding var tab: MenuView.Tab
    var body: some View {
        HStack(spacing: 2) {
            item(.overview, String(localized: "Overview"))
            item(.connections, String(localized: "Connections"))
            item(.tailnet, String(localized: "Tailnet"))
        }
        .padding(2)
        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Color.primary.opacity(0.06)))
    }

    private func item(_ t: MenuView.Tab, _ label: String) -> some View {
        Button { tab = t } label: {
            Text(label)
                .font(.system(size: 12, weight: .medium))
                .frame(maxWidth: .infinity).padding(.vertical, 4)
                .background(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .fill(tab == t ? Color(nsColor: .controlBackgroundColor) : .clear)
                        .shadow(color: .black.opacity(tab == t ? 0.15 : 0), radius: 1, y: 0.5)
                )
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Header

private struct Header: View {
    @ObservedObject var model: AppModel

    var body: some View {
        HStack(spacing: 9) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable().frame(width: 32, height: 32)
            VStack(alignment: .leading, spacing: 1) {
                Text("Runnet").font(.system(size: 15, weight: .bold))
                HStack(spacing: 4) {
                    Circle().fill(model.connected ? Color.green : Color.secondary.opacity(0.5)).frame(width: 7, height: 7)
                    Text(statusText).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            Spacer(minLength: 4)
            if model.modes.count > 1 {
                Picker("", selection: Binding(get: { model.mode }, set: { model.setMode($0) })) {
                    ForEach(model.modes, id: \.self) { Text(modeName($0)).tag($0) }
                }
                .pickerStyle(.segmented).labelsHidden().controlSize(.small).fixedSize()
                .disabled(!model.connected)
            }
            Toggle("", isOn: Binding(get: { model.connected || model.status == .connecting },
                                     set: { _ in model.toggle() }))
                .toggleStyle(.switch).labelsHidden().controlSize(.small)
                .help(model.connected ? LocalizedStringKey("Turn off the VPN") : LocalizedStringKey("Turn on the VPN"))
        }
    }

    private var statusText: String {
        switch model.status {
        case .connected: String(localized: "Connected") + " · " + modeName(model.mode)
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
    @Binding var filter: ConnectionFilter
    let open: (String) -> Void
    let showTailnet: () -> Void
    let showConnection: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            exits
            if let g = model.exits.first, g.selectable, !model.regions(of: g).isEmpty {
                RegionChips(model: model, group: g)
            }
            SpeedRow(model: model)
            ConnectionBox(model: model, filter: $filter, limit: 5, title: String(localized: "Recent Connections"),
                          tap: showConnection)
        }
    }

    @ViewBuilder private var exits: some View {
        let exits = model.exits
        if model.mode == "direct" || exits.isEmpty {
            HStack(alignment: .top, spacing: 8) {
                Panel(padding: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        Caption(text: modeName(model.mode))
                        Label(model.mode == "direct" ? LocalizedStringKey("All traffic goes direct") : LocalizedStringKey("No proxy groups in the config"),
                              systemImage: "arrow.right.circle")
                            .font(.subheadline.weight(.semibold))
                    }
                }
                TailnetCard(model: model, action: showTailnet).frame(width: 150)
            }
        } else {
            HStack(alignment: .top, spacing: 8) {
                PrimaryExit(model: model, group: exits[0]) { open(exits[0].name) }
                VStack(spacing: 8) {
                    if exits.count > 1 {
                        SmallExit(model: model, group: exits[1]) { open(exits[1].name) }
                    }
                    TailnetCard(model: model, action: showTailnet)
                }
                .frame(width: 158)
            }
            .fixedSize(horizontal: false, vertical: true)
            ForEach(exits.dropFirst(2)) { g in
                SmallExit(model: model, group: g) { open(g.name) }
            }
        }
    }
}

/// The main exit: big, tinted, with a delay bar.
private struct PrimaryExit: View {
    @ObservedObject var model: AppModel
    let group: ControlAPI.Group
    let open: () -> Void

    var body: some View {
        let leaf = model.leaf(of: group.name)
        let ms = model.delay(of: leaf)
        Button(action: open) {
            VStack(alignment: .leading, spacing: 7) {
                HStack {
                    Caption(text: "\(group.name) · \(groupTypeName(group.type))")
                    Spacer()
                    Image(systemName: "chevron.right").font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
                }
                Text(nodeTitle(leaf))
                    .font(.system(size: 19, weight: .bold)).lineLimit(1).minimumScaleFactor(0.6)
                GeometryReader { geo in
                    ZStack(alignment: .leading) {
                        Capsule().fill(Color.primary.opacity(0.08))
                        Capsule().fill(ms.map(delayColor) ?? Color.secondary)
                            .frame(width: geo.size.width * barFraction(ms))
                    }
                }
                .frame(height: 4)
                Text(meta(leaf: leaf, ms: ms))
                    .font(.caption.monospacedDigit()).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                Spacer(minLength: 0)
            }
            .padding(12)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(LinearGradient(colors: [Color.accentColor.opacity(0.20), Color.accentColor.opacity(0.05)],
                                         startPoint: .topLeading, endPoint: .bottomTrailing))
            )
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Color.accentColor.opacity(0.25)))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("Choose a node")
    }

    /// Fuller bar = faster; an empty bar for timeouts and untested nodes.
    private func barFraction(_ ms: Int?) -> CGFloat {
        guard let ms, ms > 0 else { return 0.04 }
        return max(0.08, 1 - CGFloat(min(ms, 600)) / 650)
    }

    private func meta(leaf: String, ms: Int?) -> String {
        let d = ms.map { $0 == 0 ? String(localized: "Timeout") : "\($0) ms" } ?? "—"
        let path = group.now == leaf ? group.name : "\(group.now) → \(leaf)"
        return "\(d) · \(path)"
    }
}

private struct SmallExit: View {
    @ObservedObject var model: AppModel
    let group: ControlAPI.Group
    let open: () -> Void

    var body: some View {
        let leaf = model.leaf(of: group.name)
        Button(action: open) {
            Panel(padding: 9) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack {
                        Caption(text: group.name)
                        Spacer()
                        DelayText(model: model, node: leaf)
                    }
                    Text(nodeTitle(leaf)).font(.system(size: 14, weight: .semibold)).lineLimit(1).minimumScaleFactor(0.7)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

private struct TailnetCard: View {
    @ObservedObject var model: AppModel
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Panel(padding: 9) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack {
                        Caption(text: "Tailscale")
                        Spacer()
                        Text(state).font(.caption).foregroundStyle(.secondary)
                    }
                    Text(detail).font(.system(size: 13, weight: .semibold)).lineLimit(1).minimumScaleFactor(0.7)
                        .foregroundStyle(model.tailnet == nil ? .secondary : .primary)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var state: String {
        guard let t = model.tailnet else {
            return model.tailscaleConfigured ? String(localized: "Starting") : String(localized: "Off")
        }
        guard t.running else {
            return t.state == "NeedsLogin" ? String(localized: "Sign in") : String(localized: "Starting")
        }
        guard let p = t.nearest else { return String(localized: "\(t.online.count) online") }
        return p.relay == nil ? String(localized: "Direct") : "DERP"
    }

    private var detail: String {
        guard let t = model.tailnet, t.running else {
            if model.tailnet?.state == "NeedsLogin" { return String(localized: "Tap to sign in") }
            return model.tailscaleConfigured ? "…" : String(localized: "Tap to turn on")
        }
        guard let p = t.nearest, let ms = p.latency else { return t.ip }
        return "\(p.name) · \(ms) ms"
    }
}

private struct RegionChips: View {
    @ObservedObject var model: AppModel
    let group: ControlAPI.Group

    var body: some View {
        let regions = model.regions(of: group)
        let hasAuto = model.autoMember(of: group) != nil
        let items = (hasAuto ? [Chip(id: "", label: String(localized: "Auto"))] : [])
            + regions.map { Chip(id: $0.code, label: $0.label) }
        Chips(items: items, selected: model.currentRegion(of: group)?.code ?? (hasAuto ? "" : "?")) { code in
            model.choose(region: Region.all.first { $0.code == code }, in: group)
        }
        .help("Switch \(group.name) to the fastest node of a region")
    }
}

private struct SpeedRow: View {
    @ObservedObject var model: AppModel

    var body: some View {
        Panel(padding: 9) {
            HStack(spacing: 12) {
                Label(rate(model.speed.down), systemImage: "arrow.down").foregroundStyle(.green)
                Label(rate(model.speed.up), systemImage: "arrow.up").foregroundStyle(.purple)
                Spacer(minLength: 4)
                Sparkline(values: model.speedHistory).frame(width: 96, height: 20)
                TestButton(model: model, names: testNames)
            }
            .font(.caption.weight(.semibold).monospacedDigit())
            .labelStyle(TightLabel())
            .lineLimit(1)
        }
    }

    /// Every node the overview's exits can use.
    private var testNames: [String] {
        model.exits.flatMap { [$0.name] + $0.members }
    }
}

private struct TightLabel: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 2) { configuration.icon; configuration.title }
    }
}

private struct Sparkline: View {
    let values: [Int]
    var body: some View {
        GeometryReader { geo in
            let peak = CGFloat(max(values.max() ?? 0, 1))
            let n = max(values.count - 1, 1)
            Path { p in
                for (i, v) in values.enumerated() {
                    let pt = CGPoint(x: geo.size.width * CGFloat(i) / CGFloat(n),
                                     y: geo.size.height - 1 - (geo.size.height - 2) * CGFloat(v) / peak)
                    i == 0 ? p.move(to: pt) : p.addLine(to: pt)
                }
            }
            .stroke(Color.teal, style: StrokeStyle(lineWidth: 1.4, lineCap: .round, lineJoin: .round))
        }
    }
}

// MARK: - Node list of one group

private struct NodePage: View {
    @ObservedObject var model: AppModel
    let group: ControlAPI.Group
    let back: () -> Void
    /// Region filter: nil = all.
    @State private var region: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Button(action: back) { Label("Back", systemImage: "chevron.left") }
                    .buttonStyle(.borderless)
                Spacer()
                Text(group.name).font(.subheadline.weight(.semibold))
                Text("· \(groupTypeName(group.type))").font(.caption).foregroundStyle(.secondary)
                Spacer()
                TestButton(model: model, names: group.members)
            }
            let regions = model.regions(of: group)
            if !regions.isEmpty {
                Chips(items: [Chip(id: "", label: String(localized: "All"))] + regions.map { Chip(id: $0.code, label: $0.label) },
                      selected: region ?? "") { region = $0.isEmpty ? nil : $0 }
            }
            if !group.selectable {
                Text("Chosen automatically by delay tests.").font(.caption).foregroundStyle(.secondary)
            }
            let members = shown
            Panel(padding: 4) {
                ScrollView {
                    VStack(spacing: 2) {
                        ForEach(members, id: \.self) { m in
                            NodeRow(model: model, group: group, member: m)
                        }
                    }
                }
                .frame(height: min(CGFloat(members.count) * 46, 380))
            }
        }
    }

    private var shown: [String] {
        guard let region else { return group.members }
        return group.members.filter { Region.of($0)?.code == region }
    }
}

private struct NodeRow: View {
    @ObservedObject var model: AppModel
    let group: ControlAPI.Group
    let member: String

    var body: some View {
        let isCurrent = group.now == member
        let sub = model.group(member).map { "\(groupTypeName($0.type)) → \(nodeTitle(model.leaf(of: member)))" }
            ?? model.snapshot.proxies[member]?.type ?? ""
        Button {
            if group.selectable && !isCurrent { model.select(group: group.name, member: member) }
        } label: {
            HStack(spacing: 9) {
                Image(systemName: isCurrent ? "largecircle.fill.circle" : "circle")
                    .foregroundStyle(isCurrent ? Color.accentColor : Color.secondary.opacity(0.5))
                VStack(alignment: .leading, spacing: 1) {
                    Text(nodeTitle(member)).fontWeight(.semibold).lineLimit(1)
                    if !sub.isEmpty { Text(sub).font(.caption).foregroundStyle(.secondary).lineLimit(1) }
                }
                Spacer()
                DelayText(model: model, node: model.leaf(of: member))
            }
            .padding(.horizontal, 8).padding(.vertical, 6)
            .background(RoundedRectangle(cornerRadius: 8).fill(isCurrent ? Color.accentColor.opacity(0.14) : .clear))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!group.selectable)
    }
}

// MARK: - Connections and errors

enum ConnectionFilter: Hashable { case all, proxy, errors }

/// Header, filter chips and rows; used on the overview (first `limit`
/// rows) and the Connections tab (all rows, expandable).
private struct ConnectionBox: View {
    @ObservedObject var model: AppModel
    @Binding var filter: ConnectionFilter
    var limit: Int?
    let title: String
    var expanded: Binding<String?>?
    var tap: ((String) -> Void)?

    var body: some View {
        Panel(padding: 10) {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text(title).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                    Spacer()
                    if filter == .errors {
                        Button("Clear") { model.clearAlerts() }
                            .buttonStyle(.borderless).font(.caption).disabled(model.alerts.isEmpty)
                    } else {
                        Button { model.connectionsPaused.toggle() } label: {
                            Image(systemName: model.connectionsPaused ? "play.fill" : "pause.fill")
                        }
                        .buttonStyle(.borderless).font(.caption)
                        .help(model.connectionsPaused ? LocalizedStringKey("Resume") : LocalizedStringKey("Pause"))
                    }
                }
                FilterBar(filter: $filter, errors: model.alerts.count)
                content
            }
        }
    }

    @ViewBuilder private var content: some View {
        if filter == .errors {
            let alerts = limit.map { Array(model.alerts.prefix($0)) } ?? model.alerts
            if alerts.isEmpty {
                empty("No warnings or errors", icon: "checkmark.seal")
            } else {
                rows(count: alerts.count, estimate: 46) {
                    ForEach(alerts) { AlertRow(alert: $0) }
                }
            }
        } else {
            let all = model.recent.filter { filter == .all || $0.conn.viaProxy }
            let shown = limit.map { Array(all.prefix($0)) } ?? all
            if shown.isEmpty {
                empty(filter == .all ? LocalizedStringKey("No connections yet") : LocalizedStringKey("No proxied connections"),
                      icon: "network")
            } else {
                rows(count: shown.count, estimate: 40) {
                    ForEach(shown) { r in
                        let open = expanded?.wrappedValue == r.id
                        ConnectionRow(r: r, expanded: open)
                            .onTapGesture {
                                if let expanded { expanded.wrappedValue = open ? nil : r.id } else { tap?(r.id) }
                            }
                    }
                }
            }
        }
    }

    /// A plain stack on the overview; a scroll view with a fixed height on the tab
    /// (a ScrollView in a menu bar window has no height of its own).
    @ViewBuilder private func rows<C: View>(count: Int, estimate: CGFloat, @ViewBuilder _ c: () -> C) -> some View {
        if limit != nil {
            VStack(spacing: 0) { c() }
        } else {
            ScrollView { LazyVStack(spacing: 0) { c() } }
                .frame(height: min(CGFloat(count) * estimate + (expanded?.wrappedValue == nil ? 0 : 70), 400))
        }
    }

    private func empty(_ text: LocalizedStringKey, icon: String) -> some View {
        Label(text, systemImage: icon)
            .font(.caption).foregroundStyle(.secondary)
            .frame(maxWidth: .infinity).padding(.vertical, 18)
    }
}

private struct FilterBar: View {
    @Binding var filter: ConnectionFilter
    let errors: Int

    var body: some View {
        HStack(spacing: 2) {
            chip(.all, String(localized: "All"))
            chip(.proxy, String(localized: "Proxy"))
            chip(.errors, errors > 0 ? String(localized: "Errors \(errors)") : String(localized: "Errors"),
                 tint: errors > 0 ? .red : nil)
            Spacer()
        }
    }

    private func chip(_ f: ConnectionFilter, _ label: String, tint: Color? = nil) -> some View {
        Button { filter = f } label: {
            Text(label)
                .font(.caption.weight(.semibold))
                .padding(.horizontal, 9).padding(.vertical, 3)
                .background(RoundedRectangle(cornerRadius: 6).fill(filter == f ? Color.primary.opacity(0.1) : .clear))
                .foregroundStyle(tint ?? (filter == f ? Color.primary : Color.secondary))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

private struct ConnectionsPage: View {
    @ObservedObject var model: AppModel
    @Binding var filter: ConnectionFilter
    @Binding var expanded: String?

    var body: some View {
        let active = model.recent.filter { $0.closedAt == nil }.count
        ConnectionBox(model: model, filter: $filter, limit: nil,
                      title: String(localized: "Connections · \(active) active"), expanded: $expanded)
    }
}

extension ControlAPI.Connection {
    var viaProxy: Bool { !["DIRECT", "REJECT"].contains(chains.first ?? "DIRECT") }
}

private struct ConnectionRow: View {
    let r: AppModel.RecentConnection
    let expanded: Bool

    var body: some View {
        let m = r.conn.metadata
        let exit = r.conn.chains.first ?? ""
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 9) {
                AppIcon(name: appName, path: m.processPath)
                VStack(alignment: .leading, spacing: 1) {
                    Text(appName).font(.system(size: 12, weight: .semibold)).lineLimit(1)
                    Text(m.host.isEmpty ? m.destinationIP : m.host)
                        .font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 6)
                Text(nodeTitle(exit)).font(.caption).lineLimit(1)
                    .foregroundStyle(r.conn.viaProxy ? .primary : .secondary)
            }
            if expanded {
                VStack(alignment: .leading, spacing: 2) {
                    detail("Route", r.conn.chains.reversed().map(nodeTitle).joined(separator: " → "))
                    detail("Rule", r.conn.rulePayload.isEmpty ? r.conn.rule : "\(r.conn.rule) (\(r.conn.rulePayload))")
                    detail("Protocol", "\(m.network.uppercased()) :\(m.destinationPort) · \(m.type)")
                    detail("Traffic", "↑ \(bytes(r.conn.upload))  ↓ \(bytes(r.conn.download))")
                }
                .font(.caption2).padding(.leading, 33).padding(.bottom, 4)
            }
        }
        .padding(.vertical, 5)
        .opacity(r.closedAt == nil ? 1 : 0.45)
        .contentShape(Rectangle())
    }

    private var appName: String {
        let p = r.conn.metadata.process ?? ""
        return p.isEmpty ? String(localized: "Unknown app") : p
    }

    private func detail(_ k: LocalizedStringKey, _ v: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(k).foregroundStyle(.secondary).frame(width: 44, alignment: .leading)
            Text(v).textSelection(.enabled)
        }
    }
}

private struct AlertRow: View {
    let alert: AppModel.Alert
    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: alert.level == "error" ? "xmark.octagon.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(alert.level == "error" ? .red : .orange)
                .font(.caption)
            VStack(alignment: .leading, spacing: 2) {
                Text(alert.text).font(.caption).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                Text(alert.time, style: .time).font(.caption2).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 5)
    }
}

/// The app's own icon when it is installed, else a tile with its initial.
private struct AppIcon: View {
    let name: String
    let path: String?

    var body: some View {
        if let app = bundle {
            Image(nsImage: NSWorkspace.shared.icon(forFile: app)).resizable().frame(width: 24, height: 24)
        } else {
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .fill(tint)
                .frame(width: 24, height: 24)
                .overlay(Text(name.prefix(1).uppercased()).font(.system(size: 12, weight: .bold)).foregroundStyle(.white))
        }
    }

    /// `/Applications/Foo.app/Contents/MacOS/Foo` -> `/Applications/Foo.app`, if it exists.
    private var bundle: String? {
        guard let path, !path.isEmpty, let r = path.range(of: ".app/", options: .backwards) else { return nil }
        let app = String(path[..<r.lowerBound]) + ".app"
        return FileManager.default.fileExists(atPath: app) ? app : nil
    }

    /// A stable color per app name.
    private var tint: Color {
        let colors: [Color] = [.blue, .teal, .green, .orange, .pink, .purple, .indigo, .gray]
        let sum = name.unicodeScalars.reduce(0) { $0 + Int($1.value) }
        return colors[sum % colors.count]
    }
}

// MARK: - Tailnet

/// The built-in Tailscale node: sign-in, this Mac and the other devices.
private struct TailnetPage: View {
    @ObservedObject var model: AppModel

    var body: some View {
        if let t = model.tailnet {
            switch t.state {
            case "Running": running(t)
            case "NeedsLogin":
                Notice(icon: "person.crop.circle.badge.questionmark", title: "Sign in to Tailscale",
                       text: "Sign in once in the browser; this Mac then joins your tailnet and signs in by itself on every start.") {
                    Button("Sign in to Tailscale") { model.signInToTailscale() }
                        .controlSize(.small).keyboardShortcut(.defaultAction)
                }
            case "NeedsMachineAuth":
                Notice(icon: "hourglass", title: "Waiting for approval",
                       text: "An admin of the tailnet needs to approve this device.") { EmptyView() }
            default:
                Notice(icon: "point.3.connected.trianglepath.dotted", title: "Connecting to Tailscale…",
                       text: "") { ProgressView().controlSize(.small) }
            }
        } else if !model.tailscaleConfigured {
            Notice(icon: "point.3.connected.trianglepath.dotted", title: "Tailscale is off",
                   text: "Runnet has Tailscale built in: your devices are reachable by IP and MagicDNS name next to your proxy rules. Turning it on adds `tailscale:` to the config and opens the sign-in page.") {
                Button("Turn On Tailscale") { model.enableTailscale() }.controlSize(.small)
            }
        } else if !model.connected {
            Notice(icon: "power.circle", title: "Tailscale starts with the VPN",
                   text: "Turn on the switch above to connect to your tailnet.") { EmptyView() }
        } else {
            Notice(icon: "point.3.connected.trianglepath.dotted", title: "Connecting to Tailscale…",
                   text: "") { ProgressView().controlSize(.small) }
        }
    }

    @ViewBuilder private func running(_ t: AppModel.Tailnet) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Panel(padding: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Caption(text: String(localized: "This Mac · \(t.deviceName)"))
                        Spacer()
                        Text("Signed in · \(t.login)").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                    HStack {
                        Text(t.ip).font(.system(size: 15, weight: .bold).monospacedDigit()).textSelection(.enabled)
                        Spacer()
                        Text(t.magicDNS ? LocalizedStringKey("MagicDNS on") : LocalizedStringKey("MagicDNS off"))
                            .font(.caption).foregroundStyle(.secondary)
                        Text("· Exit node: \(t.exitNode ?? String(localized: "none"))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            Panel(padding: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack {
                        Text("Peers · \(t.online.count) online").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        Spacer()
                        if !t.sample {
                            Button("Sign Out") { model.signOutOfTailscale() }
                                .buttonStyle(.borderless).font(.caption)
                                .help("Sign out of Tailscale and forget the saved login")
                        }
                    }
                    .padding(.bottom, 4)
                    if t.peers.isEmpty {
                        Text("No other devices in this tailnet yet.").font(.caption).foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity).padding(.vertical, 12)
                    } else if t.peers.count > 7 {
                        ScrollView { VStack(spacing: 0) { ForEach(t.peers) { PeerRow(peer: $0) } } }
                            .frame(height: 7 * 40)
                    } else {
                        ForEach(t.peers) { PeerRow(peer: $0) }
                    }
                }
            }
            if t.sample {
                Text("Preview with sample data.")
                    .font(.caption2).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity).multilineTextAlignment(.center)
            }
        }
    }
}

/// Icon, title, text and an action, centered in a panel.
private struct Notice<Action: View>: View {
    let icon: String
    let title: LocalizedStringKey
    let text: LocalizedStringKey
    @ViewBuilder let action: Action

    var body: some View {
        Panel(padding: 14) {
            VStack(spacing: 8) {
                Image(systemName: icon).font(.system(size: 26)).foregroundStyle(.tertiary)
                Text(title).font(.subheadline.weight(.semibold))
                Text(text)
                    .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                action
            }
            .frame(maxWidth: .infinity).padding(.vertical, 8)
        }
    }
}

private struct PeerRow: View {
    let peer: AppModel.Tailnet.Peer

    var body: some View {
        HStack(spacing: 9) {
            Image(systemName: icon)
                .frame(width: 24, height: 24)
                .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.07)))
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text(peer.name).font(.system(size: 12, weight: .semibold))
                Text(subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            if let ms = peer.latency {
                Text("\(ms) ms").font(.caption.monospacedDigit())
            }
            Text(tag.text)
                .font(.system(size: 10, weight: .semibold))
                .padding(.horizontal, 6).padding(.vertical, 2)
                .background(RoundedRectangle(cornerRadius: 5).fill(tag.color.opacity(0.16)))
                .foregroundStyle(tag.color)
        }
        .padding(.vertical, 4)
        .opacity(peer.online ? 1 : 0.6)
    }

    private var icon: String {
        switch peer.os {
        case "macos": "laptopcomputer"
        case "ios": "iphone"
        case "windows": "pc"
        case "server": "externaldrive.connected.to.line.below"
        case "linux": "terminal"
        default: "desktopcomputer"
        }
    }

    private var subtitle: String {
        guard peer.online else { return String(localized: "Offline") }
        switch peer.note {
        case "exit node": return "\(peer.ip) · " + String(localized: "exit node")
        case let n?: return "\(peer.ip) · " + String(localized: "subnet \(n)")
        case nil: return peer.ip
        }
    }

    private var tag: (text: String, color: Color) {
        guard peer.online else { return (String(localized: "Offline"), .secondary) }
        guard let r = peer.relay else { return (String(localized: "Direct"), .green) }
        return r.isEmpty ? (String(localized: "Idle"), .secondary) : ("DERP \(r)", .orange)
    }
}

// MARK: - Disconnected

private struct Disconnected: View {
    @ObservedObject var model: AppModel
    var body: some View {
        Panel(padding: 14) {
            VStack(spacing: 8) {
                Image(systemName: "power.circle").font(.system(size: 30)).foregroundStyle(.tertiary)
                Text("Turn on the switch above to see exits and connections.")
                    .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
                if !model.extensionReady {
                    Button("Install Extension") { model.installExtension() }.controlSize(.small)
                }
            }
            .frame(maxWidth: .infinity).padding(.vertical, 16)
        }
    }
}

// MARK: - Footer

private struct Footer: View {
    @ObservedObject var model: AppModel
    @AppStorage("menuBarShowsSpeed") private var showsSpeed = true

    var body: some View {
        HStack(spacing: 14) {
            Button { model.copyProxyCommand() } label: {
                Label(model.toast ?? String(localized: "Copy Proxy Command"), systemImage: "terminal")
            }
            .help("Copy an export command that points a terminal at the proxy")
            .disabled(model.proxyCommand == nil)
            Button { model.refreshNow() } label: { Label("Refresh", systemImage: "arrow.clockwise") }
                .disabled(!model.connected)
            Spacer()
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
                Divider()
                Text("Core \(Core.version)")
            } label: {
                Label("Settings", systemImage: "gearshape")
            }
            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
            Button { NSApplication.shared.terminate(nil) } label: { Image(systemName: "power") }
                .help("Quit Runnet (the VPN keeps its current state)")
        }
        .buttonStyle(.borderless)
        .labelStyle(TightLabel())
        .font(.system(size: 12, weight: .medium))
        .foregroundStyle(.primary)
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
#Preview("Connections") { MenuView(model: .preview(.connected), tab: .connections, expanded: "6") }
#Preview("Errors") { MenuView(model: .preview(.connected), tab: .connections, filter: .errors) }
#Preview("Tailnet") { MenuView(model: .preview(.connected), tab: .tailnet) }
#Preview("Disconnected") { MenuView(model: .preview(.disconnected)) }
#endif
