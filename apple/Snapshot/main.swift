// Renders the menu panel and the menu bar item with sample data to PNGs,
// for reviewing the UI without installing the app. scripts/ui-snapshot.sh
// runs this from inside the built Runnet.app, so assets and translations load.
import AppKit
import SwiftUI

@MainActor
func write<V: View>(_ view: V, dark: Bool, name: String, to dir: URL) throws {
    let appearance = NSAppearance(named: dark ? .darkAqua : .aqua)!
    let host = NSHostingView(rootView: view)
    host.appearance = appearance
    let size = host.fittingSize
    host.frame = NSRect(origin: .zero, size: size)
    let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
    window.appearance = appearance
    window.contentView = host
    host.layoutSubtreeIfNeeded()
    RunLoop.main.run(until: Date().addingTimeInterval(0.5))

    // Draw at 2x so the image looks like a Retina screen.
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: Int(size.width * 2), pixelsHigh: Int(size.height * 2),
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)
    else { throw CocoaError(.fileWriteUnknown) }
    rep.size = size
    host.cacheDisplay(in: host.bounds, to: rep)
    let file = dir.appendingPathComponent("\(name)-\(dark ? "dark" : "light").png")
    try rep.representation(using: .png, properties: [:])!.write(to: file)
    print("wrote \(file.lastPathComponent) (\(Int(size.width))x\(Int(size.height)) pt)")
}

/// A strip of menu bar with our item at the given rates.
struct MenuBarStrip: View {
    let rates: [(Int, Int)]
    var body: some View {
        HStack(spacing: 18) {
            ForEach(rates.indices, id: \.self) { i in
                Image(nsImage: MenuBarLabel.image(up: rates[i].0, down: rates[i].1)).renderingMode(.template)
            }
            Image("MenuBarIcon").renderingMode(.template)
            Image("MenuBarIconOff").renderingMode(.template)
        }
        .foregroundStyle(.primary)
        .padding(.horizontal, 12).frame(height: 24)
        .background(Color(nsColor: .windowBackgroundColor))
    }
}

let out = URL(fileURLWithPath: CommandLine.arguments.dropFirst().first ?? "ui-snapshots")
let lang = Locale.preferredLanguages.first?.hasPrefix("zh") == true ? "zh" : "en"
try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)

// Top-level code runs on the main thread.
try MainActor.assumeIsolated {
    NSApplication.shared.setActivationPolicy(.accessory)
    let bg = Color(nsColor: .windowBackgroundColor)
    let noTailnet: () -> AppModel = {
        let m = AppModel.preview(.connected)
        m.tailnet = nil
        return m
    }
    let needsLogin: () -> AppModel = {
        let m = AppModel.preview(.connected)
        m.tailscaleConfigured = true
        m.tailnet?.state = "NeedsLogin"
        return m
    }
    let pages: [(String, () -> MenuView)] = [
        ("overview", { MenuView(model: .preview(.connected)) }),
        ("nodes", { MenuView(model: .preview(.connected), openGroup: "Proxy") }),
        ("connections", { MenuView(model: .preview(.connected), tab: .connections, expanded: "6") }),
        ("errors", { MenuView(model: .preview(.connected), tab: .connections, filter: .errors) }),
        ("tailnet", { MenuView(model: .preview(.connected), tab: .tailnet) }),
        ("tailnet-off", { MenuView(model: noTailnet(), tab: .tailnet) }),
        ("tailnet-signin", { MenuView(model: needsLogin(), tab: .tailnet) }),
        ("disconnected", { MenuView(model: .preview(.disconnected)) }),
        ("error", { MenuView(model: .preview(.error)) }),
    ]
    for (name, make) in pages {
        for dark in [false, true] {
            try write(make().background(bg), dark: dark, name: "\(lang)-\(name)", to: out)
        }
    }
    for dark in [false, true] {
        try write(MenuBarStrip(rates: [(186_000, 2_450_000), (300, 0), (12_000_000, 48_000_000)]),
                  dark: dark, name: "\(lang)-menubar", to: out)
    }
}
