// Renders the menu panel with sample data to PNGs, for reviewing the UI
// without installing the app. Built and run by scripts/ui-snapshot.sh.
import AppKit
import SwiftUI

@MainActor
func render(_ state: AppModel.PreviewState, dark: Bool, to dir: URL) throws {
    let appearance = NSAppearance(named: dark ? .darkAqua : .aqua)!
    let view = MenuView(model: .preview(state))
        .background(Color(nsColor: .windowBackgroundColor))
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
    let name = "menu-\(state)-\(dark ? "dark" : "light").png"
    try rep.representation(using: .png, properties: [:])!.write(to: dir.appendingPathComponent(name))
    print("wrote \(name) (\(Int(size.width))x\(Int(size.height)) pt)")
}

let out = URL(fileURLWithPath: CommandLine.arguments.dropFirst().first ?? "ui-snapshots")
try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
// Top-level code runs on the main thread.
try MainActor.assumeIsolated {
    NSApplication.shared.setActivationPolicy(.accessory)
    for state in [AppModel.PreviewState.disconnected, .connected, .error] {
        for dark in [false, true] {
            try render(state, dark: dark, to: out)
        }
    }
}
