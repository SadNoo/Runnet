import AppKit
import SwiftUI

/// Menu bar item: the icon, plus upload (top) and download (bottom) rates
/// while connected. Rates under 1 KB/s are dimmed.
struct MenuBarLabel: View {
    @ObservedObject var model: AppModel
    @AppStorage("menuBarShowsSpeed") private var showsSpeed = true

    var body: some View {
        if showsSpeed && model.connected {
            // A menu bar label only takes a plain image or text, so the
            // two-line layout is drawn into a template image.
            Image(nsImage: Self.image(up: model.speed.up, down: model.speed.down))
        } else {
            Image(model.connected ? "MenuBarIcon" : "MenuBarIconOff").renderingMode(.template)
        }
    }

    @MainActor
    static func image(up: Int, down: Int) -> NSImage {
        let content = HStack(spacing: 3) {
            Image("MenuBarIcon").renderingMode(.template)
            VStack(alignment: .trailing, spacing: -1) {
                Text("↑ " + short(up)).opacity(up < 1024 ? 0.45 : 1)
                Text("↓ " + short(down)).opacity(down < 1024 ? 0.45 : 1)
            }
            .font(.system(size: 9, weight: .semibold).monospacedDigit())
            .frame(width: 44, alignment: .trailing)
        }
        .foregroundStyle(Color.black)
        .frame(height: 22)
        let renderer = ImageRenderer(content: content)
        renderer.scale = NSScreen.main?.backingScaleFactor ?? 2
        let image = renderer.nsImage ?? NSImage()
        image.isTemplate = true
        return image
    }

    /// "0 K", "512 K", "1.2 M", "35 M".
    static func short(_ bytesPerSecond: Int) -> String {
        let k = Double(bytesPerSecond) / 1024
        if k < 1000 { return "\(Int(k)) K" }
        let m = k / 1024
        return m < 10 ? String(format: "%.1f M", m) : "\(Int(m)) M"
    }
}
