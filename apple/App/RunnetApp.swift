import NetworkExtension
import SwiftUI

@main
struct RunnetApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        MenuBarExtra {
            MenuView(model: model)
        } label: {
            Image(model.connected ? "MenuBarIcon" : "MenuBarIconOff").renderingMode(.template)
        }
        .menuBarExtraStyle(.window)
    }
}
