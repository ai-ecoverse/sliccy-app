import SwiftUI
import Testing
@testable import Sliccy

@MainActor
@Test func welcomeNeverForcesTheWindowTaller() {
    // The split view takes the detail's height at its narrowest. More than the window's
    // height pushes the sidebar's rows out of sight, leaving no way back.
    let host = NSHostingController(rootView: WelcomeView(store: WorkspaceStore(defaults: nil)))
    #expect(host.sizeThatFits(in: CGSize(width: 1, height: 1)).height <= 560)
}
