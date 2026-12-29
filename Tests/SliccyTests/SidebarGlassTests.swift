import AppKit
import Testing
@testable import Sliccy

@MainActor
@Test func sidebarGlassShowsTheDesktopAndStaysReadableInDarkMode() {
    let backdrop = SidebarGlass.Backdrop()
    backdrop.setFrameSize(NSSize(width: 235, height: 780))
    #expect(backdrop.blendingMode == .behindWindow)
    #expect(backdrop.glass.frame == backdrop.bounds)

    backdrop.adapt(to: .dark)
    #expect(backdrop.glass.tintColor != nil)
    backdrop.adapt(to: .light)
    #expect(backdrop.glass.tintColor == nil)
}
