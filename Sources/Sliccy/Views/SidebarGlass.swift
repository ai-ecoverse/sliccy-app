import AppKit
import SwiftUI

/// Liquid Glass for the sidebar that shows what is behind the window. The system's own sidebar
/// background is close to opaque, and glass alone only picks up color at the window's edge, so
/// the glass lies on a material that samples the desktop and the windows behind this one.
/// macOS turns the material opaque in an inactive window and with Reduce Transparency on.
struct SidebarGlass: NSViewRepresentable {
    @Environment(\.colorScheme) private var colorScheme

    func makeNSView(context: Context) -> NSVisualEffectView {
        let backdrop = NSVisualEffectView()
        backdrop.blendingMode = .behindWindow
        backdrop.material = .popover
        let glass = NSGlassEffectView()
        glass.style = .clear
        glass.cornerRadius = 0
        glass.autoresizingMask = [.width, .height]
        backdrop.addSubview(glass)
        return backdrop
    }

    func updateNSView(_ backdrop: NSVisualEffectView, context: Context) {
        // Clear glass brightens what it covers, which washes out light text over a bright window.
        let glass = backdrop.subviews.first as? NSGlassEffectView
        glass?.tintColor = colorScheme == .dark ? .black.withAlphaComponent(0.5) : nil
    }
}
