import AppKit
import SwiftUI

/// Liquid Glass for the sidebar that shows what is behind the window. The system's own sidebar
/// background is close to opaque, and glass alone only picks up color at the window's edge, so
/// the glass lies on a material that samples the desktop and the windows behind this one.
/// macOS turns the material opaque in an inactive window and with Reduce Transparency on.
struct SidebarGlass: NSViewRepresentable {
    @Environment(\.colorScheme) private var colorScheme

    func makeNSView(context: Context) -> Backdrop { Backdrop() }

    func updateNSView(_ backdrop: Backdrop, context: Context) { backdrop.adapt(to: colorScheme) }

    final class Backdrop: NSVisualEffectView {
        let glass = NSGlassEffectView()

        init() {
            super.init(frame: .zero)
            blendingMode = .behindWindow
            material = .popover
            glass.style = .clear
            glass.cornerRadius = 0
            glass.autoresizingMask = [.width, .height]
            addSubview(glass)
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) { fatalError("init(coder:) is not supported") }

        /// Clear glass brightens what it covers, which washes out light text over a bright window.
        func adapt(to colorScheme: ColorScheme) {
            glass.tintColor = colorScheme == .dark ? .black.withAlphaComponent(0.5) : nil
        }
    }
}
