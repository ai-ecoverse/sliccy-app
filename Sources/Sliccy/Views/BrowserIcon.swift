import AppKit
import SwiftUI

/// Uses the installed application's artwork, without persisting a copy in the session.
struct BrowserIcon: View {
    let bundleID: String?
    var fallback = "globe"
    var size: CGFloat = 20

    var body: some View {
        Group {
            if let bundleID, let app = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) {
                Image(nsImage: Self.artwork(for: app, size: size))
            } else {
                Image(systemName: fallback).font(.system(size: size * 0.7)).foregroundStyle(.secondary)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }

    /// Sized on the image itself: a menu-style picker takes the bare image out of its label
    /// and ignores SwiftUI's frame, which stretches a resizable one across the button.
    private static func artwork(for app: URL, size: CGFloat) -> NSImage {
        let icon = NSWorkspace.shared.icon(forFile: app.path)
        guard let sized = icon.copy() as? NSImage else { return icon }
        sized.size = NSSize(width: size, height: size)
        return sized
    }
}
