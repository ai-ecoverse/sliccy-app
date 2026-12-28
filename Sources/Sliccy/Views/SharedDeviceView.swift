import AppKit
import SwiftUI

/// Another device's tabs, as Sliccy Browser shares them: one section per Space on
/// iPhone and iPad, or per instance on another Mac. Clicking a tab opens it where
/// web links go; the context menu opens it in a chosen live instance.
struct SharedDeviceView: View {
    static let prefix = "device:"
    static func tag(_ id: String) -> String { prefix + id }
    static func device(_ tag: String) -> String? {
        tag.hasPrefix(prefix) ? SharedTabs.identity(String(tag.dropFirst(prefix.count))) : nil
    }

    let store: WorkspaceStore
    let deviceID: String
    private let rowHeight: CGFloat = 36

    private var device: SharedDevice? { store.sharedTabs?.device(deviceID) }

    var body: some View {
        if let device {
            List {
                Section {
                    HStack(spacing: 12) {
                        Image(systemName: device.kind?.symbol ?? "ipad.and.iphone").font(.title).foregroundStyle(.tint)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(store.sharedTabTargets.label(for: device)).font(.title2).fontWeight(.semibold)
                            Text("\(device.appName) · updated \(device.modifiedAt.formatted(.relative(presentation: .named)))")
                                .font(.callout).foregroundStyle(.secondary)
                        }
                    }.padding(.vertical, 8)
                }
                if device.groups.allSatisfy(\.tabs.isEmpty) {
                    Text("No tabs are open in \(device.appName) on this device.").foregroundStyle(.secondary)
                }
                ForEach(device.groups.filter { !$0.tabs.isEmpty }) { group in
                    Section(group.name.isEmpty ? "Tabs" : group.name) {
                        ForEach(group.tabs) { tab in
                            row(tab).frame(height: rowHeight).contextMenu { menu(tab) }
                        }
                    }
                }
                Section {
                    Text("Click a tab to open it where web links go. Use its context menu to choose a live instance.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .navigationTitle(store.sharedTabTargets.label(for: device))
        } else {
            ContentUnavailableView("Device not available", systemImage: "ipad.and.iphone",
                                   description: Text("It hasn’t shared tabs through iCloud recently."))
        }
    }

    private func row(_ tab: SharedTab) -> some View {
        HStack(spacing: 10) {
            TabIcon(favicons: store.favicons, tab: BrowserTab(id: tab.id, title: tab.title, url: tab.url), allowPrivate: false)
                .frame(width: 22, height: 22)
            VStack(alignment: .leading, spacing: 2) {
                Text(tab.displayTitle).font(.callout).fontWeight(tab.active == true ? .semibold : .regular).lineLimit(1)
                Text(tab.url).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength: 8)
        }
        .contentShape(Rectangle())
        .onTapGesture { store.openSharedTab(tab.url) }
        .help(tab.url)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
        .accessibilityHint("Opens the tab on this Mac")
        .accessibilityAction { store.openSharedTab(tab.url) }
    }

    @ViewBuilder private func menu(_ tab: SharedTab) -> some View {
        Button("Open") { store.openSharedTab(tab.url) }
        Menu("Open in") {
            ForEach(store.sharedTabDestinations) { session in
                Button(session.name) { store.openSharedTab(tab.url, in: session.id) }
            }
        }.disabled(store.sharedTabDestinations.isEmpty)
        Button("Copy Address") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(tab.url, forType: .string)
        }
    }
}
