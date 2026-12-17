import SwiftUI

/// The instance browser's tabs. Click brings a tab to the front, drag reorders it
/// (demo browsers only; CDP can't move tabs), a trailing swipe closes it, and
/// dragging it onto another instance in the sidebar teleports it there.
struct BrowserTabsView: View {
    let store: WorkspaceStore
    let session: Session
    @State private var hovered: String?
    private let rowHeight: CGFloat = 36

    private var state: BrowserTabsState? { store.browserTabs[session.id] }
    private var tabs: [BrowserTab] { state?.tabs ?? [] }
    private var availability: WorkspaceStore.TabAvailability { store.tabAvailability(session.id) }
    private var destinations: [Session] { store.sessions.filter { $0.id != session.id && $0.isLive == session.isLive } }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            switch availability {
            case .disconnected: placeholder("Connect this instance to see its browser’s tabs.")
            case .browserOff: placeholder("Browser control is off. Turn it on to see this browser’s tabs.")
            case .unsupported: placeholder("This CLI can’t share seven’s browser. Select a slicc with the cdp command in Settings → Runtime.")
            case .starting:
                HStack(spacing: 8) { ProgressView().controlSize(.small); Text(session.localBrowserProfile == nil ? "Opening seven’s browser…" : "Waiting for the browser…") }
                    .font(.callout).foregroundStyle(.secondary).padding(.vertical, 12)
            case .needsBridge:
                HStack(alignment: .center, spacing: 12) {
                    Text("Show the tabs of seven’s browser here. Sliccy serves it on a loopback CDP port while this is on; other programs on this Mac can use that port too.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 8)
                    Button("Show Tabs") { store.startTabBridge(session.id) }.controlSize(.small)
                }.padding(.vertical, 10)
            case .ready:
                if tabs.isEmpty {
                    placeholder(state?.loaded == true ? "No tabs open." : "Loading tabs…")
                } else {
                    list
                }
                footer
            }
            if let message = state?.message {
                Label(message, systemImage: "info.circle")
                    .font(.caption).foregroundStyle(.secondary).padding(.bottom, 8)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .task(id: "\(session.id)-\(availability)-\(store.tabEndpoint(session.id) ?? "")") {
            guard availability == .ready else { return }
            store.loadTabs(session.id)
            guard session.isLive else { return }
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(4)) } catch { return }
                store.refreshTabs(session.id)
            }
        }
    }

    private var list: some View {
        List {
            ForEach(tabs) { tab in
                row(tab)
                    .frame(height: rowHeight)
                    .listRowInsets(EdgeInsets(top: 4, leading: 4, bottom: 4, trailing: 4))
                    .itemProvider {
                        let payload = TabDragPayload(session: session.id, tab: tab.id)
                        store.draggingTab = payload
                        return NSItemProvider(object: payload.encoded as NSString)
                    }
                    .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                        Button(role: .destructive) { store.closeTab(tab.id, in: session.id) } label: { Label("Close", systemImage: "xmark") }
                    }
                    .contextMenu { menu(tab) }
            }
            .onMove(perform: session.isLive ? nil : { store.moveTabs(in: session.id, from: $0, to: $1) })
        }
        .listStyle(.plain)
        .scrollDisabled(true)
        .scrollContentBackground(.hidden)
        .environment(\.defaultMinListRowHeight, rowHeight + 8)
        .frame(height: CGFloat(tabs.count) * (rowHeight + 9))
    }

    private func row(_ tab: BrowserTab) -> some View {
        let busy = state?.busy.contains(tab.id) == true
        return HStack(spacing: 10) {
            TabIcon(favicons: store.favicons, tab: tab, allowPrivate: !session.isLive || session.localBrowserProfile != nil).frame(width: 22, height: 22)
            VStack(alignment: .leading, spacing: 2) {
                Text(tab.displayTitle).font(.callout).fontWeight(tab.isActive ? .semibold : .regular).lineLimit(1)
                Text(tab.url).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength: 8)
            if busy {
                ProgressView().controlSize(.small)
            } else {
                if tab.isActive {
                    Text(session.isLive ? "Selected" : "Front").font(.caption2).foregroundStyle(.secondary)
                        .help(session.isLive ? "Last brought to the front from Sliccy" : "In front in this browser")
                }
                Button { store.closeTab(tab.id, in: session.id) } label: { Image(systemName: "xmark.circle.fill") }
                    .buttonStyle(.borderless).foregroundStyle(.secondary)
                    .opacity(hovered == tab.id ? 1 : 0)
                    .help("Close Tab")
                    .accessibilityLabel("Close \(tab.displayTitle)")
            }
        }
        .contentShape(Rectangle())
        .opacity(busy ? 0.55 : 1)
        .onHover { hovered = $0 ? tab.id : (hovered == tab.id ? nil : hovered) }
        .onTapGesture { store.activateTab(tab.id, in: session.id) }
        .help(tab.url)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
        .accessibilityHint("Brings the tab to the front")
        .accessibilityAction { store.activateTab(tab.id, in: session.id) }
        .accessibilityAction(named: "Close Tab") { store.closeTab(tab.id, in: session.id) }
    }

    @ViewBuilder private func menu(_ tab: BrowserTab) -> some View {
        Button("Bring to Front") { store.activateTab(tab.id, in: session.id) }
        Menu("Move to") {
            ForEach(destinations) { destination in
                Button(destination.name) { store.teleportTab(.init(session: session.id, tab: tab.id), to: destination.id) }
                    .disabled(!store.canTeleport(.init(session: session.id, tab: tab.id), to: destination.id))
            }
        }.disabled(destinations.isEmpty)
        if session.isLive, store.sharedTabs != nil {
            Menu("Send to") {
                ForEach(store.sharedTabTargets) { device in
                    Button(device.name.isEmpty ? "Unnamed device" : device.name) { store.sendTab(tab.id, in: session.id, to: device.id) }
                }
            }.disabled(store.sharedTabTargets.isEmpty)
        }
        Button("Copy Address") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(tab.url, forType: .string)
        }.disabled(session.isLive && tab.url.contains("…"))
        Divider()
        Button("Close Tab", role: .destructive) { store.closeTab(tab.id, in: session.id) }
    }

    private var footer: some View {
        HStack {
            Text(session.isLive
                 ? "Click to bring a tab to the front, swipe to close, or drag it onto another live instance to teleport it with its cookies and storage. \(store.liveReorderUnsupported)"
                 : "Click to bring a tab to the front, drag to reorder, swipe to close, or drag it onto another instance in the sidebar. Simulated tabs: no pages load, only site icons are fetched.")
                .font(.caption2).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            if session.isLive, session.localBrowserProfile == nil {
                Button("Stop") { store.stopTabBridge(session.id) }.controlSize(.mini)
                    .help("Close the loopback CDP port. Seven’s browser and its tabs stay open.")
            }
        }.padding(.vertical, 8)
    }

    private func placeholder(_ text: String) -> some View {
        Text(text).font(.callout).foregroundStyle(.secondary).padding(.vertical, 12)
    }
}

/// The site's favicon, or a globe until (or unless) one loads. The front tab gets an accent ring.
/// In dark mode icons sit on a light tile, since many are drawn for light tab strips.
struct TabIcon: View {
    let favicons: FaviconCache
    let tab: BrowserTab
    let allowPrivate: Bool
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        Group {
            if let image = favicons.image(for: tab.url, allowPrivate: allowPrivate) {
                Image(nsImage: image).resizable().interpolation(.high).aspectRatio(contentMode: .fit)
                    .frame(width: 16, height: 16)
                    .clipShape(RoundedRectangle(cornerRadius: 3))
                    .padding(2)
                    .background(scheme == .dark ? Color.white.opacity(0.88) : Color.clear, in: RoundedRectangle(cornerRadius: 4))
            } else {
                Image(systemName: "globe").symbolRenderingMode(.hierarchical)
                    .foregroundStyle(tab.isActive ? Color.accentColor : Color.secondary)
            }
        }
        .frame(width: 22, height: 22)
        .overlay {
            if tab.isActive { RoundedRectangle(cornerRadius: 5).strokeBorder(Color.accentColor, lineWidth: 1.5) }
        }
        .accessibilityHidden(true)
    }
}
