import SwiftUI

struct SidebarView: View {
    let store: WorkspaceStore
    @Binding var selection: String
    let search: String
    var onRemove: (UUID) -> Void
    var onRename: (Session) -> Void
    @State private var dropTarget: UUID?

    private var visible: [Session] {
        store.sessions.filter { search.isEmpty || $0.name.localizedCaseInsensitiveContains(search) || $0.device.localizedCaseInsensitiveContains(search) }
    }

    /// While a tab is dragged, only instances that can receive it are highlighted as targets.
    private func accepts(_ id: UUID) -> Bool {
        guard let payload = store.draggingTab else { return true }
        return store.canTeleport(payload, to: id)
    }

    var body: some View {
        List(selection: $selection) {
            Section("Instances") {
                ForEach(visible) { session in
                    Label {
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 4) {
                                Text(session.name).lineLimit(1)
                                if session.isFavorite { Image(systemName: "star.fill").font(.caption2).foregroundStyle(.secondary).accessibilityLabel("Favorite") }
                            }
                            Text(session.isLive ? "\(session.device) · \(store.statusTitle(session))" : session.runningAgentCount.map { "\($0) running · \(session.device)" } ?? session.device)
                                .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        }
                    } icon: {
                        BrowserIcon(bundleID: session.localBrowserProfile != nil ? session.localBrowserChoice.bundleID : nil,
                                    fallback: session.kind.symbol)
                    }
                    .padding(.vertical, 4)
                    .background {
                        if dropTarget == session.id {
                            RoundedRectangle(cornerRadius: 6)
                                .fill(accepts(session.id) ? Color.accentColor.opacity(0.22) : Color.secondary.opacity(0.12))
                                .padding(.horizontal, -6)
                        }
                    }
                    .tag(session.id.uuidString)
                    .dropDestination(for: String.self) { items, _ in
                        dropTarget = nil
                        guard let payload = items.lazy.compactMap(TabDragPayload.init).first else { return false }
                        return store.teleportTab(payload, to: session.id)
                    } isTargeted: { targeted in
                        if targeted { dropTarget = session.id } else if dropTarget == session.id { dropTarget = nil }
                    }
                    .contextMenu {
                        Button("Rename…") { onRename(session) }
                        Button(session.isFavorite ? "Remove Favorite" : "Favorite") {
                            store.update(session.id) { $0.isFavorite.toggle() }; store.save()
                        }
                        Button(session.connection == .disconnected ? "Connect" : "Disconnect") {
                            if session.connection == .disconnected { store.reconnect(session.id) }
                            else { store.disconnect(session.id) }
                        }
                        if store.canRetryLocalConnection(session.id) {
                            Button("Retry Connection") { store.retryLocalConnection(session.id) }
                        }
                        Divider()
                        Button("Remove Session…", role: .destructive) { onRemove(session.id) }
                    }
                }
                if visible.isEmpty { Text(store.sessions.isEmpty ? "Your sessions will appear here" : "No matching sessions").font(.caption).foregroundStyle(.secondary) }
            }
            if let sync = store.sharedTabs {
                Section("Sliccy Browser") {
                    ForEach(sync.devices) { device in
                        Label {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(sync.devices.label(for: device)).lineLimit(1)
                                Text("\(device.tabCount == 1 ? "1 tab" : "\(device.tabCount) tabs") · \(device.modifiedAt.formatted(.relative(presentation: .named)))")
                                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            }
                        } icon: {
                            Image(systemName: device.kind?.symbol ?? "ipad.and.iphone")
                        }
                        .padding(.vertical, 4)
                        .tag(SharedDeviceView.tag(device.id))
                    }
                    if sync.devices.isEmpty {
                        Text(store.shareTabs ? "Tabs open in Sliccy Browser on your iPhone and iPad appear here" : "Tab sharing is off in Settings")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            Section("This Mac") {
                ForEach(Destination.allCases) { destination in
                    Label(destination.title, systemImage: destination.symbol).tag(destination.rawValue)
                }
            }
        }
        .listStyle(.sidebar)
        .scrollContentBackground(.hidden)
        .background { SidebarGlass().ignoresSafeArea() }
        .navigationTitle("Sliccy")
        .safeAreaInset(edge: .bottom) {
            HStack {
                Image(systemName: "circle.hexagongrid.fill").foregroundStyle(.tint)
                VStack(alignment: .leading, spacing: 3) {
                    Text(store.isDemo ? "Preview workspace" : "Your Mac").font(.caption).fontWeight(.medium)
                    Text(store.connectedCount == 1 ? "1 live connection" : "\(store.connectedCount) live connections").font(.caption2).foregroundStyle(.secondary)
                }
                Spacer()
                SettingsLink { Image(systemName: "gearshape") }.buttonStyle(.plain).help("Settings")
            }
            .padding(14)
        }
    }
}
