import AppKit
import Foundation

/// Tab sharing with Sliccy Browser through iCloud (`docs/TAB-SYNC.md`). This Mac
/// publishes the tabs Sliccy lists for its live instances, the same ones the Browser
/// tabs section shows, and never any other tab its browsers have. Each instance is one
/// group, named as the sidebar names it.
extension WorkspaceStore {
    static let shareTabsKey = "sliccy.tabs.icloud"
    /// How often the published tabs are brought up to date.
    static let sharedTabsInterval: Duration = .seconds(15)

    /// Starts sharing once, after launch. Previews and builds without CloudKit share nothing.
    func startSharedTabs() {
        guard let sync = sharedTabs, !isDemo, sharedTabsTask == nil else { return }
        sync.onRequest = { [weak self] request in await self?.receive(request) ?? false }
        sharedTabsTask = Task { [weak self] in
            await sync.start()
            var cycle = 0
            while !Task.isCancelled {
                guard let self else { return }
                await self.publishSharedTabs()
                do { try await Task.sleep(for: Self.sharedTabsInterval) } catch { return }
                cycle += 1
                // Keep listing instances nobody is looking at, so what's shared stays current.
                if cycle % 4 == 0, self.shareTabs { self.listSharedInstances() }
                // Pushes bring other devices' changes; this catches any that were missed.
                if cycle % 20 == 0 { await sync.refresh() }
                // Tabs sent here that couldn't open yet, such as before a browser was ready.
                sync.retryPending()
            }
        }
    }

    func stopSharedTabs() {
        sharedTabsTask?.cancel()
        sharedTabsTask = nil
    }

    func shareTabsChanged() {
        Task { [weak self] in await self?.publishSharedTabs() }
    }

    /// The live instances whose tabs are listed now.
    var sharedInstances: [Session] {
        sessions.filter { $0.isLive && tabAvailability($0.id) == .ready && browserTabs[$0.id]?.loaded == true && tabEndpoint($0.id) != nil }
    }

    func listSharedInstances() {
        for session in sessions where session.isLive && tabAvailability(session.id) == .ready { refreshTabs(session.id) }
    }

    /// Publishes the listed tabs of each live instance, with their full addresses, or
    /// deletes this Mac's record while sharing is off. Addresses are resolved again on
    /// every pass: the redacted listing stays the same when only a query changes, as
    /// from /search?q=one to ?q=two. Unchanged tabs aren't written to iCloud again.
    func publishSharedTabs() async {
        guard let sync = sharedTabs, !isDemo else { return }
        guard shareTabs else { await sync.publish(nil); return }
        var groups: [SharedTabGroup] = []
        for session in sharedInstances {
            guard let listed = browserTabs[session.id]?.tabs, let endpoint = tabEndpoint(session.id),
                  let targets = try? await browserTargets(endpoint) else { continue }
            // The session may have gone, or its name changed, while the endpoint answered.
            guard let current = self.session(session.id) else { continue }
            groups.append(.init(id: session.id.uuidString.lowercased(), name: current.name,
                                tabs: SharedTabResolver.resolve(listed, targets: targets)))
        }
        guard shareTabs else { await sync.publish(nil); return }
        await sync.publish(groups)
    }

    /// Live instances an opened tab can go to now.
    var sharedTabDestinations: [Session] {
        sessions.filter { $0.isLive && tabAvailability($0.id) == .ready && tabEndpoint($0.id) != nil }
    }

    /// A tab another device sent here: it opens in the instance the sender chose when
    /// that instance is ready, and otherwise in an attached browser where web links go.
    /// Answers whether it opened; one that didn't stays in iCloud to be tried again, and
    /// its failure is reported once.
    func receive(_ request: SharedTabRequest) async -> Bool {
        guard let address = SharedTabs.webAddress(request.payload.url), let link = URL(string: address) else { return false }
        let chosen = request.payload.group.flatMap(UUID.init(uuidString:)).flatMap { session($0)?.id }
        let instance = chosen.flatMap { tabAvailability($0) == .ready && tabEndpoint($0) != nil ? $0 : nil }
            ?? webLinkDestination.flatMap { localBrowserEndpoints[$0] != nil && session($0)?.connection == .connected ? $0 : nil }
        do {
            // Nothing starts a browser for a tab sent here: it waits until one is ready.
            guard let instance, let endpoint = tabEndpoint(instance) else { throw BrowserTabClient.Failure.missing }
            try await BrowserTabClient.open(link, endpoint: endpoint)
            reportedRequests.remove(request.id)
            refreshTabs(instance)
            return true
        } catch {
            if reportedRequests.insert(request.id).inserted {
                let from = request.payload.from.isEmpty ? "another device" : request.payload.from
                errorMessage = "A tab from \(from) couldn’t open yet. Sliccy will try again once a SLICC browser is connected."
            }
            return false
        }
    }

    /// Opens another device's tab in `instance`, or where web links go without one.
    func openSharedTab(_ url: String, in instance: UUID? = nil) {
        guard let address = SharedTabs.webAddress(url), let link = URL(string: address) else {
            errorMessage = "Sliccy opens only HTTP and HTTPS links from other devices."
            return
        }
        guard let instance, let endpoint = tabEndpoint(instance), tabAvailability(instance) == .ready else {
            incomingLinks.receive([link])
            return
        }
        Task { [weak self] in
            do {
                try await BrowserTabClient.open(link, endpoint: endpoint)
                if let self, let target = self.session(instance), target.localBrowserProfile != nil {
                    NSRunningApplication.runningApplications(withBundleIdentifier: target.localBrowserChoice.bundleID).first?.activate()
                }
                self?.refreshTabs(instance)
            } catch {
                self?.errorMessage = "The tab could not be opened in \(self?.session(instance)?.name ?? "that instance"). Check its connection and try again."
            }
        }
    }


    /// Devices a tab can be sent to.
    var sharedTabTargets: [SharedDevice] { sharedTabs?.devices ?? [] }

    /// Sends a listed tab to another device, with the full address its browser reports.
    func sendTab(_ tab: String, in instance: UUID, to device: String) {
        guard let sync = sharedTabs, let endpoint = tabEndpoint(instance),
              let listed = browserTabs[instance]?.tabs.first(where: { $0.id == tab }) else { return }
        let name = sync.device(device).map(sync.devices.label(for:)) ?? "the other device"
        Task { [weak self] in
            guard let targets = try? await self?.browserTargets(endpoint),
                  let shared = SharedTabResolver.resolve([listed], targets: targets).first else {
                self?.errorMessage = "This tab’s address can’t be shared. Only web pages can be sent to \(name)."
                return
            }
            if await !sync.send(url: shared.url, title: shared.title, to: device) {
                self?.errorMessage = "The tab could not be sent to \(name)."
            }
        }
    }
}
