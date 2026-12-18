import Foundation

/// Browser tab management. Demo instances simulate tabs in memory. Live instances
/// reach seven's browser through a Sliccy-owned `slicc - cdp` bridge, which the
/// user starts explicitly, and act on it with playwright-cli.
extension WorkspaceStore {
    enum TabAvailability: Equatable { case ready, disconnected, browserOff, needsBridge, starting, unsupported }

    /// Local sessions already have their browser's loopback CDP endpoint from the CLI;
    /// remote ones get one only while a `slicc - cdp` bridge runs.
    func tabEndpoint(_ id: UUID) -> String? {
        session(id)?.localBrowserProfile != nil ? localBrowserEndpoints[id] : browserTabs[id]?.endpoint
    }

    func tabAvailability(_ id: UUID) -> TabAvailability {
        guard let session = session(id), session.connection == .connected else { return .disconnected }
        guard session.isLive else { return session.access.browser == nil ? .browserOff : .ready }
        if session.localBrowserProfile != nil { return localBrowserEndpoints[id] == nil ? .starting : .ready }
        switch browserTabs[id]?.bridge ?? .off {
        case .ready: return .ready
        case .starting: return .starting
        case .off, .failed: return cdpSupported.contains(id) ? .needsBridge : .unsupported
        }
    }

    /// Tabs can move between two ready instances of the same kind. Demo and live
    /// tabs never mix: a demo browser can't receive a real session's cookies.
    func canTeleport(_ payload: TabDragPayload, to destination: UUID) -> Bool {
        guard payload.session != destination, let source = session(payload.session), let target = session(destination),
              source.isLive == target.isLive, tabAvailability(payload.session) == .ready, tabAvailability(destination) == .ready,
              browserTabs[payload.session]?.tabs.contains(where: { $0.id == payload.tab }) == true,
              browserTabs[payload.session]?.busy.contains(payload.tab) != true else { return false }
        return true
    }

    func loadTabs(_ id: UUID) {
        guard let session = session(id) else { return }
        if session.isLive { refreshTabs(id); return }
        guard browserTabs[id]?.loaded != true else { return }
        browserTabs[id] = .init(tabs: DemoData.tabs(for: session), loaded: true)
    }

    func refreshTabs(_ id: UUID) {
        guard session(id)?.isLive == true, let endpoint = tabEndpoint(id), browserTabs[id]?.refreshing != true else { return }
        if browserTabs[id] == nil { browserTabs[id] = .init() }
        browserTabs[id]?.refreshing = true
        let executable = playwrightExecutable
        Task { [weak self] in
            let result: Result<[BrowserTab], Error>
            do { result = .success(TabList.parse(try await TabRunner.text(executable, .list(id, endpoint: endpoint)))) }
            catch { result = .failure(error) }
            guard let self else { return }
            // Clear the flag first: if the endpoint changed meanwhile, a stuck flag would stop all later refreshes.
            self.browserTabs[id]?.refreshing = false
            guard self.tabEndpoint(id) == endpoint else { self.refreshTabs(id); return }
            switch result {
            case .success(let tabs):
                self.browserTabs[id]?.tabs = tabs
                self.browserTabs[id]?.loaded = true
                if self.browserTabs[id]?.message?.hasPrefix("Couldn’t list") == true { self.browserTabs[id]?.message = nil }
            case .failure(let error):
                self.browserTabs[id]?.message = "Couldn’t list tabs: " + self.redacted(error.localizedDescription, id: id)
            }
        }
    }

    // MARK: Actions

    func activateTab(_ tab: String, in id: UUID) {
        guard tabAvailability(id) == .ready, var state = browserTabs[id], !state.busy.contains(tab) else { return }
        guard session(id)?.isLive == true, let endpoint = tabEndpoint(id) else {
            for index in state.tabs.indices { state.tabs[index].isActive = state.tabs[index].id == tab }
            browserTabs[id] = state
            return
        }
        runLive(id, tab: tab) { executable in
            // tab-select takes an index, so resolve the target against a fresh list first.
            let tabs = TabList.parse(try await TabRunner.text(executable, .list(id, endpoint: endpoint)))
            guard let index = tabs.firstIndex(where: { $0.id == tab }) else { throw TabCommandError.gone }
            _ = try await TabRunner.text(executable, .select(id, endpoint: endpoint, index: index + 1))
        }
    }

    func closeTab(_ tab: String, in id: UUID) {
        guard tabAvailability(id) == .ready, var state = browserTabs[id], !state.busy.contains(tab) else { return }
        guard session(id)?.isLive == true, let endpoint = tabEndpoint(id) else {
            guard let index = state.tabs.firstIndex(where: { $0.id == tab }) else { return }
            let wasActive = state.tabs.remove(at: index).isActive
            if wasActive, !state.tabs.isEmpty { state.tabs[min(index, state.tabs.count - 1)].isActive = true }
            browserTabs[id] = state
            return
        }
        runLive(id, tab: tab) { executable in
            _ = try await TabRunner.text(executable, .close(id, endpoint: endpoint, tab: tab))
        }
    }

    /// CDP has no command to move a tab in the tab strip, so only demo browsers reorder.
    var liveReorderUnsupported: String { "Chrome’s DevTools protocol can’t move tabs, so live tabs keep the browser’s order." }

    func moveTabs(in id: UUID, from source: IndexSet, to destination: Int) {
        guard tabAvailability(id) == .ready, let state = browserTabs[id] else { return }
        guard session(id)?.isLive == false else { browserTabs[id]?.message = liveReorderUnsupported; return }
        browserTabs[id]?.tabs = TabList.moving(state.tabs, from: source, to: destination)
    }

    /// Moves a tab: the destination loads it first, and only then does the source close it.
    @discardableResult
    func teleportTab(_ payload: TabDragPayload, to destination: UUID) -> Bool {
        draggingTab = nil
        guard canTeleport(payload, to: destination), let tab = browserTabs[payload.session]?.tabs.first(where: { $0.id == payload.tab }) else {
            if payload.session != destination, session(payload.session)?.isLive != session(destination)?.isLive {
                errorMessage = "Demo and live instances can’t exchange tabs."
            } else if payload.session != destination, tabAvailability(destination) != .ready {
                errorMessage = "\(session(destination)?.name ?? "That instance") has no browser tabs available. Connect it and turn on its browser first."
            }
            return false
        }
        let source = payload.session
        guard session(source)?.isLive == true, let from = tabEndpoint(source), let to = tabEndpoint(destination) else {
            closeTab(tab.id, in: source)
            loadTabs(destination)
            var moved = tab
            moved.id = "demo-" + UUID().uuidString.prefix(8).lowercased()
            moved.isActive = false
            browserTabs[destination]?.tabs.append(moved)
            return true
        }
        browserTabs[destination]?.message = "Teleporting “\(tab.displayTitle)”…"
        runLive(source, tab: tab.id, also: destination) { executable in
            let captured = try await TabRunner.run(executable, .capture(source, endpoint: from, tab: tab.id))
            guard captured.status == 0 else { throw TabCommandError.from(status: captured.status, stderr: captured.stderr) }
            guard (try? JSONSerialization.jsonObject(with: captured.stdout) as? [String: Any])?["teleport"] != nil else {
                throw TabCommandError.failed("playwright-cli didn’t return a teleport document.")
            }
            _ = try await TabRunner.text(executable, .load(destination, endpoint: to, document: captured.stdout), deadline: .seconds(60))
            do { _ = try await TabRunner.text(executable, .close(source, endpoint: from, tab: tab.id)) }
            catch { throw TabCommandError.originalLeftOpen(error.localizedDescription) }
        } done: { [weak self] error in
            guard let self else { return }
            switch error {
            case nil: self.browserTabs[destination]?.message = nil
            case TabCommandError.originalLeftOpen?: self.browserTabs[destination]?.message = "“\(tab.displayTitle)” arrived here; its original is still open."
            default: self.browserTabs[destination]?.message = "Teleport failed; the tab stays in \(self.session(source)?.name ?? "its instance")."
            }
        }
        return true
    }

    /// Runs a live operation with the tab marked busy, then refreshes the affected instances.
    private func runLive(_ id: UUID, tab: String, also other: UUID? = nil, _ work: @escaping @MainActor (String) async throws -> Void,
                         done: (@MainActor (Error?) -> Void)? = nil) {
        let executable = playwrightExecutable
        let endpoint = tabEndpoint(id)
        browserTabs[id]?.busy.insert(tab)
        browserTabs[id]?.message = nil
        Task { [weak self] in
            var failure: Error?
            do { try await work(executable) } catch { failure = error }
            guard let self else { return }
            self.browserTabs[id]?.busy.remove(tab)
            // A result for an endpoint that has since changed says nothing about the current browser.
            if let failure, self.tabEndpoint(id) == endpoint { self.browserTabs[id]?.message = self.redacted(failure.localizedDescription, id: id) }
            done?(failure)
            self.refreshTabs(id)
            if let other { self.refreshTabs(other) }
        }
    }

    // MARK: Live bridge

    func startTabBridge(_ id: UUID) {
        guard session(id)?.isLive == true, session(id)?.localBrowserProfile == nil, session(id)?.connection == .connected, cdpSupported.contains(id),
              tabBridges[id] == nil, let join = joinCredentials[id], let executable = liveExecutables[id] else { return }
        let token = UUID()
        tabBridgeTokens[id] = token
        browserTabs[id] = .init(bridge: .starting, message: "Opening seven’s browser…")
        let child = CLIProcess()
        tabBridges[id] = child
        tabBridgeTasks[id] = Task { [weak self] in
            guard let self else { return }
            var message: String?
            do {
                var decoder = NDJSONDecoder()
                let stream = try child.start(executable: executable, invocation: .cdp(join: join))
                // A relaunch after a crash detaches this process too (`RelaunchLinks`).
                self.recordLinks()
                for try await chunk in stream {
                    guard !Task.isCancelled, self.tabBridgeTokens[id] == token else { return }
                    for event in try decoder.append(chunk) { self.applyBridge(event, to: id) }
                }
                message = "Seven stopped sharing its browser."
            } catch {
                guard !Task.isCancelled, self.tabBridgeTokens[id] == token else { return }
                if case CLIError.exit(3) = error { message = "Allow Browser for this device in seven’s Linked devices." }
                else if case CLIError.exit(1) = error { message = "Seven couldn’t share its browser. It may need an update." }
                else { message = self.redacted(error.localizedDescription, id: id) }
            }
            guard self.tabBridgeTokens[id] == token else { return }
            self.tabBridges.removeValue(forKey: id)?.terminate()
            self.tabBridgeTasks[id] = nil
            self.tabBridgeTokens[id] = nil
            self.browserTabs[id] = .init(bridge: .failed, message: message)
        }
    }

    func applyBridge(_ event: CLIEvent, to id: UUID) {
        guard event.schema == nil || event.schema == 1 else { return }
        switch event.kind {
        case "listening":
            guard let url = event.url, let host = URL(string: url)?.host(), ["127.0.0.1", "localhost", "::1", "[::1]"].contains(host) else {
                browserTabs[id]?.message = "Seven’s browser endpoint isn’t on this Mac; Sliccy won’t use it."
                return
            }
            browserTabs[id]?.bridge = .ready(url)
            browserTabs[id]?.message = nil
            refreshTabs(id)
        case "error":
            browserTabs[id]?.message = redacted(event.message ?? "Browser link error", id: id)
        default: break
        }
    }

    /// Ends the bridge's link and its loopback endpoint. Seven's browser and tabs stay open.
    func stopTabBridge(_ id: UUID) {
        tabBridgeTokens[id] = nil
        tabBridgeTasks.removeValue(forKey: id)?.cancel()
        tabBridges.removeValue(forKey: id)?.terminate()
        if session(id)?.isLive != false { browserTabs[id] = nil }
    }
}
