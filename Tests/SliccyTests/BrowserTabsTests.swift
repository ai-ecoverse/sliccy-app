import Foundation
import Testing
@testable import Sliccy

@MainActor
struct BrowserTabsTests {
    @Test func parsesPlaywrightTabList() {
        let text = """
        1: [EDE7883F] https://pile.example/inbox/topics "Enterprise Support – Topics"
        2: [2E4ACC98] https://app.example.com/client?x=… "Say \\"hi\\" (Channel)" (active)
        3: [31DC3CB7] about:blank ""
        not a tab line
        """
        let tabs = TabList.parse(text)
        #expect(tabs.map(\.id) == ["EDE7883F", "2E4ACC98", "31DC3CB7"])
        #expect(tabs[0].url == "https://pile.example/inbox/topics")
        #expect(tabs[0].title == "Enterprise Support – Topics")
        #expect(tabs[0].isActive == false)
        #expect(tabs[1].isActive)
        #expect(tabs[1].url == "https://app.example.com/client?x=…")
        #expect(tabs[2].title == "" && tabs[2].displayTitle == "about:blank")
        #expect(TabList.parse("No tabs open\n").isEmpty)
    }

    @Test func dragPayloadRoundTripsAndRejectsOtherText() throws {
        let id = UUID()
        let payload = TabDragPayload(session: id, tab: "ABC")
        #expect(TabDragPayload(payload.encoded) == payload)
        #expect(TabDragPayload("https://example.com") == nil)
        #expect(TabDragPayload("sliccy-tab\nnot-a-uuid\nABC") == nil)
        #expect(TabDragPayload("sliccy-tab\n\(id.uuidString)\n") == nil)
    }

    @Test func commandsUseAnIsolatedSessionAndNeverPutTabStateInArguments() {
        let id = UUID()
        let endpoint = "http://127.0.0.1:9333"
        let session = "-s=" + TabCommand.session(id)
        #expect(TabCommand.list(id, endpoint: endpoint).arguments == [session, "--cdp", endpoint, "tab-list"])
        #expect(TabCommand.select(id, endpoint: endpoint, index: 2).arguments.starts(with: [session, "--cdp", endpoint, "tab-select", "2", "--foreground"]))
        #expect(TabCommand.close(id, endpoint: endpoint, tab: "T1").arguments.starts(with: [session, "--cdp", endpoint, "tab-close", "--tab", "T1"]))
        #expect(TabCommand.capture(id, endpoint: endpoint, tab: "T1").arguments.contains("--no-from"))
        let document = Data(#"{"teleport":1,"url":"https://example.com/","cookies":[{"name":"sid","value":"secret"}],"origins":[]}"#.utf8)
        let load = TabCommand.load(id, endpoint: endpoint, document: document)
        #expect(load.arguments.starts(with: [session, "--cdp", endpoint, "teleport", "--from", "-"]))
        #expect(load.input == document)
        #expect(!load.arguments.joined().contains("secret"))
    }

    @Test func reorderMatchesArrayMoveSemantics() {
        let tabs = ["a", "b", "c", "d"].map { BrowserTab(id: $0, title: $0, url: "https://\($0).test/") }
        #expect(TabList.moving(tabs, from: [0], to: 3).map(\.id) == ["b", "c", "a", "d"])
        #expect(TabList.moving(tabs, from: [3], to: 0).map(\.id) == ["d", "a", "b", "c"])
        #expect(TabList.moving(tabs, from: [1, 2], to: 4).map(\.id) == ["a", "d", "b", "c"])
        #expect(TabList.moving(tabs, from: [2], to: 2).map(\.id) == ["a", "b", "c", "d"])
    }

    @Test func demoTabsActivateCloseAndReorder() throws {
        let store = WorkspaceStore(preview: true, defaults: nil)
        let id = store.sessions[0].id
        #expect(store.tabAvailability(id) == .ready)
        store.loadTabs(id)
        let tabs = try #require(store.browserTabs[id]?.tabs)
        #expect(tabs.count == 4 && tabs[0].isActive)

        store.activateTab(tabs[2].id, in: id)
        #expect(store.browserTabs[id]?.tabs.filter(\.isActive).map(\.id) == [tabs[2].id])

        store.moveTabs(in: id, from: [2], to: 0)
        #expect(store.browserTabs[id]?.tabs.first?.id == tabs[2].id)

        store.closeTab(tabs[2].id, in: id)
        #expect(store.browserTabs[id]?.tabs.count == 3)
        #expect(store.browserTabs[id]?.tabs.first?.isActive == true, "closing the front tab brings its neighbour forward")
    }

    @Test func demoTabsTeleportBetweenInstances() throws {
        let store = WorkspaceStore(preview: true, defaults: nil)
        let source = store.sessions[0].id, destination = store.sessions[1].id
        store.loadTabs(source); store.loadTabs(destination)
        let tab = try #require(store.browserTabs[source]?.tabs.last)
        let before = store.browserTabs[destination]?.tabs.count ?? 0
        let payload = TabDragPayload(session: source, tab: tab.id)
        #expect(store.canTeleport(payload, to: destination))
        #expect(!store.canTeleport(payload, to: source))
        #expect(store.teleportTab(payload, to: destination))
        #expect(store.browserTabs[source]?.tabs.contains { $0.id == tab.id } == false)
        let moved = try #require(store.browserTabs[destination]?.tabs.last)
        #expect(store.browserTabs[destination]?.tabs.count == before + 1)
        #expect(moved.url == tab.url && moved.title == tab.title && !moved.isActive)
        #expect(!store.teleportTab(payload, to: destination), "a tab that already left can't move again")
    }

    @Test func tabsNeedAConnectedInstanceWithBrowserControl() {
        let store = WorkspaceStore(preview: true, defaults: nil)
        let disconnected = store.sessions[2].id
        #expect(store.tabAvailability(disconnected) == .disconnected)
        let id = store.sessions[0].id
        store.setDemoEntitlement(.browser, enabled: false, for: id)
        #expect(store.tabAvailability(id) == .browserOff)
        store.loadTabs(store.sessions[1].id)
        let tab = store.browserTabs[store.sessions[1].id]!.tabs[0]
        #expect(!store.canTeleport(.init(session: store.sessions[1].id, tab: tab.id), to: id))
        #expect(!store.canTeleport(.init(session: store.sessions[1].id, tab: tab.id), to: disconnected))
    }

    @Test func demoAndLiveInstancesNeverExchangeTabs() {
        let store = WorkspaceStore(preview: true, defaults: nil)
        let demo = store.sessions[0].id, live = store.sessions[1].id
        store.loadTabs(demo)
        store.update(live) { $0.usesLiveRuntime = true }
        store.browserTabs[live] = .init(tabs: [], bridge: .ready("http://127.0.0.1:9333"), loaded: true)
        let tab = store.browserTabs[demo]!.tabs[0]
        #expect(store.tabAvailability(live) == .ready)
        #expect(!store.canTeleport(.init(session: demo, tab: tab.id), to: live))
        #expect(!store.teleportTab(.init(session: demo, tab: tab.id), to: live))
        #expect(store.errorMessage == "Demo and live instances can’t exchange tabs.")
        #expect(store.browserTabs[demo]?.tabs.contains(tab) == true)
    }

    @Test func liveReorderIsRefusedBecauseCDPCantMoveTabs() {
        let store = WorkspaceStore(preview: true, defaults: nil)
        let id = store.sessions[1].id
        store.update(id) { $0.usesLiveRuntime = true }
        let tabs = [BrowserTab(id: "A", title: "A", url: "https://a.test/"), BrowserTab(id: "B", title: "B", url: "https://b.test/")]
        store.browserTabs[id] = .init(tabs: tabs, bridge: .ready("http://127.0.0.1:9333"), loaded: true)
        store.moveTabs(in: id, from: [0], to: 2)
        #expect(store.browserTabs[id]?.tabs == tabs)
        #expect(store.browserTabs[id]?.message == store.liveReorderUnsupported)
    }

    @Test func bridgeOnlyAcceptsLoopbackEndpoints() {
        let store = WorkspaceStore(preview: true, defaults: nil)
        let id = store.sessions[1].id
        store.update(id) { $0.usesLiveRuntime = true }
        store.browserTabs[id] = .init(bridge: .starting)
        store.applyBridge(CLIEvent(schema: 1, event: "listening", url: "http://192.168.1.5:9333"), to: id)
        #expect(store.browserTabs[id]?.endpoint == nil)
        store.applyBridge(CLIEvent(schema: 1, event: "listening", url: "http://127.0.0.1:9333"), to: id)
        #expect(store.browserTabs[id]?.endpoint == "http://127.0.0.1:9333")
        store.stopTabBridge(id)
        #expect(store.browserTabs[id] == nil)
    }

    @Test func localSessionsUseTheirBrowsersEndpointWithoutABridge() {
        let store = WorkspaceStore(preview: true, defaults: nil)
        let id = store.sessions[0].id
        store.update(id) { $0.usesLiveRuntime = true; $0.localBrowserProfile = "Review"; $0.connection = .connected }
        store.cdpSupported.insert(id)
        #expect(store.tabAvailability(id) == .starting, "connected, but the CLI hasn't reported the browser yet")
        store.startTabBridge(id)
        #expect(store.tabBridges[id] == nil, "local sessions never start a bridge")
        store.localBrowserEndpoints[id] = "http://127.0.0.1:1"
        #expect(store.tabAvailability(id) == .ready)
        #expect(store.tabEndpoint(id) == "http://127.0.0.1:1")
        store.clearLiveConnection(id)
        #expect(store.tabAvailability(id) == .disconnected && store.tabEndpoint(id) == nil)
    }

    @Test func linkLossStopsTheRemoteBridge() {
        let store = WorkspaceStore(preview: true, defaults: nil)
        let id = store.sessions[1].id
        store.update(id) { $0.usesLiveRuntime = true; $0.connection = .connected }
        for kind in ["link-lost", "reconnecting"] {
            let child = CLIProcess()
            store.tabBridges[id] = child
            store.tabBridgeTokens[id] = UUID()
            store.browserTabs[id] = .init(bridge: .ready("http://127.0.0.1:9333"), loaded: true)
            store.applyLifecycle(CLIEvent(schema: 1, event: kind), to: id)
            #expect(store.tabBridges[id] == nil && store.tabBridgeTokens[id] == nil, "\(kind)")
            #expect(store.browserTabs[id] == nil && store.tabEndpoint(id) == nil, "\(kind)")
        }
    }

    @Test func bridgeEventsDecodeTheListeningURL() throws {
        var decoder = NDJSONDecoder()
        let events = try decoder.append(Data(#"{"schema":1,"event":"listening","url":"http://127.0.0.1:50123"}"# .utf8 + [10]))
        #expect(events.first?.kind == "listening")
        #expect(events.first?.url == "http://127.0.0.1:50123")
        #expect(CLIInvocation.cdp(join: "https://h/join/t").arguments == ["-", "cdp", "--json", "--port", "0"])
        #expect(CLIInvocation.cdp(join: "https://h/join/t").input == Data("https://h/join/t\n".utf8))
    }

    /// Many concurrent commands that wait on stdin (as `teleport --from -` does) must all
    /// finish: blocking pipe I/O can't starve the stdin writers.
    @Test(.timeLimit(.minutes(1))) func concurrentCommandsWithInputDoNotStarve() async throws {
        let results = try await withThrowingTaskGroup(of: Bool.self) { group in
            for index in 0..<48 {
                group.addTask {
                    let input = Data("document \(index)\n".utf8)
                    let result = try await TabRunner.run("/bin/cat", .init(arguments: [], input: input), deadline: .seconds(50))
                    return result.status == 0 && result.stdout == input
                }
            }
            var all: [Bool] = []
            for try await ok in group { all.append(ok) }
            return all
        }
        #expect(results.count == 48 && results.allSatisfy { $0 })
    }

    /// The child exits without reading a large stdin: the write fails quietly instead of
    /// SIGPIPE killing the test process (and Sliccy).
    @Test func largeInputToAnExitedChildDoesNotRaiseSIGPIPE() async throws {
        let input = Data(repeating: 65, count: 4 * 1024 * 1024)
        let result = try await TabRunner.run("/usr/bin/true", .init(arguments: [], input: input))
        #expect(result.status == 0)
    }

    /// A background descendant that keeps stdout open doesn't hold the result past the command's exit.
    @Test func descendantsHoldingThePipesDoNotBlockTheResult() async throws {
        let started = Date()
        let result = try await TabRunner.run("/bin/sh", .init(arguments: ["-c", "echo done; sleep 30 & exit 0"]), deadline: .seconds(20))
        #expect(result.status == 0 && result.stdout == Data("done\n".utf8))
        #expect(Date().timeIntervalSince(started) < 15)
    }

    /// Many commands whose descendants keep the pipes open must not exhaust threads:
    /// each finishes about a second after its command exits.
    @Test func lingeringDescendantsDoNotPinThreads() async throws {
        let started = Date()
        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<80 {
                group.addTask {
                    let result = try await TabRunner.run("/bin/sh", .init(arguments: ["-c", "echo ok; sleep 60 &"]), deadline: .seconds(40))
                    #expect(result.stdout == Data("ok\n".utf8), "\(result.status) \(result.stdout.count) \(result.stderr)")
                }
            }
            try await group.waitForAll()
        }
        #expect(Date().timeIntervalSince(started) < 30)
    }

    /// A task cancelled before the child starts still stops it, instead of leaving it to the deadline.
    @Test func cancelledBeforeStartStopsTheChild() async throws {
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await TabRunner.run("/bin/sleep", .init(arguments: ["60"]), deadline: .seconds(90))
        }
        let started = Date()
        _ = try? await task.value
        #expect(Date().timeIntervalSince(started) < 30, "terminated, not left to run for 60 s")
    }

    /// The same for a shell whose own child would otherwise carry on and write a file.
    @Test(.timeLimit(.minutes(1))) func cancelledBeforeStartNeverRunsTheScript() async throws {
        let marker = FileManager.default.temporaryDirectory.appending(path: "sliccy-cancel-\(UUID().uuidString)")
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await TabRunner.run("/bin/sh", .init(arguments: ["-c", "sleep 30 && touch '\(marker.path)'"]), deadline: .seconds(50))
        }
        _ = try? await task.value
        #expect(!FileManager.default.fileExists(atPath: marker.path), "the shell was terminated before its touch")
    }

    /// Finished commands release their process and output; tab polling must not accumulate them.
    @Test(.timeLimit(.minutes(1))) func finishedCommandsAreReleased() async throws {
        final class Weak: @unchecked Sendable { weak var value: AnyObject? }
        var refs: [Weak] = []
        for _ in 0..<10 {
            let ref = Weak()
            refs.append(ref)
            _ = try await TabRunner.run("/bin/echo", .init(arguments: ["hi"]), observe: { ref.value = $0 })
        }
        let failed = Weak()
        refs.append(failed)
        _ = try await TabRunner.run("/bin/sh", .init(arguments: ["-c", "exit 7"]), observe: { failed.value = $0 })
        // The grace timer holds each command for at most a second after it exits.
        while refs.contains(where: { $0.value != nil }) { try await Task.sleep(for: .milliseconds(100)) }
        #expect(refs.allSatisfy { $0.value == nil })
    }

    @Test func runnerTimesOutAndReportsStderr() async throws {
        await #expect(throws: TabCommandError.timeout) {
            _ = try await TabRunner.run("/bin/sleep", .init(arguments: ["60"]), deadline: .milliseconds(200))
        }
        let failed = try await TabRunner.run("/bin/sh", .init(arguments: ["-c", "echo nope >&2; exit 3"]))
        #expect(failed.status == 3 && failed.stderr == "nope\n")
    }

    @Test func teleportFailuresAreExplained() {
        #expect(TabCommandError.from(status: 1, stderr: "playwright-cli teleport: not implemented yet\n") == .teleportUnsupported)
        let released = "\nplaywright-cli teleport\n\nNot implemented yet.\n\nUnknown option: --no-from\n"
        #expect(TabCommandError.from(status: 1, stderr: released) == .teleportUnsupported)
        #expect(TabCommandError.from(status: 1, stderr: "teleport: the tab is gone\n") == .failed("teleport: the tab is gone"))
        #expect(TabCommandError.from(status: 1, stderr: "playwright-cli tab-select <index>\n\nUnknown option: --fg\n") == .failed("Unknown option: --fg"))
        #expect(TabCommandError.from(status: 2, stderr: "") == .failed("playwright-cli exited with status 2."))
    }
}
