import Darwin
import Foundation
import Testing
@testable import Sliccy

@MainActor
struct RelaunchResumeTests {
    private func defaults() throws -> (UserDefaults, String) {
        let domain = "SliccyTests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: domain))
        // A CLI that cannot start, unless a test installs a fake one.
        defaults.set("/nonexistent/slicc", forKey: "sliccy.cli.path")
        return (defaults, domain)
    }

    private func local(_ name: String, _ connection: ConnectionState, profile: String) -> Session {
        Session(name: name, device: "This Mac", kind: .browser, profile: profile, connection: connection,
                access: .init(), usesLiveRuntime: true, localBrowserProfile: profile, localAccess: .init())
    }

    private func remote(_ name: String, _ connection: ConnectionState) -> Session {
        Session(name: name, device: "Remote SLICC", kind: .remote, profile: "Remote", connection: connection,
                access: .init(browser: nil, network: false), usesLiveRuntime: true)
    }

    private func endpoint(profile: String) -> CLIBrowserEndpoint {
        profile == "six" ? .init(cdp: "http://127.0.0.1:9222", userDataDir: "/tmp/Slicc/profiles/browser-coding-agent-chrome", six: true)
                         : .init(cdp: "http://127.0.0.1:9223", userDataDir: LocalBrowserChoice.profilesDirectory.appendingPathComponent(profile).path)
    }

    /// No processes left over.
    private var system: RelaunchSystem {
        var system = RelaunchSystem()
        system.facts = { _ in nil }
        system.signal = { _, _ in 0 }
        return system
    }

    /// A store whose CLI lists these browsers as open.
    private func relaunched(_ defaults: UserDefaults, vault: JoinURLVault? = nil, open: [String]?) -> WorkspaceStore {
        let store = WorkspaceStore(defaults: defaults, joinVault: vault)
        store.relaunchSystem = system
        let endpoints = open.map { $0.map(endpoint) }
        store.listBrowsers = { _, _ in endpoints }
        return store
    }

    private func settle(_ store: WorkspaceStore, _ ids: [UUID]) async {
        for id in ids { await store.connections[id]?.value }
    }

    @Test func aQuitRecordsTheLiveLinksAndTheNextLaunchLinksThemAgain() async throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let linked = local("Linked", .connected, profile: "six")
        let reconnecting = local("Reconnecting", .reconnecting, profile: "work")
        let idle = local("Idle", .disconnected, profile: "home")
        let far = remote("Remote", .connected)
        let vault = MemoryJoinURLVault()
        vault.items[far.id] = "https://www.sliccy.ai/join/secret"

        let old = WorkspaceStore(defaults: defaults, joinVault: vault)
        old.sessions = [linked, reconnecting, idle, far]
        old.credentialOffers = [linked.id]
        old.save()
        old.shutdown()

        // Quitting detaches every link but keeps the record of the ones that were live.
        let raw = try #require(defaults.data(forKey: RelaunchLinks.key))
        #expect(!String(decoding: raw, as: UTF8.self).contains("secret"))
        let record = try JSONDecoder().decode(RelaunchLinks.self, from: raw)
        #expect(record.links.map(\.id) == [linked.id, reconnecting.id, far.id])
        #expect(record.links.map(\.local) == [true, true, false])

        let new = relaunched(defaults, vault: vault, open: ["six", "work"])
        #expect(new.sessions.allSatisfy { $0.connection == .disconnected })
        let task = try #require(new.resumeAfterRelaunch(graceWait: .zero, detachWait: .zero))
        // While the previous CLIs exit, resuming sessions are busy, not offering Connect.
        #expect(new.session(linked.id)?.connection == .connecting)
        #expect(new.session(linked.id)?.connectionMessage?.contains("Sliccy restarted") == true)
        #expect(new.reconfiguring == [linked.id, reconnecting.id, far.id])
        await task.value

        #expect(new.reconfiguring.isEmpty)
        #expect(new.liveTokens[linked.id] != nil)
        #expect(new.liveTokens[reconnecting.id] != nil)
        #expect(new.liveTokens[far.id] != nil)
        #expect(new.liveTokens[idle.id] == nil)
        #expect(new.credentialSession == nil)
        // Credential offering stays memory-only; only an in-app update carries it over.
        #expect(new.credentialOffers.isEmpty)

        // The record is read once: a second call in the same launch does nothing.
        #expect(new.resumeAfterRelaunch() == nil)
        await settle(new, [linked.id, reconnecting.id, far.id])
    }

    @Test func aCrashLeavesTheLastSavedLinksAndOrphanedCLIsAreDetached() async throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let linked = local("Linked", .connected, profile: "six")
        let stuck = local("Stuck", .connected, profile: "work")
        let orphan = CLIProcessIdentity(pid: 4242, started: 1_000)
        let foreign = CLIProcessIdentity(pid: 4343, started: 2_000)
        // The crashed launch saved its links with their CLI processes, and never shut down.
        let crashed = RelaunchLinks(written: Date(), links: [.init(id: linked.id, local: true, processes: [orphan]),
                                                             .init(id: stuck.id, local: true, processes: [foreign])])
        let seed = WorkspaceStore(defaults: defaults)
        seed.sessions = [linked, stuck]
        seed.save()
        defaults.set(try JSONEncoder().encode(crashed), forKey: RelaunchLinks.key)

        final class Processes: @unchecked Sendable {
            let lock = NSLock()
            var running: [Int32: CLIProcessIdentity.Facts] = [
                4242: .init(started: 1_000, parent: 1, uid: getuid()),
                // Same PID and start time, but another parent: not ours to signal.
                4343: .init(started: 2_000, parent: 777, uid: getuid()),
            ]
            var signals: [Int32] = []
        }
        let processes = Processes()
        let new = relaunched(defaults, open: ["six", "work"])
        var system = system
        system.facts = { pid in processes.lock.withLock { processes.running[pid] } }
        system.signal = { pid, signal in
            processes.lock.withLock {
                processes.signals.append(pid)
                if signal == SIGTERM { processes.running[pid] = nil }
            }
            return 0
        }
        new.relaunchSystem = system
        let task = try #require(new.resumeAfterRelaunch(graceWait: .milliseconds(20), detachWait: .milliseconds(100)))
        // The record keeps the old processes while the resume waits for them.
        #expect(try JSONDecoder().decode(RelaunchLinks.self, from: #require(defaults.data(forKey: RelaunchLinks.key)))
            .links.flatMap(\.processes) == [orphan, foreign])
        await task.value

        #expect(processes.lock.withLock { processes.signals } == [4242])
        #expect(new.liveTokens[linked.id] != nil)
        // Two CLIs never serve one profile: the one still running blocks the relink.
        #expect(new.liveTokens[stuck.id] == nil)
        #expect(new.relaunchFailed.contains(stuck.id))
        #expect(new.session(stuck.id)?.connection == .disconnected)
        #expect(new.session(stuck.id)?.connectionMessage?.contains("has not exited") == true)
        #expect(new.statusTitle(try #require(new.session(stuck.id))) == "Couldn't reconnect")
        // Still running, so it stays known: Connect waits for it rather than overlapping it.
        #expect(new.inheritedProcesses[stuck.id] == [foreign])
        #expect(new.inheritedProcesses[linked.id] == nil)
        new.reconnect(stuck.id)
        try await Task.sleep(for: .milliseconds(300))
        #expect(new.session(stuck.id)?.connection == .connecting)
        #expect(new.liveProcesses[stuck.id] == nil)
        new.disconnect(stuck.id)
        await settle(new, [linked.id])
    }

    @Test func aRemoteLinkWithoutASavedJoinURLStillDetachesItsOrphan() async throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        // Crashed while a new remote session was linking: its join URL was never saved.
        let linking = remote("Linking", .connecting)
        let orphan = CLIProcessIdentity(pid: 4242, started: 1_000)
        let seed = WorkspaceStore(defaults: defaults)
        seed.sessions = [linking]
        seed.save()
        defaults.set(try JSONEncoder().encode(RelaunchLinks(written: Date(), links: [.init(id: linking.id, local: false, processes: [orphan])])),
                     forKey: RelaunchLinks.key)
        final class Signals: @unchecked Sendable { let lock = NSLock(); var sent: [Int32] = [] }
        let signals = Signals()
        let new = relaunched(defaults, open: nil)
        var system = system
        system.facts = { pid in signals.lock.withLock { signals.sent.isEmpty } ? .init(started: 1_000, parent: 1, uid: getuid()) : nil }
        system.signal = { pid, _ in signals.lock.withLock { signals.sent.append(pid) }; return 0 }
        new.relaunchSystem = system
        let task = try #require(new.resumeAfterRelaunch(graceWait: .zero, detachWait: .seconds(2)))
        // Its process stays in the record until it is gone.
        #expect(WorkspaceStore.loadRelaunchLinks(defaults)?.links.flatMap(\.processes) == [orphan])
        await task.value
        #expect(signals.lock.withLock { signals.sent } == [4242])
        #expect(new.credentialSession == nil)
        #expect(new.liveTokens[linking.id] == nil)
        #expect(new.relaunchFailed == [linking.id])
        #expect(new.session(linking.id)?.connectionMessage?.contains("join URL wasn't saved") == true)
        #expect(defaults.data(forKey: RelaunchLinks.key) == nil)
    }

    @Test func linksThePersonEndedAreNotResumed() throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let linked = local("Linked", .connected, profile: "six")
        let other = local("Other", .connected, profile: "work")
        let store = WorkspaceStore(defaults: defaults)
        store.sessions = [linked, other]
        store.save()
        #expect(WorkspaceStore.loadRelaunchLinks(defaults)?.links.count == 2)

        store.disconnect(linked.id)
        #expect(WorkspaceStore.loadRelaunchLinks(defaults)?.links.map(\.id) == [other.id])
        store.setLocalEntitlement(.browser, enabled: false, for: other.id)
        #expect(defaults.data(forKey: RelaunchLinks.key) == nil)
        store.shutdown()
        #expect(defaults.data(forKey: RelaunchLinks.key) == nil)

        let new = relaunched(defaults, open: ["six", "work"])
        #expect(new.resumeAfterRelaunch() == nil)
        #expect(new.liveTokens.isEmpty)
        #expect(new.relaunchFailed.isEmpty)
    }

    @Test func aClosedBrowserOrAMissingJoinURLShowsCouldNotReconnect() async throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let closed = local("Closed", .connected, profile: "work")
        let unknown = local("Unknown", .connected, profile: "home")
        let unsaved = remote("Unsaved", .connected)
        let seed = WorkspaceStore(defaults: defaults)
        seed.sessions = [closed, unknown, unsaved]
        seed.save()

        let new = relaunched(defaults, open: [])
        let task = try #require(new.resumeAfterRelaunch(graceWait: .zero, detachWait: .zero))
        // A remote session that never saved its join URL doesn't ask for it at launch.
        #expect(new.credentialSession == nil)
        #expect(new.relaunchFailed.contains(unsaved.id))
        #expect(new.session(unsaved.id)?.connectionMessage?.hasPrefix("Couldn't reconnect after Sliccy restarted") == true)
        await task.value

        // A relaunch never opens a browser the person closed.
        #expect(new.liveTokens[closed.id] == nil)
        #expect(new.liveTokens[unknown.id] == nil)
        #expect(new.relaunchFailed == [closed.id, unknown.id, unsaved.id])
        #expect(new.session(closed.id)?.connectionMessage?.contains("Chrome isn't open with this profile") == true)
        #expect(new.session(closed.id)?.entries.last?.text.hasPrefix("Couldn't reconnect") == true)
        #expect(new.statusTitle(try #require(new.session(closed.id))) == "Couldn't reconnect")
        // Nothing is still waiting, so the record now lists no links.
        #expect(defaults.data(forKey: RelaunchLinks.key) == nil)

        // Connect clears the state and tries again.
        new.reconnect(closed.id)
        #expect(!new.relaunchFailed.contains(closed.id))
        #expect(new.statusTitle(try #require(new.session(closed.id))) == "Connecting")
        await settle(new, [closed.id])
    }

    @Test func aBrowserListTheCLICannotGiveDoesNotBlockTheRelink() async throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let linked = local("Linked", .connected, profile: "work")
        let seed = WorkspaceStore(defaults: defaults)
        seed.sessions = [linked]
        seed.save()
        let new = relaunched(defaults, open: nil)
        await new.resumeAfterRelaunch(graceWait: .zero, detachWait: .zero)?.value
        #expect(new.liveTokens[linked.id] != nil)
        await settle(new, [linked.id])
    }

    @Test func aRelinkThatFailsIsShownAsCouldNotReconnect() async throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let linked = local("Linked", .connected, profile: "six")
        let seed = WorkspaceStore(defaults: defaults)
        seed.sessions = [linked]
        seed.save()
        let new = relaunched(defaults, open: ["six"])
        await new.resumeAfterRelaunch(graceWait: .zero, detachWait: .zero)?.value
        // The CLI can't start: the link ends before it reached SLICC.
        await settle(new, [linked.id])
        #expect(new.session(linked.id)?.connection == .disconnected)
        #expect(new.relaunchFailed == [linked.id])
        #expect(new.session(linked.id)?.connectionMessage?.hasPrefix("Couldn't reconnect after Sliccy restarted: ") == true)
        #expect(new.relaunching.isEmpty)
    }

    @Test func disconnectCancelsOnlyThatSessionsResume() async throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let first = local("First", .connected, profile: "six")
        let second = local("Second", .connected, profile: "work")
        let old = CLIProcessIdentity(pid: 4242, started: 1_000)
        let seed = WorkspaceStore(defaults: defaults)
        seed.sessions = [first, second]
        seed.save()
        defaults.set(try JSONEncoder().encode(RelaunchLinks(written: Date(), links: [
            .init(id: first.id, local: true, processes: [old]), .init(id: second.id, local: true, processes: [old]),
        ])), forKey: RelaunchLinks.key)

        final class Exit: @unchecked Sendable { let lock = NSLock(); var exited = false }
        let exit = Exit()
        let new = relaunched(defaults, open: ["six", "work"])
        var system = system
        // Still exiting on its own, with this process as parent: never signalled.
        system.facts = { _ in exit.lock.withLock { exit.exited } ? nil : .init(started: 1_000, parent: getpid(), uid: getuid()) }
        new.relaunchSystem = system
        let task = try #require(new.resumeAfterRelaunch(graceWait: .zero, detachWait: .seconds(5)))
        new.reconnect(first.id)
        #expect(new.liveTokens[first.id] == nil)
        new.disconnect(first.id)
        #expect(!new.reconfiguring.contains(first.id))
        #expect(WorkspaceStore.loadRelaunchLinks(defaults)?.links.map(\.id) == [second.id])
        // Connect right away waits for the inherited CLI, as it does for one of its own.
        new.reconnect(first.id)
        try await Task.sleep(for: .milliseconds(300))
        #expect(new.session(first.id)?.connection == .connecting)
        #expect(new.liveProcesses[first.id] == nil)
        exit.lock.withLock { exit.exited = true }
        await task.value
        // Then it goes on, and fails here only because the test's CLI can't start.
        await settle(new, [first.id])
        #expect(new.session(first.id)?.connection == .disconnected)
        #expect(new.inheritedProcesses[first.id] == nil)
        #expect(!new.relaunchFailed.contains(first.id))
        #expect(new.liveTokens[second.id] != nil)
        await settle(new, [second.id])
    }

    @Test func anUpdateResumeTakesPrecedence() async throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let linked = local("Linked", .connected, profile: "six")
        let old = WorkspaceStore(defaults: defaults)
        old.sessions = [linked]
        old.credentialOffers = [linked.id]
        old.save()
        old.prepareUpdateRelaunch(build: "7")
        old.shutdown()

        let new = relaunched(defaults, open: ["six"])
        let update = try #require(new.resumeAfterUpdate(build: "8", detachWait: .milliseconds(10)))
        #expect(new.resumeAfterRelaunch(graceWait: .zero, detachWait: .zero) == nil)
        await update.value
        #expect(new.liveTokens[linked.id] != nil)
        #expect(new.credentialOffers.contains(linked.id))
        await settle(new, [linked.id])
    }

    @Test func previewsNeitherRecordNorResume() throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let linked = local("Linked", .connected, profile: "six")
        defaults.set(try JSONEncoder().encode(RelaunchLinks(written: Date(), links: [.init(id: linked.id, local: true)])),
                     forKey: RelaunchLinks.key)
        let preview = WorkspaceStore(preview: true, defaults: defaults)
        preview.sessions.append(linked)
        #expect(preview.resumeAfterRelaunch() == nil)
        preview.save()
        preview.shutdown()
        #expect(WorkspaceStore.loadRelaunchLinks(defaults)?.links.map(\.id) == [linked.id])
    }

    @Test func aRealLinkIsRecordedWithItsProcessAndLinksAgainAfterAQuit() async throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let dir = FileManager.default.temporaryDirectory.appending(path: "sliccy-relaunch-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let capabilities = Bundle.module.resourceURL!.appending(path: "Fixtures/capabilities.json")
        let linked = #"{"schema":1,"event":"linked","caps":["cdp"],"tab":"https://www.sliccy.ai/7/"}"#
        let profileDir = LocalBrowserChoice.profilesDirectory.appendingPathComponent("work").path
        let browsers = #"{"schema":1,"entries":[{"id":"cdp:127.0.0.1:9","kind":"endpoint","endpoint":{"cdp":"http://127.0.0.1:9","userDataDir":"\#(profileDir)"}},{"id":"chrome","kind":"installed","installed":{"id":"chrome"}}]}"#
        let script = dir.appending(path: "slicc")
        try """
        #!/bin/sh
        if [ "$1" = capabilities ]; then cat '\(capabilities.path)'; exit 0; fi
        # Chrome runs in the profile once the first run launched it.
        if [ "$1" = browsers ]; then
          if [ -f "\(dir.path)/runs" ]; then printf '%s\\n' '\(browsers)'; else echo '{"schema":1,"entries":[]}'; fi
          exit 0
        fi
        echo "$2" >> "\(dir.path)/runs"
        printf '%s\\n' '\(linked)'
        # Runs until the store's shutdown stops it (each test defers one), as the CLI does.
        exec sleep 60
        """.write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
        defaults.set(script.path, forKey: "sliccy.cli.path")

        let first = WorkspaceStore(defaults: defaults)
        // Stop every child even when an expectation below throws, so none outlives the test.
        defer { first.shutdown() }
        let id = first.createLocalBrowser(name: "Work", profile: "work")
        let deadline = ContinuousClock.now.advanced(by: .seconds(10))
        while first.session(id)?.connection != .connected, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(first.session(id)?.connection == .connected)
        let pid = try #require(first.liveProcesses[id]?.runningPID)
        let recorded = try #require(WorkspaceStore.loadRelaunchLinks(defaults))
        #expect(recorded.links.map(\.id) == [id])
        #expect(recorded.links.first?.processes.map(\.pid) == [pid])
        first.shutdown()

        // The default system: real process identities and the CLI's browser list.
        let second = WorkspaceStore(defaults: defaults)
        defer { second.shutdown() }
        let task = try #require(second.resumeAfterRelaunch(graceWait: .seconds(2), detachWait: .seconds(5)))
        await task.value
        #expect(!RelaunchSystem().isRunning(try #require(recorded.links.first?.processes.first)))
        let relinked = ContinuousClock.now.advanced(by: .seconds(10))
        while second.session(id)?.connection != .connected, ContinuousClock.now < relinked {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(second.session(id)?.connection == .connected)
        #expect(second.session(id)?.entries.last?.text == "Reconnected after Sliccy restarted.")
        #expect(second.relaunchFailed.isEmpty)
        // The first run launched the profile; the relink attaches to the browser that stayed open.
        let runs = try String(contentsOf: dir.appending(path: "runs"), encoding: .utf8)
        #expect(runs.split(separator: "\n") == ["chrome", "cdp:127.0.0.1:9"])
    }

    @Test func aRelinkAfterARestartAsksForCapabilitiesOnce() async throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let dir = FileManager.default.temporaryDirectory.appending(path: "sliccy-relaunch-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let capabilities = Bundle.module.resourceURL!.appending(path: "Fixtures/capabilities.json")
        let linked = #"{"schema":1,"event":"linked","caps":["cdp"],"tab":"https://www.sliccy.ai/7/"}"#
        let profileDir = LocalBrowserChoice.profilesDirectory.appendingPathComponent("work").path
        let browsers = #"{"schema":1,"entries":[{"id":"cdp:127.0.0.1:9","kind":"endpoint","endpoint":{"cdp":"http://127.0.0.1:9","userDataDir":"\#(profileDir)"}}]}"#
        try browsers.write(to: dir.appending(path: "browsers.json"), atomically: true, encoding: .utf8)
        let script = dir.appending(path: "slicc")
        try """
        #!/bin/sh
        echo "$1" >> "\(dir.path)/calls"
        if [ "$1" = capabilities ]; then cat '\(capabilities.path)'; exit 0; fi
        if [ "$1" = browsers ]; then cat "\(dir.path)/browsers.json"; exit 0; fi
        printf '%s\\n' '\(linked)'
        exec sleep 60
        """.write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
        defaults.set(script.path, forKey: "sliccy.cli.path")
        let work = local("Work", .connected, profile: "work")
        let old = WorkspaceStore(defaults: defaults)
        old.sessions = [work]
        old.save()
        old.shutdown()

        let store = WorkspaceStore(defaults: defaults)
        defer { store.shutdown() }
        store.relaunchSystem = system
        let task = try #require(store.resumeAfterRelaunch(graceWait: .zero, detachWait: .zero))
        await task.value
        let deadline = ContinuousClock.now.advanced(by: .seconds(10))
        while store.session(work.id)?.connection != .connected, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(store.session(work.id)?.connection == .connected)
        let calls = try String(contentsOf: dir.appending(path: "calls"), encoding: .utf8).split(separator: "\n")
        #expect(calls == ["capabilities", "browsers", "browsers", "--browser"])
    }

    @Test func aNewSessionIsSavedWithItsCLIBeforeItsFirstEvent() async throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let dir = FileManager.default.temporaryDirectory.appending(path: "sliccy-relaunch-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let capabilities = Bundle.module.resourceURL!.appending(path: "Fixtures/capabilities.json")
        let script = dir.appending(path: "slicc")
        // Starts, then says nothing until it is stopped: a crash now must not lose the session.
        try """
        #!/bin/sh
        if [ "$1" = capabilities ]; then cat '\(capabilities.path)'; exit 0; fi
        if [ "$1" = browsers ]; then echo '{"schema":1,"entries":[]}'; exit 0; fi
        exec sleep 60
        """.write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
        defaults.set(script.path, forKey: "sliccy.cli.path")

        let store = WorkspaceStore(defaults: defaults)
        defer { store.shutdown() }
        let id = store.createLocalBrowser(name: "New", profile: "work")
        let deadline = ContinuousClock.now.advanced(by: .seconds(10))
        while store.liveProcesses[id]?.runningPID == nil || WorkspaceStore.loadRelaunchLinks(defaults) == nil,
              ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        let pid = try #require(store.liveProcesses[id]?.runningPID)
        #expect(WorkspaceStore.loadRelaunchLinks(defaults)?.links.first?.processes.map(\.pid) == [pid])
        // What the next launch would load after a crash here: the session and its link.
        let next = WorkspaceStore(defaults: defaults)
        #expect(next.session(id)?.localBrowserProfile == "work")
        #expect(next.pendingRelaunch?.links.map(\.id) == [id])
    }

    @Test func processIdentityRejectsAReusedPID() async throws {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        defer { if child.isRunning { child.terminate() } }
        let identity = try #require(CLIProcessIdentity.current(child.processIdentifier))
        let system = RelaunchSystem()
        #expect(system.isRunning(identity))
        // Its parent is this process, so it isn't an orphan of a previous launch.
        #expect(!system.isOrphan(identity))
        #expect(!system.isRunning(.init(pid: identity.pid, started: identity.started + 1)))
        child.terminate()
        // Poll: waitUntilExit would block the main actor, and every test on it, until the child exits.
        let deadline = ContinuousClock.now.advanced(by: .seconds(10))
        while system.isRunning(identity), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(20)) }
        #expect(!system.isRunning(identity))
        #expect(CLIProcessIdentity.current(-1) == nil)
    }
}
