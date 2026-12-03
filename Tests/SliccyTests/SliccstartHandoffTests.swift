import Foundation
import Testing
@testable import Sliccy

@MainActor
struct SliccstartHandoffTests {
    /// A preferences domain that only answers reads, so the import can't write to it.
    final class Preferences: PreferencesReading {
        var values: [String: Any]
        private(set) var reads: [String] = []
        init(_ values: [String: Any]) { self.values = values }
        func value(forKey key: String) -> Any? { reads.append(key); return values[key] }
    }

    private func defaults() throws -> (UserDefaults, String) {
        let domain = "SliccyTests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: domain))
        // A CLI that cannot start: these tests only observe that a link was started.
        defaults.set("/nonexistent/slicc", forKey: "sliccy.cli.path")
        return (defaults, domain)
    }

    /// slicc-cli's `ParseSpec` (internal/caps/fs/mount.go), to check what the CLI reads back.
    private func parseSpec(_ spec: String) -> (path: String, name: String, readOnly: Bool) {
        var rest = spec
        var readOnly = false
        if rest.hasSuffix(":ro") { readOnly = true; rest.removeLast(3) }
        var name = ""
        if let at = rest.lastIndex(of: ":"), at != rest.startIndex {
            let tail = String(rest[rest.index(after: at)...])
            if !tail.isEmpty, !tail.contains("/"), !tail.contains("\\") { name = tail; rest = String(rest[..<at]) }
        }
        return (rest, name, readOnly)
    }

    @Test func onlyTheLaunchArgumentFromSliccstartIsAHandoff() {
        #expect(SliccstartHandoff.requested(["/Applications/Sliccy.app/Contents/MacOS/Sliccy", "--from-sliccstart"]))
        #expect(!SliccstartHandoff.requested(["/Applications/Sliccy.app/Contents/MacOS/Sliccy"]))
        #expect(!SliccstartHandoff.requested(["--from-sliccstart"]))
        #expect(!SliccstartHandoff.requested(["Sliccy", "--from-sliccstart=1", "--preview"]))
        #expect(SliccstartPreferences.domain == "com.slicc.sliccstart")
    }

    @Test func mountTableAndStartupPreferenceParseAsSliccstartDoes() {
        let table = """
        ~/Desktop/kb:/mnt/kb
        /Users/me/Some:Folder:/mnt/some
          /Users/me/trailing/ : /mnt/trailing/
        relative:/mnt/relative
        /Users/me/root:/
        /Users/me/dots/../x:/mnt/dots
        /Users/me/again:/mnt/kb
        no-separator
        """
        let source = Preferences([SliccstartSettings.mountTableKey: table, SliccstartSettings.startupKey: NSNumber(value: true)])
        let settings = SliccstartSettings(reading: source, homeDirectory: "/Users/me")
        #expect(settings.mounts == [
            .init(hostPath: "/Users/me/Desktop/kb", path: "/mnt/kb"),
            .init(hostPath: "/Users/me/Some:Folder", path: "/mnt/some"),
            .init(hostPath: "/Users/me/trailing", path: "/mnt/trailing"),
        ])
        #expect(settings.launchBrowserAtStartup == true)
        #expect(Set(source.reads) == [SliccstartSettings.mountTableKey, SliccstartSettings.startupKey])

        #expect(SliccstartSettings(reading: Preferences([SliccstartSettings.startupKey: false])).launchBrowserAtStartup == false)
        #expect(SliccstartSettings(reading: Preferences([SliccstartSettings.legacyStartupKey: "/Applications/Google Chrome.app"])).launchBrowserAtStartup == true)
        #expect(SliccstartSettings(reading: Preferences([SliccstartSettings.legacyStartupKey: ""])).launchBrowserAtStartup == false)
        let empty = SliccstartSettings(reading: Preferences([:]))
        #expect(empty.mounts.isEmpty)
        #expect(empty.launchBrowserAtStartup == nil)
    }

    @Test func importedFoldersAreNamedAfterSixsPathAndKeepExistingGrants() {
        let existing = FolderGrant(name: "kb", path: "/Users/me/Other", readOnly: true, enabled: false)
        let settings = SliccstartSettings(mounts: [
            .init(hostPath: "/Users/me/Desktop/kb", path: "/mnt/kb"),
            .init(hostPath: "/Users/me/Other", path: "/mnt/other"),
            .init(hostPath: "/Users/me/ro", path: "/workspace/ro"),
        ])
        let grants = settings.folderGrants(adding: [existing])
        #expect(grants.map(\.name) == ["kb", "kb-2", "ro-folder"])
        #expect(grants.map(\.path) == ["/Users/me/Other", "/Users/me/Desktop/kb", "/Users/me/ro"])
        // A folder that was already granted keeps its settings; imported ones stay read and write, as in six.
        #expect(grants[0] == existing)
        #expect(grants.dropFirst().allSatisfy { !$0.readOnly && $0.isEnabled })
    }

    @Test func mountSpecsReadBackAsTheSameFolderNameAndMode() {
        for (name, expected) in [("kb", "kb"), ("a:b", "a-b"), ("ro", "ro-folder"), ("..", "folder"), ("", "folder"), ("x\\y", "x-y"), ("tab\there", "tab-here")] {
            for readOnly in [true, false] {
                let grant = FolderGrant(name: name, path: "/Users/me/With:Colon", readOnly: readOnly)
                let parsed = parseSpec(grant.mountSpec)
                #expect(parsed.path == "/Users/me/With:Colon")
                #expect(parsed.name == expected)
                #expect(parsed.readOnly == readOnly)
            }
        }
    }

    @Test func offeredFoldersBecomeMountFlagsBeforeTheRunner() {
        let shared = FolderGrant(name: "kb", path: "/Users/me/kb", readOnly: false)
        let readOnly = FolderGrant(name: "docs", path: "/Users/me/docs")
        let off = FolderGrant(name: "off", path: "/Users/me/off", enabled: false)
        let missing = FolderGrant(name: "gone", path: "/Users/me/gone")
        let access = LocalAccessOptions(shell: true, folders: [shared, readOnly, off, missing])
        let folders = access.offeredFolders(isFolder: { $0 != missing.path })
        #expect(folders == [shared, readOnly])
        let invocation = CLIInvocation.localBrowser(profile: "six", access: access, folders: folders)
        #expect(invocation.arguments.filter { $0 == "--mount" }.count == 2)
        let mounts = invocation.arguments.indices.filter { invocation.arguments[$0] == "--mount" }.map { invocation.arguments[$0 + 1] }
        #expect(mounts == ["/Users/me/kb:kb", "/Users/me/docs:docs:ro"])
        #expect(Array(invocation.arguments.suffix(5)) == ["--no-sftp", "--runner", "/bin/zsh", "-c", "--"])
        // Without folders, nothing changes.
        #expect(!CLIInvocation.localBrowser(profile: "six").arguments.contains("--mount"))
    }

    @Test func folderSharingIsReportedOnlyWithTheFsCap() throws {
        func linked(_ caps: [String]) throws -> CLIEvent {
            try JSONDecoder().decode(CLIEvent.self, from: JSONSerialization.data(withJSONObject: ["schema": 1, "event": "linked", "caps": caps, "policy": LocalAccessOptions.localPolicy]))
        }
        let folder = FolderGrant(name: "kb", path: "/Users/me/kb", readOnly: false)
        let access = LocalAccessOptions(folders: [folder])
        let shared = try #require(access.resources(from: linked(["net", "cdp", "fs"]), browser: nil, offered: [folder]))
        #expect(shared.access.folders.map(\.path) == ["/Users/me/kb"])
        #expect(shared.access.folders.first?.readOnly == false)
        let none = try #require(access.resources(from: linked(["net", "cdp"]), browser: nil, offered: [folder]))
        #expect(none.access.folders.isEmpty)
    }

    @Test func savedSessionsWithoutFoldersStillDecode() throws {
        let old = #"{"network":false,"shell":true,"sftp":false}"#
        let access = try JSONDecoder().decode(LocalAccessOptions.self, from: Data(old.utf8))
        #expect(access.folders == nil)
        #expect(!access.network && access.shell)
    }

    @Test func handoffStartsSixsSessionOnceAndImportsSettingsOnce() throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let source = Preferences([SliccstartSettings.mountTableKey: "/Users/me/kb:/mnt/kb", SliccstartSettings.startupKey: true])
        let before = source.values.count

        let store = WorkspaceStore(defaults: defaults)
        let id = try #require(store.handOffFromSliccstart(settings: { SliccstartSettings(reading: source) }))
        let session = try #require(store.session(id))
        #expect(store.sessions.count == 1)
        #expect(session.localBrowserProfile == "six")
        #expect(session.localBrowserChoice == .chrome)
        #expect(session.localAccess?.folders?.map(\.name) == ["kb"])
        #expect(session.entries.last?.text == "Imported 1 shared folder from Sliccstart.")
        #expect(store.liveTokens[id] != nil)
        #expect(store.requestedSelection == id)
        #expect(store.offersDefaultBrowser)
        #expect(defaults.bool(forKey: WorkspaceStore.sliccstartImportKey))
        #expect(source.values.count == before)
        // The window appearing again in the same launch does nothing.
        let token = store.liveTokens[id]
        #expect(store.handOffFromSliccstart(settings: { Issue.record("read twice"); return .init() }) == nil)
        #expect(store.liveTokens[id] == token)
        store.finishDefaultBrowserOffer()
        store.shutdown()

        // A relaunch from Sliccstart links the same session and doesn't import again,
        // even after the user switched the imported folder off.
        let relaunched = WorkspaceStore(defaults: defaults)
        relaunched.update(id) { $0.localAccess?.folders?[0].enabled = false }
        let again = relaunched.handOffFromSliccstart(settings: { Issue.record("imported twice"); return .init() })
        #expect(again == id)
        #expect(relaunched.sessions.count == 1)
        #expect(relaunched.session(id)?.localAccess?.folders?.first?.isEnabled == false)
        #expect(relaunched.liveTokens[id] != nil)
        #expect(!relaunched.offersDefaultBrowser)
        relaunched.shutdown()
    }

    @Test func handoffReusesAnExistingSixSessionAndLeavesALinkedOneAlone() throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let store = WorkspaceStore(defaults: defaults)
        var six = WorkspaceStore.localSession(name: "Mine", browser: .chrome, profile: "six")
        six.connection = .connected
        six.localAccess?.folders = [.init(name: "kb", path: "/Users/me/kb", readOnly: true)]
        let work = WorkspaceStore.localSession(name: "Work", browser: .edge, profile: "work")
        store.sessions = [work, six]
        let settings = SliccstartSettings(mounts: [.init(hostPath: "/Users/me/kb", path: "/mnt/kb"), .init(hostPath: "/Users/me/p", path: "/mnt/p")])
        #expect(store.handOffFromSliccstart(settings: { settings }) == six.id)
        #expect(store.sessions.count == 2)
        #expect(store.session(six.id)?.localAccess?.folders?.map(\.path) == ["/Users/me/kb", "/Users/me/p"])
        #expect(store.session(six.id)?.localAccess?.folders?.first?.readOnly == true)
        // New folders reach a linked session by relinking it, as an access change does.
        #expect(store.session(six.id)?.connection == .connecting)
        #expect(store.reconfiguring == [six.id])
        #expect(store.session(work.id)?.localAccess?.folders == nil)
        store.shutdown()
    }

    @Test func aLinkedSixSessionWithNothingToImportIsLeftAlone() throws {
        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        let store = WorkspaceStore(defaults: defaults)
        var six = WorkspaceStore.localSession(name: "Mine", browser: .chrome, profile: "six")
        six.connection = .connected
        store.sessions = [six]
        #expect(store.handOffFromSliccstart(settings: { .init() }) == six.id)
        #expect(store.session(six.id)?.connection == .connected)
        #expect(store.reconfiguring.isEmpty)
        #expect(store.liveTokens.isEmpty)
    }

    @Test func aFolderTheCLISkipsIsNotReportedShared() throws {
        let kb = FolderGrant(name: "kb", path: "/Users/me/kb", readOnly: false)
        let keys = FolderGrant(name: "ssh", path: "/Users/me/.ssh")
        let reason = "slicc never shares this folder, which holds its own keys or a credential tool's files"
        #expect(LocalAccessOptions.skippedFolder(in: "--mount /Users/me/.ssh:ssh:ro: \(reason), skipping", offered: [kb, keys])?.path == keys.path)
        #expect(LocalAccessOptions.skippedFolder(in: "--mount /Users/me/.ssh:ssh:ro: \(reason), skipping", offered: [kb, keys])?.reason == reason)
        #expect(LocalAccessOptions.skippedFolder(in: "--mount /Users/me/kb:kb: not an existing folder", offered: [kb]) == nil)
        #expect(LocalAccessOptions.skippedFolder(in: "--mount /Users/me/other:x: invalid name, skipping", offered: [kb, keys]) == nil)

        let store = WorkspaceStore(defaults: nil)
        var session = WorkspaceStore.localSession(name: "SLICC", browser: .chrome, profile: "six")
        session.connection = .connected
        store.sessions = [session]
        store.offeredFolders[session.id] = [kb, keys]
        let linked = try JSONDecoder().decode(CLIEvent.self, from: JSONSerialization.data(withJSONObject: [
            "schema": 1, "event": "linked", "caps": ["net", "cdp", "fs"], "policy": LocalAccessOptions.localPolicy]))
        // The skip may be drained before or after `linked`; both end with only kb offered.
        store.applyLifecycle(linked, to: session.id)
        #expect(store.session(session.id)?.access.folders.map(\.path) == [kb.path, keys.path])
        store.applyStatus("--mount /Users/me/.ssh:ssh:ro: \(reason), skipping", to: session.id)
        #expect(store.session(session.id)?.access.folders.map(\.path) == [kb.path])
        #expect(store.skippedFolders[session.id]?[keys.path] == reason)
        store.applyLifecycle(linked, to: session.id)
        #expect(store.session(session.id)?.access.folders.map(\.path) == [kb.path])
        store.clearLiveConnection(session.id)
        #expect(store.skippedFolders[session.id] == nil)
    }

    @Test func previewsAndSettledOffersDoNothing() throws {
        let preview = WorkspaceStore(preview: true, defaults: nil)
        let count = preview.sessions.count
        #expect(preview.handOffFromSliccstart(settings: { Issue.record("read in preview"); return .init() }) == nil)
        #expect(preview.sessions.count == count)

        let (defaults, domain) = try defaults()
        defer { defaults.removePersistentDomain(forName: domain) }
        defaults.set(true, forKey: WorkspaceStore.defaultBrowserOfferKey)
        let store = WorkspaceStore(defaults: defaults)
        store.handOffFromSliccstart(settings: { .init() })
        #expect(!store.offersDefaultBrowser)
        #expect(store.sessions.first?.localAccess?.folders == nil)
        store.shutdown()
    }

    @Test func localFolderChangesWaitForAStartingLink() throws {
        let store = WorkspaceStore(defaults: nil)
        var session = WorkspaceStore.localSession(name: "SLICC", browser: .chrome, profile: "six")
        store.sessions = [session]
        store.addLocalFolder(URL(fileURLWithPath: "/Users/me/Projects/site/"), for: session.id)
        store.addLocalFolder(URL(fileURLWithPath: "/Users/me/Other/site"), for: session.id)
        let folders = try #require(store.session(session.id)?.localAccess?.folders)
        #expect(folders.map(\.name) == ["site", "site-2"])
        #expect(folders.map(\.path) == ["/Users/me/Projects/site", "/Users/me/Other/site"])
        #expect(folders.allSatisfy { $0.readOnly })
        store.setLocalFolder(folders[0].id, readOnly: false, for: session.id)
        #expect(store.session(session.id)?.localAccess?.folders?.first?.readOnly == false)
        // Disconnected changes are saved for the next link; none starts.
        #expect(store.liveTokens.isEmpty)

        store.update(session.id) { $0.connection = .connecting }
        store.setLocalFolder(folders[0].id, enabled: false, for: session.id)
        #expect(store.session(session.id)?.localAccess?.folders?.first?.isEnabled == true)
        session.id = UUID(); session.localBrowserProfile = nil
        store.sessions.append(session)
        #expect(!store.canEditLocalFolders(session.id))
    }

    @Test func aLinkOffersTheFoldersAndReportsThemShared() async throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "sliccy-handoff-\(UUID().uuidString)")
        let shared = dir.appending(path: "kb")
        try FileManager.default.createDirectory(at: shared, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let capabilities = Bundle.module.resourceURL!.appending(path: "Fixtures/capabilities.json")
        let linked = #"{"schema":1,"event":"linked","caps":["net","http","cdp","fs"],"policy":"every public address, this machine, and the local network","tab":"https://www.sliccy.ai/7/"}"#
        let script = dir.appending(path: "slicc")
        try """
        #!/bin/sh
        if [ "$1" = capabilities ]; then cat '\(capabilities.path)'; exit 0; fi
        printf '%s\\n' "$@" > "\(dir.path)/args"
        printf '%s\\n' '\(linked)'
        exec sleep 5
        """.write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)

        let store = WorkspaceStore(defaults: nil)
        store.cliExecutable = script.path
        let source = Preferences([SliccstartSettings.mountTableKey: "\(shared.path):/mnt/kb\n\(dir.path)/missing:/mnt/missing"])
        let id = try #require(store.handOffFromSliccstart(settings: { SliccstartSettings(reading: source) }))
        defer { store.shutdown() }
        let deadline = ContinuousClock.now.advanced(by: .seconds(10))
        while store.session(id)?.connection != .connected, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(store.session(id)?.connection == .connected)
        let args = try String(contentsOf: dir.appending(path: "args"), encoding: .utf8).split(separator: "\n").map(String.init)
        #expect(Array(args.prefix(4)) == ["--browser", "chrome", "--profile", "six"])
        #expect(!args.contains("--page"))
        // The missing folder isn't offered; the existing one is, read and write as in six.
        #expect(args.filter { $0 == "--mount" }.count == 1)
        #expect(args.contains("\(shared.path):kb"))
        #expect(store.session(id)?.access.folders.map(\.path) == [shared.path])
        #expect(store.session(id)?.localAccess?.folders?.count == 2)
    }
}
