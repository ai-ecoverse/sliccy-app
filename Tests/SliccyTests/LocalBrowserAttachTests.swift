import Foundation
import Testing
@testable import Sliccy

@MainActor
struct LocalBrowserAttachTests {
    @Test func browserEndpointsMatchTheirProfile() throws {
        let six = CLIBrowserEndpoint(cdp: "http://127.0.0.1:9222", userDataDir: "/tmp/Slicc/profiles/browser-coding-agent-chrome", six: true)
        let root = URL(fileURLWithPath: "/Users/someone/Library/Application Support/slicc/seven-profiles")
        let work = CLIBrowserEndpoint(cdp: "http://127.0.0.1:9223", userDataDir: root.appendingPathComponent("work").path)
        #expect(six.hosts(profile: "six"))
        #expect(six.hosts(profile: "six:9333"))
        #expect(!six.hosts(profile: "browser-coding-agent-chrome"))
        #expect(work.hosts(profile: "work", root: root))
        #expect(CLIBrowserEndpoint(userDataDir: root.path + "/./work/").hosts(profile: "work", root: root))
        #expect(!work.hosts(profile: "six", root: root))
        #expect(!work.hosts(profile: "Work", root: root))
        #expect(!work.hosts(profile: "../work", root: root))
        // Another browser whose directory only has the same name is not the session's.
        #expect(!CLIBrowserEndpoint(userDataDir: "/tmp/work").hosts(profile: "work", root: root))
        #expect(!CLIBrowserEndpoint(userDataDir: root.path + "/elsewhere/work").hosts(profile: "work", root: root))
        #expect(!CLIBrowserEndpoint(cdp: "http://127.0.0.1:9", userDataDir: nil).hosts(profile: "work", root: root))

        let json = #"{"schema":1,"entries":[{"kind":"installed","installed":{"id":"chrome"}},{"id":"cdp:127.0.0.1:9","kind":"endpoint","endpoint":{"cdp":"http://127.0.0.1:9","six":true,"sevenOpen":true}}]}"#
        let list = try JSONDecoder().decode(CLIBrowserList.self, from: Data(json.utf8))
        #expect(list.entries.map(\.id) == [nil, "cdp:127.0.0.1:9"])
        #expect(list.entries.compactMap(\.endpoint) == [.init(cdp: "http://127.0.0.1:9", userDataDir: nil, six: true)])

        // Only a plain `cdp:` endpoint id is passed to `--browser`.
        for id in ["cdp:127.0.0.1:9222", "cdp:[::1]:9222", "cdp:localhost:9222"] {
            #expect(CLIBrowserEndpoint(id: id).attachID == id)
        }
        for id in ["chrome", "--cdp", "cdp:", "cdp:127.0.0.1:9222 --exit", "cdp:a/b", nil] {
            #expect(CLIBrowserEndpoint(id: id).attachID == nil)
        }
        let attach = CLIInvocation.localBrowser(profile: "work", attach: "cdp:127.0.0.1:9222").arguments
        #expect(Array(attach.prefix(4)) == ["--browser", "cdp:127.0.0.1:9222", "--profile", "work"])
        #expect(attach.contains("--keep-browsers"))
        #expect(Array(CLIInvocation.localBrowser(profile: "work", browser: .edge).arguments.prefix(2)) == ["--browser", "edge"])
    }

    /// A CLI that writes its arguments for each local launch, links, and stays running.
    private func fakeCLI() throws -> (path: String, dir: URL) {
        let dir = FileManager.default.temporaryDirectory.appending(path: "sliccy-attach-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let capabilities = Bundle.module.resourceURL!.appending(path: "Fixtures/capabilities.json")
        let linked = #"{"schema":1,"event":"linked","caps":["cdp"],"tab":"https://www.sliccy.ai/7/"}"#
        let script = dir.appending(path: "slicc")
        try """
        #!/bin/sh
        if [ "$1" = capabilities ]; then cat '\(capabilities.path)'; exit 0; fi
        printf '%s\\n' "$@" > "\(dir.path)/args"
        printf '%s\\n' '\(linked)'
        # Runs until the store's shutdown stops it (each test defers one), as the CLI does.
        exec sleep 60
        """.write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
        return (script.path, dir)
    }

    private func link(profile: String, open: [CLIBrowserEndpoint]?) async throws -> (args: [String], listed: Int) {
        let (path, dir) = try fakeCLI()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = WorkspaceStore(defaults: nil)
        defer { store.shutdown() }
        store.cliExecutable = path
        var listed = 0
        store.listBrowsers = { _, _ in listed += 1; return open }
        let id = store.createLocalBrowser(name: "Work", profile: profile)
        let deadline = ContinuousClock.now.advanced(by: .seconds(10))
        while store.session(id)?.connection != .connected, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(store.session(id)?.connection == .connected)
        let args = try String(contentsOf: dir.appending(path: "args"), encoding: .utf8).split(separator: "\n").map(String.init)
        return (args, listed)
    }

    @Test func aProfileWhoseBrowserStayedOpenIsAttachedTo() async throws {
        let open = CLIBrowserEndpoint(id: "cdp:127.0.0.1:9223", cdp: "http://127.0.0.1:9223",
                                      userDataDir: LocalBrowserChoice.profilesDirectory.appendingPathComponent("work").path)
        let attached = try await link(profile: "work", open: [open])
        #expect(Array(attached.args.prefix(4)) == ["--browser", "cdp:127.0.0.1:9223", "--profile", "work"])
        #expect(attached.args.contains("--keep-browsers"))

        // Another profile's browser, or none the CLI can list: launch the profile as before.
        let other = try await link(profile: "home", open: [open])
        #expect(Array(other.args.prefix(2)) == ["--browser", "chrome"])
        let unknown = try await link(profile: "work", open: nil)
        #expect(Array(unknown.args.prefix(2)) == ["--browser", "chrome"])

        // The CLI attaches to six's profile by itself; nothing is listed for it.
        let six = try await link(profile: "six", open: [open])
        #expect(Array(six.args.prefix(4)) == ["--browser", "chrome", "--profile", "six"])
        #expect(six.listed == 0)
    }

    @Test func aLocalConnectAsksForCapabilitiesOnce() async throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "sliccy-attach-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let capabilities = Bundle.module.resourceURL!.appending(path: "Fixtures/capabilities.json")
        let linked = #"{"schema":1,"event":"linked","caps":["cdp"],"tab":"https://www.sliccy.ai/7/"}"#
        let script = dir.appending(path: "slicc")
        try """
        #!/bin/sh
        echo "$1" >> "\(dir.path)/calls"
        if [ "$1" = capabilities ]; then cat '\(capabilities.path)'; exit 0; fi
        if [ "$1" = browsers ]; then echo '{"schema":1,"entries":[]}'; exit 0; fi
        printf '%s\\n' '\(linked)'
        exec sleep 60
        """.write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
        let store = WorkspaceStore(defaults: nil)
        defer { store.shutdown() }
        store.cliExecutable = script.path
        let id = store.createLocalBrowser(name: "Work", profile: "work")
        let deadline = ContinuousClock.now.advanced(by: .seconds(10))
        while store.session(id)?.connection != .connected, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(store.session(id)?.connection == .connected)
        let calls = try String(contentsOf: dir.appending(path: "calls"), encoding: .utf8).split(separator: "\n")
        #expect(calls == ["capabilities", "browsers", "--browser"])
    }
}
