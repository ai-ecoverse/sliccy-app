import Foundation
import Testing
@testable import Sliccy

/// Opt-in: drives real browsers through playwright-cli. Set
/// SLICCY_TABS_E2E_CLI (a playwright-cli with teleport), SLICCY_TABS_E2E_A and
/// SLICCY_TABS_E2E_B (two disposable CDP browsers) and SLICCY_TABS_E2E_SITE (an
/// http origin that sets a cookie). Never point this at a browser you use.
@MainActor
struct BrowserTabsLiveTests {
    nonisolated static let env = ProcessInfo.processInfo.environment
    nonisolated static let enabled = ["SLICCY_TABS_E2E_CLI", "SLICCY_TABS_E2E_A", "SLICCY_TABS_E2E_B", "SLICCY_TABS_E2E_SITE"].allSatisfy { env[$0] != nil }

    @Test(.enabled(if: enabled)) func selectCloseAndTeleportBetweenTwoBrowsers() async throws {
        let cli = Self.env["SLICCY_TABS_E2E_CLI"]!, a = Self.env["SLICCY_TABS_E2E_A"]!, b = Self.env["SLICCY_TABS_E2E_B"]!
        let site = Self.env["SLICCY_TABS_E2E_SITE"]!
        let store = WorkspaceStore(preview: true, defaults: nil)
        store.playwrightExecutable = cli
        let source = store.sessions[0].id, destination = store.sessions[1].id
        // A is a local session (the CLI reported its browser's endpoint); B is remote, behind a bridge.
        store.update(source) { $0.usesLiveRuntime = true; $0.connection = .connected; $0.localBrowserProfile = "E2E" }
        store.localBrowserEndpoints[source] = a
        store.update(destination) { $0.usesLiveRuntime = true; $0.connection = .connected }
        store.browserTabs[destination] = .init(bridge: .ready(b))
        #expect(store.tabAvailability(source) == .ready && store.tabAvailability(destination) == .ready)
        // Open two pages in A with playwright-cli itself, outside the store.
        for page in ["one", "two"] {
            _ = try await TabRunner.text(cli, .init(arguments: ["-s=sliccy-e2e-setup", "--cdp", a, "tab-new", "\(site)/\(page)"]))
        }
        store.refreshTabs(source)
        try await until(store) { store.browserTabs[source]?.tabs.contains { $0.url.hasSuffix("/two") } == true }
        let tabs = store.browserTabs[source]!.tabs
        let one = try #require(tabs.first { $0.url.hasSuffix("/one") })
        let two = try #require(tabs.first { $0.url.hasSuffix("/two") })

        store.activateTab(one.id, in: source)
        try await until(store) { store.browserTabs[source]?.tabs.first { $0.id == one.id }?.isActive == true }

        store.closeTab(two.id, in: source)
        try await until(store) { store.browserTabs[source]?.tabs.contains { $0.id == two.id } == false }

        store.refreshTabs(destination)
        try await until(store) { store.browserTabs[destination]?.loaded == true }
        #expect(store.teleportTab(.init(session: source, tab: one.id), to: destination))
        try await until(store, seconds: 60) {
            store.browserTabs[source]?.tabs.contains { $0.id == one.id } == false &&
            store.browserTabs[destination]?.tabs.contains { $0.url.hasSuffix("/one") } == true
        }
        #expect(store.browserTabs[source]?.message == nil)
        #expect(store.browserTabs[destination]?.message == nil)
        let arrived = try #require(store.browserTabs[destination]?.tabs.first { $0.url.hasSuffix("/one") })
        let cookies = try await TabRunner.text(cli, .init(arguments: ["-s=sliccy-e2e-setup", "--cdp", b, "cookie-list", "--tab", arrived.id]))
        #expect(cookies.contains("sid"), "the session cookie came along: \(cookies)")
        let stored = try await TabRunner.text(cli, .init(arguments: ["-s=sliccy-e2e-setup", "--cdp", b, "localstorage-get", "k", "--tab", arrived.id]))
        #expect(stored.contains("one"), "localStorage came along: \(stored)")
    }

    private func until(_ store: WorkspaceStore, seconds: Double = 20, _ condition: () -> Bool) async throws {
        let deadline = Date().addingTimeInterval(seconds)
        while !condition() {
            guard Date() < deadline else {
                let states = store.browserTabs.values.map { "\($0.tabs.map(\.url)) \($0.message ?? "-")" }
                Issue.record(Comment(rawValue: "timed out: \(states)"))
                throw CancellationError()
            }
            try await Task.sleep(for: .milliseconds(100))
        }
    }
}
