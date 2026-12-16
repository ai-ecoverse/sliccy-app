import Foundation

/// One page tab in an instance's browser. `id` is the CDP target ID for live
/// browsers and a stable synthetic ID for demo tabs. No cookies or storage are
/// kept here; a teleported tab's state only passes through memory.
struct BrowserTab: Identifiable, Equatable, Hashable, Sendable {
    var id: String
    var title: String
    var url: String
    /// Live: the tab Sliccy last brought to the front (playwright-cli's current tab).
    /// Demo: the tab in front.
    var isActive = false

    var host: String { URL(string: url)?.host() ?? url }
    var displayTitle: String { title.isEmpty ? host : title }
}

/// Tabs for one instance. Demo tabs are simulated; live tabs come from the
/// instance's browser through a Sliccy-owned `slicc - cdp` bridge.
struct BrowserTabsState: Equatable {
    enum Bridge: Equatable { case off, starting, ready(String), failed }
    var tabs: [BrowserTab] = []
    var bridge: Bridge = .off
    var loaded = false
    var refreshing = false
    var message: String?
    /// Tabs with an operation in flight (select, close, teleport).
    var busy: Set<String> = []

    var endpoint: String? { if case .ready(let url) = bridge { url } else { nil } }
}

/// Drag payload for a tab. Plain text keeps it in-process without a declared UTType;
/// the prefix makes unrelated text drops harmless.
struct TabDragPayload: Equatable {
    static let prefix = "sliccy-tab"
    var session: UUID
    var tab: String

    var encoded: String { [Self.prefix, session.uuidString, tab].joined(separator: "\n") }

    init(session: UUID, tab: String) { self.session = session; self.tab = tab }
    init?(_ text: String) {
        let parts = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, parts[0] == Self.prefix, let session = UUID(uuidString: parts[1]), !parts[2].isEmpty else { return nil }
        self.session = session; self.tab = parts[2]
    }
}

enum TabList {
    /// Parses `playwright-cli tab-list`: `1: [TARGET] url "title"` with an optional ` (active)`.
    /// URLs are shown with query values redacted by playwright-cli; they are display-only.
    static func parse(_ text: String) -> [BrowserTab] {
        text.split(whereSeparator: \.isNewline).compactMap { line in
            var rest = Substring(line)
            guard let colon = rest.firstIndex(of: ":"), rest[..<colon].allSatisfy(\.isNumber), !rest[..<colon].isEmpty else { return nil }
            rest = rest[rest.index(after: colon)...].drop { $0 == " " }
            guard rest.first == "[", let close = rest.firstIndex(of: "]") else { return nil }
            let id = String(rest[rest.index(after: rest.startIndex)..<close])
            guard !id.isEmpty else { return nil }
            rest = rest[rest.index(after: close)...].drop { $0 == " " }
            var active = false
            if rest.hasSuffix(" (active)") { active = true; rest = rest.dropLast(" (active)".count) }
            var title = ""
            var url = rest
            if rest.hasSuffix("\""), let open = rest.dropLast().firstIndex(of: "\"") {
                title = String(rest[rest.index(after: open)..<rest.index(before: rest.endIndex)])
                url = rest[..<open]
            }
            return BrowserTab(id: id, title: title, url: url.trimmingCharacters(in: .whitespaces), isActive: active)
        }
    }

    /// Reorders like `Array.move(fromOffsets:toOffset:)` without depending on SwiftUI.
    static func moving(_ tabs: [BrowserTab], from source: IndexSet, to destination: Int) -> [BrowserTab] {
        let moved = source.filter { tabs.indices.contains($0) }.map { tabs[$0] }
        var result = tabs
        for index in source.sorted(by: >) where result.indices.contains(index) { result.remove(at: index) }
        let insert = destination - source.filter { $0 < destination }.count
        result.insert(contentsOf: moved, at: max(0, min(insert, result.count)))
        return result
    }
}

/// playwright-cli invocations. A per-instance `-s` session keeps Sliccy's
/// "current tab" apart from the user's own playwright-cli sessions.
struct TabCommand: Equatable, Sendable {
    var arguments: [String]
    var input = Data()

    static func session(_ id: UUID) -> String { "sliccy-" + id.uuidString.prefix(8).lowercased() }
    private static func base(_ id: UUID, _ endpoint: String) -> [String] { ["-s=\(session(id))", "--cdp", endpoint] }

    static func list(_ id: UUID, endpoint: String) -> Self { .init(arguments: base(id, endpoint) + ["tab-list"]) }
    static func select(_ id: UUID, endpoint: String, index: Int) -> Self {
        .init(arguments: base(id, endpoint) + ["tab-select", String(index), "--foreground", "--intent", "Brought to the front from Sliccy"])
    }
    static func close(_ id: UUID, endpoint: String, tab: String) -> Self {
        .init(arguments: base(id, endpoint) + ["tab-close", "--tab", tab, "--intent", "Closed from Sliccy"])
    }
    /// `--no-from`: stdin is a pipe here, so capture must be forced.
    static func capture(_ id: UUID, endpoint: String, tab: String) -> Self {
        .init(arguments: base(id, endpoint) + ["teleport", "--no-from", "--tab", tab, "--intent", "Teleported from Sliccy"])
    }
    static func load(_ id: UUID, endpoint: String, document: Data) -> Self {
        .init(arguments: base(id, endpoint) + ["teleport", "--from", "-", "--intent", "Teleported from Sliccy"], input: document)
    }
}

enum TabCommandError: LocalizedError, Equatable {
    case missing, timeout, oversized, failed(String), teleportUnsupported, gone, originalLeftOpen(String)
    var errorDescription: String? {
        switch self {
        case .missing: "Choose an executable playwright-cli in Settings → Runtime."
        case .timeout: "The browser did not answer in time."
        case .oversized: "playwright-cli returned more data than expected."
        case .failed(let message): message
        case .teleportUnsupported: "This playwright-cli can't move tabs. Choose playwright-cli 2.17 or later in Settings → Runtime, or the one bundled with Sliccy."
        case .gone: "The tab is no longer open."
        case .originalLeftOpen(let reason): "The tab arrived, but the original couldn’t be closed: \(reason)"
        }
    }

    /// Last line of playwright-cli's (already sanitized) stderr, bounded. Usage
    /// errors print the command's help first, so the reason comes last.
    static func from(status: Int32, stderr: String) -> Self {
        let lines = stderr.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        // Released builds before slicc-cdp#1243 answer `teleport` with a "Not implemented yet." help page.
        if lines.contains(where: { $0.hasPrefix("playwright-cli teleport") }) && lines.contains(where: { $0.localizedCaseInsensitiveContains("not implemented yet") })
            || lines.contains(where: { $0.localizedCaseInsensitiveContains("teleport: not implemented yet") }) { return .teleportUnsupported }
        let line = lines.last ?? ""
        return .failed(line.isEmpty ? "playwright-cli exited with status \(status)." : String(line.prefix(300)))
    }
}
