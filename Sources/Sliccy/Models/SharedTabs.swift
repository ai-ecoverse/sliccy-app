import Foundation

/// The tab-sharing contract with Sliccy Browser on iPhone, iPad and Apple Vision Pro.
/// `docs/TAB-SYNC.md` describes it; Sliccy Browser (ai-ecoverse/Crest,
/// `Fork/Sliccy`) reads and writes the same records.
///
/// Records live in their own zone of Sliccy Browser's CloudKit container, beside the
/// zone Crest syncs Spaces in, which Sliccy never reads or writes.
enum SharedTabs {
    static let container = "iCloud.ai.sliccy.browser"
    static let zone = "SliccyTabs"
    static let deviceType = "SliccyDevice"
    static let requestType = "SliccyTabRequest"
    /// The newest schema this build reads; records of a newer one are skipped.
    static let schema = 1
    static let maxGroups = 64
    static let maxTabs = 500
    static let maxURLBytes = 8 * 1024
    static let maxTitleBytes = 512
    static let maxNameBytes = 256
    static let maxIDBytes = 128
    /// The most a device payload's JSON holds, well under the 1 MiB readers
    /// accept and CloudKit's record limit, however long the addresses.
    static let maxPayloadBytes = 512 * 1024
    /// A device that hasn't written for this long is no longer shown.
    static let deviceTTL: TimeInterval = 30 * 24 * 60 * 60
    /// A request its device hasn't taken by then is deleted unopened.
    static let requestTTL: TimeInterval = 7 * 24 * 60 * 60
    /// How far another device's clock may run ahead.
    static let clockSkew: TimeInterval = 5 * 60

    static func deviceName(_ id: String) -> String { "device:" + id }

    /// How many bytes `value` takes as payload JSON; one that doesn't encode takes the whole budget.
    static func encodedSize(_ value: some Encodable) -> Int {
        (try? JSONEncoder.sharedTabs.encode(value))?.count ?? maxPayloadBytes
    }
    static func requestName(_ id: String) -> String { "request:" + id }

    /// A lowercase UUID, which device and request identities are.
    static func identity(_ value: String) -> String? {
        guard let uuid = UUID(uuidString: value) else { return nil }
        return uuid.uuidString.lowercased()
    }

    /// An address another device can open: http or https with a host, no
    /// credentials and no control characters, within the size limit.
    static func webAddress(_ value: String) -> String? {
        guard value.utf8.count <= maxURLBytes,
              !value.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              let url = URL(string: value), ["http", "https"].contains(url.scheme?.lowercased() ?? ""),
              !(url.host ?? "").isEmpty, url.user == nil, url.password == nil else { return nil }
        return value
    }

    /// Text cut to `limit` UTF-8 bytes on a character boundary, without control characters.
    static func text(_ value: String, limit: Int) -> String {
        let clean = String(value.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) })
        guard clean.utf8.count > limit else { return clean }
        var result = ""
        for character in clean {
            guard result.utf8.count + String(character).utf8.count <= limit else { break }
            result.append(character)
        }
        return result
    }
}

/// What a device platform is called, from the record's `platform` field.
enum SharedPlatform: String, Sendable {
    case mac, ios, visionos
    case macBrowser = "mac-browser"
    var symbol: String {
        switch self {
        case .mac, .macBrowser: "laptopcomputer"
        case .ios: "ipad.and.iphone"
        case .visionos: "visionpro"
        }
    }
}

struct SharedTab: Codable, Equatable, Hashable, Sendable, Identifiable {
    var id: String
    var url: String
    var title: String
    var active: Bool?

    var displayTitle: String { title.isEmpty ? (URL(string: url)?.host() ?? url) : title }
}

/// One SLICC instance's tabs on a Mac, or one Space's on iPhone and iPad.
struct SharedTabGroup: Codable, Equatable, Hashable, Sendable, Identifiable {
    var id: String
    var name: String
    var tabs: [SharedTab]
}

/// A `SliccyDevice` record's encrypted payload.
struct SharedDevicePayload: Codable, Equatable, Sendable {
    var name: String
    var groups: [SharedTabGroup]

    /// Within the contract's limits: only openable addresses, bounded text, at
    /// most `maxGroups` groups and `maxTabs` tabs in all, and no more tabs than
    /// fit `maxPayloadBytes` once encoded, so every reader takes the record.
    func bounded() -> SharedDevicePayload {
        var budget = SharedTabs.maxTabs
        let name = SharedTabs.text(name, limit: SharedTabs.maxNameBytes)
        // The envelope, then each group's and tab's JSON with its separators.
        var bytes = 64 + SharedTabs.encodedSize(name)
        var full = false
        var groups: [SharedTabGroup] = []
        var seen = Set<String>()
        for group in self.groups.prefix(SharedTabs.maxGroups) {
            let id = SharedTabs.text(group.id, limit: SharedTabs.maxIDBytes)
            let groupName = SharedTabs.text(group.name, limit: SharedTabs.maxNameBytes)
            let groupBytes = 48 + SharedTabs.encodedSize([id, groupName])
            guard !id.isEmpty, seen.insert(id).inserted, budget > 0, !full,
                  bytes + groupBytes <= SharedTabs.maxPayloadBytes else { continue }
            bytes += groupBytes
            var tabIDs = Set<String>()
            var tabs: [SharedTab] = []
            for tab in group.tabs where budget > 0 && !full {
                let tabID = SharedTabs.text(tab.id, limit: SharedTabs.maxIDBytes)
                guard !tabID.isEmpty, !tabIDs.contains(tabID), let url = SharedTabs.webAddress(tab.url) else { continue }
                let kept = SharedTab(id: tabID, url: url, title: SharedTabs.text(tab.title, limit: SharedTabs.maxTitleBytes), active: tab.active == true ? true : nil)
                let size = SharedTabs.encodedSize(kept) + 1
                guard bytes + size <= SharedTabs.maxPayloadBytes else { full = true; break }
                bytes += size
                tabIDs.insert(tabID)
                tabs.append(kept)
                budget -= 1
            }
            groups.append(.init(id: id, name: groupName, tabs: tabs))
        }
        return .init(name: name, groups: groups)
    }
}

/// Another device's tabs, as its `SliccyDevice` record holds them.
struct SharedDevice: Identifiable, Equatable, Sendable {
    var id: String
    var platform: String
    var modifiedAt: Date
    var name: String
    var groups: [SharedTabGroup]

    var kind: SharedPlatform? { SharedPlatform(rawValue: platform) }
    var tabCount: Int { groups.reduce(0) { $0 + $1.tabs.count } }
    var appName: String { kind == .mac ? "Sliccy" : "Sliccy Browser" }
}

extension [SharedDevice] {
    func label(for device: SharedDevice) -> String {
        guard !device.name.isEmpty else { return "Unnamed device" }
        return sharesMacWithBrowser(device) ? "SLICC on \(device.name)" : device.name
    }

    func pairedByMac() -> [SharedDevice] {
        var waiting = Dictionary(grouping: filter(sharesMacWithBrowser), by: \.name)
        var result: [SharedDevice] = []
        for device in self where !sharesMacWithBrowser(device) {
            result.append(device)
            guard device.kind == .macBrowser, let partners = waiting[device.name] else { continue }
            let isLast = last { $0.kind == .macBrowser && $0.name == device.name }?.id == device.id
            let placed = isLast ? partners : Array(partners.prefix(1))
            result += placed
            waiting[device.name] = Array(partners.dropFirst(placed.count))
        }
        return result
    }

    private func sharesMacWithBrowser(_ device: SharedDevice) -> Bool {
        device.kind == .mac && !device.name.isEmpty && contains { $0.kind == .macBrowser && $0.name == device.name }
    }
}

/// A `SliccyTabRequest` record's encrypted payload.
struct SharedTabRequestPayload: Codable, Equatable, Sendable {
    var url: String
    var title: String
    /// The group the sender chose on the target device, if any.
    var group: String?
    /// The sending device's name, as it calls itself.
    var from: String
}

/// A tab one device asked another to open.
struct SharedTabRequest: Identifiable, Equatable, Sendable {
    var id: String
    var targetDevice: String
    var sourceDevice: String
    var createdAt: Date
    var payload: SharedTabRequestPayload
}

/// Resolves the tabs playwright-cli listed to the full addresses the browser's
/// DevTools endpoint reports. playwright-cli redacts query values, so its URLs
/// can't be opened elsewhere; only a target the endpoint reports with the same
/// scheme, host, port and path is shared, and every other listed tab is left out.
enum SharedTabResolver {
    static func resolve(_ listed: [BrowserTab], targets: [BrowserTabClient.Target]) -> [SharedTab] {
        let pages = Dictionary(targets.filter { $0.type == "page" }.map { ($0.id, $0.url) }, uniquingKeysWith: { first, _ in first })
        return listed.compactMap { tab in
            guard let full = pages[tab.id], let url = SharedTabs.webAddress(full), agrees(listed: tab.url, full: url) else { return nil }
            return SharedTab(id: tab.id, url: url, title: tab.title, active: tab.isActive ? true : nil)
        }
    }

    static func agrees(listed: String, full: String) -> Bool {
        // A listed URL may hold "…" for redacted query values, which URLComponents
        // refuses until it is percent-encoded; only the parts before the query count.
        guard let shown = URLComponents(string: listed)
                ?? listed.addingPercentEncoding(withAllowedCharacters: .urlFragmentAllowed.union(["%", "#"])).flatMap(URLComponents.init(string:)),
              let actual = URLComponents(string: full) else { return false }
        return shown.scheme?.lowercased() == actual.scheme?.lowercased() && shown.host?.lowercased() == actual.host?.lowercased()
            && shown.port == actual.port && shown.path == actual.path
            && (shown.query == nil) == (actual.query == nil)
    }
}
