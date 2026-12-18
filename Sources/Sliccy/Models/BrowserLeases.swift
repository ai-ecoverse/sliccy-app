import Foundation

struct BrowserLeaseRule: Decodable, Hashable, Sendable {
    enum Kind: String, Decodable {
        case origin, exact, prefix = "path-prefix"

        var label: String {
            switch self {
            case .origin: "Origin (all paths)"
            case .exact: "Exact URL (including query and fragment)"
            case .prefix: "Path prefix (including descendants)"
            }
        }
    }
    let kind: Kind
    let url: String

    var reviewable: Bool {
        guard url.utf8.count <= 2048, url.utf8.allSatisfy({ (33...126).contains($0) }),
              !url.contains("\\"), !url.contains("*"), url.hasPrefix("https://"),
              let u = URLComponents(string: url, encodingInvalidCharacters: false),
              u.scheme == "https", let host = u.percentEncodedHost, !host.isEmpty,
              !host.contains("%"), host == host.lowercased(), u.user == nil, u.password == nil,
              u.port.map({ (1...65535).contains($0) && $0 != 443 }) ?? true else { return false }
        let origin = "https://" + host + (u.port.map { ":\($0)" } ?? "")
        if kind == .origin { return url == origin }
        guard let decoded = url.removingPercentEncoding,
              decoded.range(of: #"(?i)[?&#](?:access_token|refresh_token|id_token|token|jwt|password|client_secret)="#,
                            options: .regularExpression) == nil,
              decoded.range(of: #"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"#,
                            options: .regularExpression) == nil else { return false }
        let path = u.percentEncodedPath
        guard path.hasPrefix("/"), !path.lowercased().contains("%2f"), !path.lowercased().contains("%5c"),
              !path.components(separatedBy: "/").contains(where: { [".", ".."].contains($0.removingPercentEncoding) }) else { return false }
        let suffix = (u.percentEncodedQuery.map { "?" + $0 } ?? "") + (u.percentEncodedFragment.map { "#" + $0 } ?? "")
        guard url == origin + path + suffix else { return false }
        return kind == .exact || (suffix.isEmpty && (path == "/" || !path.hasSuffix("/")))
    }
}

enum BrowserLeaseCapability: String, CaseIterable, Sendable {
    case read, interact, eval, storage

    var label: String {
        switch self {
        case .read: "Navigate, go back and forward, reload, read page text and element refs"
        case .interact: "Click, hover, type, fill, press keys, select, check and scroll"
        case .eval: "Run JavaScript in the page with the signed-in account’s privileges"
        case .storage: "Read cookies (HttpOnly included), localStorage and sessionStorage"
        }
    }

    static func granted(_ can: [String]?) -> [BrowserLeaseCapability]? {
        guard let can else { return [.read] }
        let parsed = can.compactMap(Self.init(rawValue:))
        guard parsed.count == can.count, parsed.first == .read,
              zip(parsed, parsed.dropFirst()).allSatisfy({ allCases.firstIndex(of: $0)! < allCases.firstIndex(of: $1)! })
        else { return nil }
        return parsed
    }
}

struct PendingBrowserLease: Decodable, Equatable, Identifiable, Sendable {
    let request: String
    let jkt: String
    let browser: String
    let link: String
    let allow: [BrowserLeaseRule]
    let can: [String]?
    let ttlSeconds: Int?
    let parent: String?
    var id: String { request }

    enum CodingKeys: CodingKey { case request, jkt, browser, link, allow, can, ttlSeconds, parent }
    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        guard c.contains(.parent) != c.contains(.ttlSeconds) else { throw CLIControlError.invalid }
        parent = c.contains(.parent) ? try c.decode(String.self, forKey: .parent) : nil
        ttlSeconds = c.contains(.ttlSeconds) ? try c.decode(Int.self, forKey: .ttlSeconds) : nil
        can = c.contains(.can) ? try c.decode([String].self, forKey: .can) : nil
        request = try c.decode(String.self, forKey: .request)
        jkt = try c.decode(String.self, forKey: .jkt)
        browser = try c.decode(String.self, forKey: .browser)
        link = try c.decode(String.self, forKey: .link)
        allow = try c.decode([BrowserLeaseRule].self, forKey: .allow)
    }

    var capabilities: [BrowserLeaseCapability] { BrowserLeaseCapability.granted(can) ?? [] }
}

struct ActiveBrowserLease: Decodable, Equatable, Identifiable, Sendable {
    let lease: String
    let jkt: String
    let browser: String
    let link: String
    let allow: [BrowserLeaseRule]
    let can: [String]?
    let exp: Int64
    var id: String { lease }
    var deadline: Date { Date(timeIntervalSince1970: Double(exp)) }
    var capabilities: [BrowserLeaseCapability] { BrowserLeaseCapability.granted(can) ?? [] }
}

struct BrowserLeaseReply: OwnedCLIControlReply {
    var v: Int
    var pid: Int32?
    var ok: Bool?
    var error: String?
    var ops: [String]?
    var offers: [String]?
    var pending: [PendingBrowserLease]?
    var active: [ActiveBrowserLease]?
}

struct BrowserLeaseSnapshot: Equatable, Sendable {
    let pending: [PendingBrowserLease]
    let active: [ActiveBrowserLease]

    init(_ reply: BrowserLeaseReply, route: BrowserLeaseRoute) throws {
        guard reply.v == 1, reply.ok == true, let pending = reply.pending, let active = reply.active,
              pending.count <= 128, active.count <= 128,
              Set(pending.map(\.id)).count == pending.count, Set(active.map(\.id)).count == active.count,
              active.allSatisfy({ $0.browser == route.endpoint && $0.link == route.label &&
                  Self.valid($0.lease, $0.jkt, $0.allow) && BrowserLeaseCapability.granted($0.can) != nil &&
                  (1...253402300799).contains($0.exp) }),
              pending.allSatisfy({ $0.browser == route.endpoint && $0.link == route.label &&
                  Self.valid($0.request, $0.jkt, $0.allow) && BrowserLeaseCapability.granted($0.can) != nil &&
                  ($0.parent.map(Self.identifier) ?? true) &&
                  ($0.parent != nil ? $0.ttlSeconds == nil : ($0.ttlSeconds.map { (1...31_536_000).contains($0) } ?? false)) })
        else { throw CLIControlError.invalid }
        self.pending = pending
        self.active = active
    }

    private static func identifier(_ value: String) -> Bool {
        (1...128).contains(value.utf8.count) && value.utf8.allSatisfy {
            alphanumeric($0) || $0 == 45 || $0 == 95
        }
    }

    private static func alphanumeric(_ b: UInt8) -> Bool {
        (65...90).contains(b) || (97...122).contains(b) || (48...57).contains(b)
    }

    private static func valid(_ id: String, _ jkt: String, _ rules: [BrowserLeaseRule]) -> Bool {
        guard identifier(id), jkt.utf8.count == 43, identifier(jkt),
              (1...32).contains(rules.count), Set(rules).count == rules.count, rules.allSatisfy(\.reviewable) else { return false }
        return "AEIMQUYcgkosw048".utf8.contains(jkt.utf8.last!)
    }

    func parent(of item: PendingBrowserLease) -> ActiveBrowserLease? {
        guard let parent = item.parent else { return nil }
        return active.first { $0.id == parent && $0.jkt == item.jkt && $0.browser == item.browser && $0.link == item.link }
    }

    func permits(_ action: BrowserLeaseDecision, at now: Date) -> Bool {
        switch action {
        case .deny(let item): return pending.contains(item)
        case .revoke(let item): return active.contains(item) && now < item.deadline
        case .approve(let item, let reviewedParent):
            guard pending.contains(item) else { return false }
            if item.parent == nil { return reviewedParent == nil && item.ttlSeconds != nil }
            guard let parent = parent(of: item), parent == reviewedParent, now < parent.deadline,
                  item.can == nil || item.capabilities == parent.capabilities else { return false }
            return Set(parent.allow).isDisjoint(with: item.allow)
        }
    }
}

enum BrowserLeaseDecision: Equatable, Sendable {
    case approve(PendingBrowserLease, parent: ActiveBrowserLease?)
    case deny(PendingBrowserLease)
    case revoke(ActiveBrowserLease)

    var command: CLIControlRequest {
        switch self {
        case .approve(let item, _): .init(op: "cdp-lease-approve", request: item.id)
        case .deny(let item): .init(op: "cdp-lease-deny", request: item.id)
        case .revoke(let item): .init(op: "cdp-lease-revoke", lease: item.id)
        }
    }
}
