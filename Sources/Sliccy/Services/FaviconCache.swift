import AppKit
import Foundation
import Observation

/// Tab icons, keyed by origin. The Mac fetches them itself, without cookies,
/// credentials or a disk cache, because seven's CDP bridge doesn't report a
/// favicon URL. Only http(s) origins are fetched, and each one at most once per launch.
/// For remote sessions (`allowPrivate == false`) every request, including declared icon
/// links and redirects, must go to a public host, checked again after DNS resolution.
@MainActor @Observable
final class FaviconCache {
    /// The second argument is `allowPrivate`.
    typealias Fetch = @Sendable (URL, Bool) async throws -> (Data, URLResponse)
    private(set) var images: [String: NSImage] = [:]
    @ObservationIgnored private var attempted: Set<String> = []
    @ObservationIgnored private let fetch: Fetch
    nonisolated static let limit = 512 * 1024

    init(fetch: Fetch? = nil) {
        if let fetch { self.fetch = fetch; return }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = 8
        configuration.timeoutIntervalForResource = 12
        configuration.httpMaximumConnectionsPerHost = 2
        let session = URLSession(configuration: configuration)
        self.fetch = { url, allowPrivate in
            guard Self.permitted(url, allowPrivate: allowPrivate) else { throw Refused() }
            if !allowPrivate, try await Self.resolvesToPrivate(url.host() ?? "") { throw Refused() }
            let (bytes, response) = try await session.bytes(for: URLRequest(url: url), delegate: RedirectGuard(allowPrivate: allowPrivate))
            return (try await Self.collect(bytes, limit: Self.downloadLimit) { bytes.task.cancel() }, response)
        }
    }

    struct Refused: Error {}

    /// http(s) only; for remote sessions, never a host that is private by name or literal address.
    nonisolated static func permitted(_ url: URL, allowPrivate: Bool) -> Bool {
        guard let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
              url.user == nil, url.password == nil, let host = url.host(), !host.isEmpty else { return false }
        return allowPrivate || !isPrivate(host: host)
    }

    /// A public name can still point at a private address. Refuse when any resolved address
    /// is private, or when the name can't be resolved. (A rebinding race remains possible.)
    nonisolated static func resolvesToPrivate(_ host: String) async throws -> Bool {
        let host = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        return await withCheckedContinuation { continuation in
            DispatchQueue.global().async { continuation.resume(returning: addresses(of: host).map { $0.isEmpty || $0.contains(where: isPrivate(host:)) } ?? true) }
        }
    }

    nonisolated static func addresses(of host: String) -> [String]? {
        var hints = addrinfo(ai_flags: 0, ai_family: AF_UNSPEC, ai_socktype: SOCK_STREAM, ai_protocol: 0,
                             ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil)
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let first = result else { return nil }
        defer { freeaddrinfo(first) }
        var found: [String] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let info = cursor {
            var name = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(info.pointee.ai_addr, info.pointee.ai_addrlen, &name, socklen_t(name.count), nil, 0, NI_NUMERICHOST) == 0 {
                // Drop an IPv6 zone ("fe80::1%en0") before classifying.
                found.append(String(String(cString: name).split(separator: "%").first ?? ""))
            }
            cursor = info.pointee.ai_next
        }
        return found
    }

    /// Follows a redirect only to a URL the original request could have used.
    final class RedirectGuard: NSObject, URLSessionTaskDelegate, Sendable {
        let allowPrivate: Bool
        init(allowPrivate: Bool) { self.allowPrivate = allowPrivate }
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest) async -> URLRequest? {
            guard let url = request.url, FaviconCache.permitted(url, allowPrivate: allowPrivate) else { return nil }
            if !allowPrivate, (try? await FaviconCache.resolvesToPrivate(url.host() ?? "")) != false { return nil }
            return request
        }
    }

    /// No response is read past this, whatever it claims to be.
    nonisolated static let downloadLimit = limit * 2
    struct TooLarge: Error {}

    /// Reads a body up to `limit` bytes, and cancels the download as soon as it goes past.
    nonisolated static func collect<Bytes: AsyncSequence>(_ bytes: Bytes, limit: Int, cancel: @Sendable () -> Void) async throws -> Data where Bytes.Element == UInt8 {
        var data = Data()
        for try await byte in bytes {
            guard data.count < limit else { cancel(); throw TooLarge() }
            data.append(byte)
        }
        return data
    }

    /// Loopback, private, link-local and single-label hosts. A remote browser's tabs must
    /// not make the Mac send requests to its own or its network's local services.
    nonisolated static func isPrivate(host: String) -> Bool {
        let host = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "[]."))
        if host == "localhost" || host.hasSuffix(".localhost") || host.hasSuffix(".local") || host.hasSuffix(".internal")
            || host.hasSuffix(".lan") || host.hasSuffix(".home.arpa") || !host.contains(where: { $0 == "." || $0 == ":" }) { return true }
        let octets = host.split(separator: ".").compactMap { UInt8($0) }
        if octets.count == 4, host.split(separator: ".").count == 4 {
            switch (octets[0], octets[1]) {
            case (0, _), (10, _), (127, _), (169, 254), (192, 168), (100, 64...127): return true
            case (172, 16...31): return true
            default: return false
            }
        }
        if host.contains(":") {
            return host == "::1" || host == "::" || host.hasPrefix("fc") || host.hasPrefix("fd") || host.hasPrefix("fe8")
                || host.hasPrefix("fe9") || host.hasPrefix("fea") || host.hasPrefix("feb") || host.hasPrefix("::ffff:")
        }
        return false
    }

    /// `https://host[:port]` for http(s) pages; nil for everything else.
    nonisolated static func origin(of page: String) -> URL? {
        guard let url = URL(string: page), let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = url.host(), !host.isEmpty else { return nil }
        var components = URLComponents()
        components.scheme = scheme
        components.host = host
        components.port = url.port
        return components.url
    }

    /// `allowPrivate` is for browsers on this Mac (and demo tabs); remote tabs skip local hosts.
    func image(for page: String, allowPrivate: Bool = true) -> NSImage? {
        guard let origin = Self.origin(of: page), Self.permitted(origin, allowPrivate: allowPrivate) else { return nil }
        // An icon already loaded for this origin costs no request. Otherwise each policy loads its own.
        let key = origin.absoluteString, strictKey = key + "#public"
        if let image = images[strictKey] ?? images[key] { return image }
        load(origin, key: allowPrivate ? key : strictKey, allowPrivate: allowPrivate)
        return nil
    }

    private func load(_ origin: URL, key: String, allowPrivate: Bool) {
        guard attempted.insert(key).inserted else { return }
        let fetch = fetch
        Task { [weak self] in
            guard let image = await Self.resolve(origin, allowPrivate: allowPrivate, fetch: fetch) else { return }
            self?.images[key] = image
        }
    }

    /// `/favicon.ico` first, then the icons the home page declares.
    nonisolated static func resolve(_ origin: URL, allowPrivate: Bool = true, fetch: Fetch) async -> NSImage? {
        guard permitted(origin, allowPrivate: allowPrivate) else { return nil }
        if let image = await icon(origin.appending(path: "favicon.ico"), allowPrivate: allowPrivate, fetch: fetch) { return image }
        guard let (data, response) = try? await fetch(origin, allowPrivate), ok(response), data.count <= downloadLimit,
              let html = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) else { return nil }
        for candidate in iconLinks(in: html, base: response.url ?? origin).prefix(3) {
            if let image = await icon(candidate, allowPrivate: allowPrivate, fetch: fetch) { return image }
        }
        return nil
    }

    nonisolated private static func icon(_ url: URL, allowPrivate: Bool, fetch: Fetch) async -> NSImage? {
        let data: Data
        if url.scheme?.lowercased() == "data" {
            guard let decoded = decodeDataURL(url.absoluteString) else { return nil }
            data = decoded
        } else {
            // Declared icons can point anywhere; each one is checked like the page itself.
            guard permitted(url, allowPrivate: allowPrivate), let (body, response) = try? await fetch(url, allowPrivate), ok(response) else { return nil }
            data = body
        }
        guard !data.isEmpty, data.count <= limit, let image = NSImage(data: data), image.isValid,
              image.size.width > 0, image.size.height > 0 else { return nil }
        return image
    }

    nonisolated private static func ok(_ response: URLResponse) -> Bool {
        guard let http = response as? HTTPURLResponse else { return false }
        return (200..<300).contains(http.statusCode)
    }

    /// `<link rel="icon" href>` and friends, best first. Mask icons are monochrome stencils, so they're skipped.
    nonisolated static func iconLinks(in html: String, base: URL) -> [URL] {
        guard let tag = try? Regex(#"<link\b[^>]*>"#).ignoresCase(),
              let attribute = try? Regex(#"([a-zA-Z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#) else { return [] }
        var found: [(rank: Int, url: URL)] = []
        for match in html.matches(of: tag) {
            var values: [String: String] = [:]
            for pair in String(html[match.range]).matches(of: attribute) {
                let name = pair.output[1].substring.map(String.init)?.lowercased() ?? ""
                let value = (2...4).lazy.compactMap { pair.output[$0].substring }.first.map(String.init) ?? ""
                values[name] = value
            }
            let rel = Set((values["rel"] ?? "").lowercased().split(whereSeparator: \.isWhitespace).map(String.init))
            guard rel.contains("icon") || rel.contains("apple-touch-icon"), !rel.contains("mask-icon"),
                  let href = values["href"]?.trimmingCharacters(in: .whitespacesAndNewlines), !href.isEmpty,
                  let url = URL(string: href.replacingOccurrences(of: "&amp;", with: "&"), relativeTo: base)?.absoluteURL else { continue }
            let rank = rel.contains("icon") ? (values["type"]?.contains("svg") == true ? 1 : 0) : 2
            found.append((rank, url))
        }
        return found.enumerated().sorted { ($0.element.rank, $0.offset) < ($1.element.rank, $1.offset) }.map(\.element.url)
    }

    nonisolated static func decodeDataURL(_ text: String) -> Data? {
        guard text.hasPrefix("data:"), let comma = text.firstIndex(of: ",") else { return nil }
        let header = text[text.index(text.startIndex, offsetBy: 5)..<comma]
        let body = String(text[text.index(after: comma)...])
        if header.hasSuffix(";base64") { return Data(base64Encoded: body.removingPercentEncoding ?? body) }
        return body.removingPercentEncoding.map { Data($0.utf8) }
    }
}
