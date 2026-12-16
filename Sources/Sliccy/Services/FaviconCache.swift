import AppKit
import Foundation
import Observation

/// Tab icons, keyed by origin. The Mac fetches them itself, without cookies,
/// credentials or a disk cache, because seven's CDP bridge doesn't report a
/// favicon URL. Only http(s) origins are fetched, and each one at most once per launch.
@MainActor @Observable
final class FaviconCache {
    typealias Fetch = @Sendable (URL) async throws -> (Data, URLResponse)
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
        self.fetch = { try await session.data(for: URLRequest(url: $0)) }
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

    func image(for page: String) -> NSImage? {
        guard let origin = Self.origin(of: page) else { return nil }
        let key = origin.absoluteString
        if let image = images[key] { return image }
        load(origin, key: key)
        return nil
    }

    private func load(_ origin: URL, key: String) {
        guard attempted.insert(key).inserted else { return }
        let fetch = fetch
        Task { [weak self] in
            guard let image = await Self.resolve(origin, fetch: fetch) else { return }
            self?.images[key] = image
        }
    }

    /// `/favicon.ico` first, then the icons the home page declares.
    nonisolated static func resolve(_ origin: URL, fetch: Fetch) async -> NSImage? {
        if let image = await icon(origin.appending(path: "favicon.ico"), fetch: fetch) { return image }
        guard let (data, response) = try? await fetch(origin), ok(response), data.count <= limit * 2,
              let html = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) else { return nil }
        for candidate in iconLinks(in: html, base: response.url ?? origin).prefix(3) {
            if let image = await icon(candidate, fetch: fetch) { return image }
        }
        return nil
    }

    nonisolated private static func icon(_ url: URL, fetch: Fetch) async -> NSImage? {
        guard let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https" || scheme == "data" else { return nil }
        let data: Data
        if scheme == "data" {
            guard let decoded = decodeDataURL(url.absoluteString) else { return nil }
            data = decoded
        } else {
            guard let (body, response) = try? await fetch(url), ok(response) else { return nil }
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
