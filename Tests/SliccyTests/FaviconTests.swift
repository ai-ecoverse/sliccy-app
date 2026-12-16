import AppKit
import Foundation
import Testing
@testable import Sliccy

@MainActor
struct FaviconTests {
    /// A 1×1 PNG.
    nonisolated static let png = Data(base64Encoded: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFBQIAX8jx0gAAAABJRU5ErkJggg==")!

    nonisolated static func response(_ url: URL, _ status: Int) -> URLResponse {
        HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil)!
    }

    @Test func onlyWebPagesHaveAnOrigin() {
        #expect(FaviconCache.origin(of: "https://www.example.com/a/b?q=…#x")?.absoluteString == "https://www.example.com")
        #expect(FaviconCache.origin(of: "http://127.0.0.1:8741/?models=…")?.absoluteString == "http://127.0.0.1:8741")
        #expect(FaviconCache.origin(of: "about:blank") == nil)
        #expect(FaviconCache.origin(of: "chrome://settings") == nil)
        #expect(FaviconCache.origin(of: "file:///etc/hosts") == nil)
        #expect(FaviconCache.origin(of: "data:text/html,hi") == nil)
    }

    @Test func declaredIconsAreRankedAndResolved() {
        let html = """
        <head><link rel="mask-icon" href="/mask.svg" color="#000">
        <LINK REL='apple-touch-icon' HREF='/touch.png'>
        <link href="icon.svg" type="image/svg+xml" rel="icon">
        <link rel="shortcut icon" href="//cdn.example.net/fav.png?a=1&amp;b=2">
        <link rel="stylesheet" href="/site.css"></head>
        """
        let links = FaviconCache.iconLinks(in: html, base: URL(string: "https://www.example.com/docs/")!).map(\.absoluteString)
        #expect(links == ["https://cdn.example.net/fav.png?a=1&b=2", "https://www.example.com/docs/icon.svg", "https://www.example.com/touch.png"])
    }

    @Test func dataURLsDecode() {
        #expect(FaviconCache.decodeDataURL("data:image/png;base64," + Self.png.base64EncodedString()) == Self.png)
        #expect(FaviconCache.decodeDataURL("data:image/svg+xml,%3Csvg%3E") == Data("<svg>".utf8))
        #expect(FaviconCache.decodeDataURL("https://example.com") == nil)
    }

    @Test func fallsBackFromFaviconIcoToTheDeclaredIcon() async throws {
        let origin = URL(string: "https://www.example.com")!
        let requests = Requests()
        let image = await FaviconCache.resolve(origin) { url, _ in
            await requests.add(url.absoluteString)
            switch url.path() {
            case "/favicon.ico": return (Data("not found".utf8), Self.response(url, 404))
            case "/static/icon.png": return (Self.png, Self.response(url, 200))
            default: return (Data(#"<link rel="icon" href="/static/icon.png">"#.utf8), Self.response(url, 200))
            }
        }
        #expect(image != nil)
        let seen = await requests.all
        #expect(seen == ["https://www.example.com/favicon.ico", "https://www.example.com", "https://www.example.com/static/icon.png"])
    }

    @Test func undecodableOrHugeIconsAreRefused() async {
        let origin = URL(string: "https://www.example.com")!
        let garbage = await FaviconCache.resolve(origin) { url, _ in (Data("<html>no icons</html>".utf8), Self.response(url, 200)) }
        #expect(garbage == nil)
        let huge = await FaviconCache.resolve(origin) { url, _ in (Data(count: FaviconCache.limit + 1), Self.response(url, 200)) }
        #expect(huge == nil)
    }

    @Test func downloadsStopAtTheLimit() async throws {
        let cancelled = Requests()
        let big = AsyncStream<UInt8> { continuation in
            for _ in 0..<(FaviconCache.downloadLimit + 10) { continuation.yield(0) }
            continuation.finish()
        }
        var refused = false
        do { _ = try await FaviconCache.collect(big, limit: FaviconCache.downloadLimit) { Task { await cancelled.add("cancel") } } }
        catch is FaviconCache.TooLarge { refused = true }
        #expect(refused)
        for _ in 0..<100 where await cancelled.all.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        #expect(await cancelled.all == ["cancel"])
        let small = AsyncStream<UInt8> { continuation in
            for byte in Self.png { continuation.yield(byte) }
            continuation.finish()
        }
        let collected = try await FaviconCache.collect(small, limit: FaviconCache.downloadLimit) {}
        #expect(collected == Self.png)
    }

    @Test func remoteTabsSkipLocalAndPrivateHosts() async throws {
        for host in ["localhost", "app.localhost", "printer.local", "intranet", "127.0.0.1", "10.1.2.3", "172.20.0.1",
                     "192.168.1.5", "169.254.1.1", "100.100.1.1", "0.0.0.0", "[::1]", "fd00::1", "fe80::1", "nas.home.arpa"] {
            #expect(FaviconCache.isPrivate(host: host), "\(host)")
        }
        for host in ["www.example.com", "8.8.8.8", "172.32.0.1", "github.com", "2001:db8::1"] {
            #expect(!FaviconCache.isPrivate(host: host), "\(host)")
        }
        let requests = Requests()
        let cache = FaviconCache { url, _ in
            await requests.add(url.absoluteString)
            return (Self.png, Self.response(url, 200))
        }
        #expect(cache.image(for: "http://192.168.1.5/admin", allowPrivate: false) == nil)
        #expect(cache.image(for: "https://a.test/", allowPrivate: false) == nil)
        for _ in 0..<100 where cache.images.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        let seen = await requests.all
        #expect(seen == ["https://a.test/favicon.ico"])
    }

    @Test func remoteIconLinksAndRedirectsCantReachPrivateHosts() async throws {
        let origin = URL(string: "https://www.example.com")!
        let html = #"<link rel="icon" href="http://192.168.1.1/router.png"><link rel="icon" href="http://localhost:8080/x.png"><link rel="icon" href="https://cdn.example.net/ok.png">"#
        let requests = Requests()
        let fetch: FaviconCache.Fetch = { url, allowPrivate in
            await requests.add("\(allowPrivate) \(url.absoluteString)")
            switch url.path() {
            case "/favicon.ico": return (Data(), Self.response(url, 404))
            case "/ok.png": return (Self.png, Self.response(url, 200))
            default: return (Data(html.utf8), Self.response(url, 200))
            }
        }
        #expect(await FaviconCache.resolve(origin, allowPrivate: false, fetch: fetch) != nil)
        let strict = await requests.all
        #expect(strict == ["false https://www.example.com/favicon.ico", "false https://www.example.com", "false https://cdn.example.net/ok.png"])
        #expect(await FaviconCache.resolve(URL(string: "http://10.0.0.2")!, allowPrivate: false, fetch: fetch) == nil)
        #expect(await requests.all.count == strict.count, "a private origin isn't requested at all")

        #expect(FaviconCache.permitted(URL(string: "https://cdn.example.net/a.png")!, allowPrivate: false))
        #expect(!FaviconCache.permitted(URL(string: "http://127.0.0.1:9222/json")!, allowPrivate: false))
        #expect(!FaviconCache.permitted(URL(string: "file:///etc/hosts")!, allowPrivate: true))
        #expect(!FaviconCache.permitted(URL(string: "https://user:pw@example.com/")!, allowPrivate: true))
        #expect(FaviconCache.permitted(URL(string: "http://127.0.0.1:9222/")!, allowPrivate: true))
    }

    @Test func redirectsFollowTheSamePolicy() async throws {
        let from = URL(string: "https://www.example.com/favicon.ico")!
        let task = URLSession.shared.dataTask(with: from)
        let response = HTTPURLResponse(url: from, statusCode: 302, httpVersion: nil, headerFields: nil)!
        func follows(_ target: String, allowPrivate: Bool) async -> Bool {
            await FaviconCache.RedirectGuard(allowPrivate: allowPrivate)
                .urlSession(.shared, task: task, willPerformHTTPRedirection: response, newRequest: URLRequest(url: URL(string: target)!)) != nil
        }
        #expect(!(await follows("http://127.0.0.1:9222/json/close/X", allowPrivate: false)))
        #expect(!(await follows("http://router.local/", allowPrivate: false)))
        #expect(await follows("https://8.8.8.8/favicon.ico", allowPrivate: false))
        #expect(await follows("http://127.0.0.1:8080/icon.png", allowPrivate: true))
        #expect(!(await follows("file:///etc/hosts", allowPrivate: true)))
    }

    @Test func resolvedAddressesAreClassified() async throws {
        #expect(FaviconCache.addresses(of: "127.0.0.1") == ["127.0.0.1"])
        #expect(FaviconCache.addresses(of: "::1") == ["::1"])
        #expect(try await FaviconCache.resolvesToPrivate("127.0.0.1"))
        #expect(try await FaviconCache.resolvesToPrivate("[::1]"))
        #expect(try await FaviconCache.resolvesToPrivate("no-such-host.invalid"), "unresolvable names are refused")
        #expect(try await !FaviconCache.resolvesToPrivate("8.8.8.8"))
    }

    @Test func eachOriginIsFetchedOnceAndShared() async throws {
        let requests = Requests()
        let cache = FaviconCache { url, _ in
            await requests.add(url.absoluteString)
            return (Self.png, Self.response(url, 200))
        }
        #expect(cache.image(for: "https://a.test/one") == nil)
        #expect(cache.image(for: "https://a.test/two") == nil)
        #expect(cache.image(for: "about:blank") == nil)
        for _ in 0..<100 where cache.images.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        #expect(cache.image(for: "https://a.test/three") != nil)
        let seen = await requests.all
        #expect(seen == ["https://a.test/favicon.ico"])
    }
}

private actor Requests {
    var all: [String] = []
    func add(_ url: String) { all.append(url) }
}
