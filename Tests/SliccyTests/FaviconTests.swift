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
        let image = await FaviconCache.resolve(origin) { url in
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
        let garbage = await FaviconCache.resolve(origin) { url in (Data("<html>no icons</html>".utf8), Self.response(url, 200)) }
        #expect(garbage == nil)
        let huge = await FaviconCache.resolve(origin) { url in (Data(count: FaviconCache.limit + 1), Self.response(url, 200)) }
        #expect(huge == nil)
    }

    @Test func eachOriginIsFetchedOnceAndShared() async throws {
        let requests = Requests()
        let cache = FaviconCache { url in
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
