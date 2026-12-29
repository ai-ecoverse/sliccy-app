import Darwin
import Foundation
import Observation
import Security
import Testing
@testable import Sliccy

/// The DevTools link with Sliccy Browser: its wire spelling, which the browser's own
/// types share across repositories, and the endpoint programs on this Mac reach it by.
@MainActor struct BrowserLinkTests {
    @Test func wireSpellingMatchesTheBrowsers() throws {
        // As Sliccy Browser's Documentation/Architecture/DevToolsPort.md spells them.
        let hello = #"{"hello":{"version":1,"product":"Crest (WebKit)","userAgent":"Crest","protocolVersion":"1.3"}}"#
        #expect(try JSONDecoder().decode(BrowserLinkReport.self, from: Data(hello.utf8))
                == .hello(version: 1, product: "Crest (WebKit)", userAgent: "Crest", protocolVersion: "1.3"))
        #expect(try JSONDecoder().decode(BrowserLinkReport.self, from: Data(#"{"closed":{"channel":7}}"#.utf8)) == .closed(channel: 7))
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        #expect(String(decoding: try encoder.encode(BrowserLinkCommand.open(channel: 7)), as: UTF8.self) == #"{"open":{"channel":7}}"#)
        #expect(String(decoding: try encoder.encode(BrowserLinkCommand.message(channel: 7, text: "{}")), as: UTF8.self)
                == #"{"message":{"channel":7,"text":"{}"}}"#)
        #expect(String(decoding: try encoder.encode(BrowserLinkCommand.close(channel: 7)), as: UTF8.self) == #"{"close":{"channel":7}}"#)
    }

    @Test func endpointAnswersOnlyThisMacAndNoWebPage() throws {
        func route(_ head: String) -> BrowserLinkRequest.Route? {
            BrowserLinkRequest(head: head)?.route(port: 9333, token: "t0k")
        }
        #expect(route("GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:9333") == .version)
        #expect(route("GET /json/list HTTP/1.1\r\nHost: localhost:9333") == .list)
        #expect(route("GET /devtools/browser/t0k HTTP/1.1\r\nHost: 127.0.0.1:9333\r\nUpgrade: websocket\r\nSec-WebSocket-Key: a2V5")
                == .socket(key: "a2V5"))
        // DNS rebinding, web pages, and the wrong token.
        #expect(route("GET /json/version HTTP/1.1\r\nHost: evil.example:9333") == nil)
        #expect(route("GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:9333\r\nOrigin: https://evil.example") == nil)
        #expect(route("GET /devtools/browser/other HTTP/1.1\r\nHost: 127.0.0.1:9333\r\nUpgrade: websocket\r\nSec-WebSocket-Key: a2V5") == nil)
    }

    @Test func webSocketReadsMaskedFragmentsAndRefusesUnmasked() throws {
        func masked(_ opcode: UInt8, final: Bool, _ text: String) -> Data {
            let mask: [UInt8] = [1, 2, 3, 4]
            let payload = Array(text.utf8).enumerated().map { $0.element ^ mask[$0.offset % 4] }
            return Data([(final ? 0x80 : 0) | opcode, 0x80 | UInt8(payload.count)] + mask + payload)
        }
        var socket = BrowserLinkWebSocket()
        #expect(try socket.receive(masked(1, final: false, "{\"id\":")) == [])
        #expect(try socket.receive(masked(0, final: true, "1}")) == [.text("{\"id\":1}")])
        var unmasked = BrowserLinkWebSocket()
        #expect(throws: BrowserLinkWebSocket.Failure.unmasked) { try unmasked.receive(Data([0x81, 0x01, 0x41])) }
    }

    /// A browser on the socket said hello; a program on this Mac discovers it, opens
    /// the browser socket, and its messages and the browser's answers cross the link.
    @Test func programsReachTheConnectedBrowser() async throws {
        let directory = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("bl-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let defaults = try #require(UserDefaults(suiteName: "BrowserLinkTests-\(UUID().uuidString)"))
        // The test host plays the browser, so its own signature stands in for Sliccy Browser's.
        let service = BrowserLinkService(socketPath: directory.appendingPathComponent("cdp.sock").path,
                                         browserRequirement: try Self.ownRequirement(), profilesDirectory: directory, defaults: defaults)
        service.start()
        defer { service.stop() }

        let browser = try FakeBrowser(path: directory.appendingPathComponent("cdp.sock").path)
        browser.send(#"{"hello":{"version":1,"product":"Crest (WebKit)","userAgent":"Crest","protocolVersion":"1.3"}}"#)
        try await until { service.socketURL != nil }
        let socketURL = try #require(service.socketURL.flatMap(URL.init(string:)))

        let registered = try String(contentsOf: directory.appendingPathComponent("sliccy-browser/DevToolsActivePort"), encoding: .utf8)
        #expect(registered == "\(socketURL.port!)\n\(socketURL.path)\n")
        let (body, _) = try await URLSession.shared.data(from: URL(string: "http://127.0.0.1:\(socketURL.port!)/json/version")!)
        let version = try #require(JSONSerialization.jsonObject(with: body) as? [String: String])
        #expect(version["Browser"] == "Crest (WebKit)")
        #expect(version["webSocketDebuggerUrl"] == socketURL.absoluteString)

        let client = URLSession.shared.webSocketTask(with: socketURL)
        client.resume()
        defer { client.cancel() }
        try await client.send(.string(#"{"id":1,"method":"Browser.getVersion"}"#))
        let open = try await browser.line()
        #expect(open == #"{"open":{"channel":1}}"#)
        let message = try JSONDecoder().decode(BrowserLinkCommand.self, from: Data(try await browser.line().utf8))
        #expect(message == .message(channel: 1, text: #"{"id":1,"method":"Browser.getVersion"}"#))
        browser.send(#"{"message":{"channel":1,"text":"{\"id\":1,\"result\":{}}"}}"#)
        guard case .string(let answer) = try await client.receive() else { Issue.record("not text"); return }
        #expect(answer == #"{"id":1,"result":{}}"#)

        // The browser goes: its registration goes with it.
        browser.close()
        try await until { service.browser == nil }
        #expect(!FileManager.default.fileExists(atPath: directory.appendingPathComponent("sliccy-browser/DevToolsActivePort").path))
    }

    /// Turning the link off while the port opens leaves no port listening.
    @Test(.timeLimit(.minutes(1))) func stoppingWhileThePortOpensCancelsIt() async throws {
        let link = IdleLink()
        let endpoint = BrowserLinkEndpoint(link: link)
        let starting = try await Self.opening(endpoint)
        endpoint.stop()
        await #expect(throws: CancellationError.self) { try await starting.value }
        #expect(endpoint.port == nil)
        // It opens again once asked.
        let port = try await endpoint.start()
        #expect(endpoint.port == port)
        endpoint.stop()
    }

    @Test(.timeLimit(.minutes(1))) func restartingWhileThePortOpensGetsAPortOfItsOwn() async throws {
        let link = IdleLink()
        let endpoint = BrowserLinkEndpoint(link: link)
        defer { endpoint.stop() }
        let stopped = try await Self.opening(endpoint)
        endpoint.stop()
        let restarted = Task { try await endpoint.start() }
        await #expect(throws: CancellationError.self) { try await stopped.value }
        let joined = try await endpoint.start()
        #expect(try await restarted.value == joined)
        #expect(endpoint.port == joined)
    }

    @Test func browserRequirementParsesAndRefusesOtherPrograms() throws {
        var requirement: SecRequirement?
        #expect(SecRequirementCreateWithString(BrowserLinkWire.browserRequirement as CFString, [], &requirement) == errSecSuccess)
        var code: SecCode?
        #expect(SecCodeCopySelf([], &code) == errSecSuccess)
        let parsed = try #require(requirement)
        let own = try #require(code)
        #expect(SecCodeCheckValidity(own, [], parsed) == errSecCSReqFailed)
    }

    @Test(.timeLimit(.minutes(1))) func refusedConnectionShowsUntilABrowserIsAccepted() async throws {
        let (service, directory) = try Self.service()
        defer { try? FileManager.default.removeItem(at: directory) }
        service.start()
        defer { service.stop() }
        let path = directory.appendingPathComponent("cdp.sock").path
        let waiting = service.status

        try await Self.refusedPeer(path: path)
        await Self.when { service.status != waiting }
        #expect(service.status.hasPrefix("Sliccy refused a connection because it couldn’t confirm that it came from Sliccy Browser."))

        service.setOn(false)
        #expect(service.status.hasPrefix("Off."))
        while FileManager.default.fileExists(atPath: path) {
            try Task.checkCancellation()
            await Task.yield()
        }
        service.setOn(true)
        #expect(service.status == waiting)

        try await Self.refusedPeer(path: path)
        await Self.when { service.status != waiting }
        let browser = try FakeBrowser(path: path)
        defer { browser.close() }
        await Self.when { service.status == waiting }
        browser.send(Self.hello)
        await Self.when { service.socketURL != nil }
        #expect(service.status == "Crest (WebKit) is connected at \(try #require(service.socketURL)).")
    }

    @Test(.timeLimit(.minutes(1))) func refusalLeavesTheConnectedBrowserAlone() async throws {
        let (service, directory) = try Self.service()
        defer { try? FileManager.default.removeItem(at: directory) }
        service.start()
        defer { service.stop() }
        let path = directory.appendingPathComponent("cdp.sock").path
        let waiting = service.status
        let browser = try FakeBrowser(path: path)
        browser.send(Self.hello)
        await Self.when { service.socketURL != nil }
        let connected = service.status
        let socketURL = try #require(service.socketURL.flatMap(URL.init(string:)))

        try await Self.refusedPeer(path: path)
        #expect(service.status == connected)

        let client = URLSession.shared.webSocketTask(with: socketURL)
        client.resume()
        defer { client.cancel() }
        try await client.send(.string("{}"))
        #expect(try await browser.line() == #"{"open":{"channel":1}}"#)
        let message = try JSONDecoder().decode(BrowserLinkCommand.self, from: Data(try await browser.line().utf8))
        #expect(message == .message(channel: 1, text: "{}"))
        #expect(service.status == connected)

        browser.close()
        await Self.when { service.browser == nil }
        #expect(service.status == waiting)
    }

    private static let hello = #"{"hello":{"version":1,"product":"Crest (WebKit)","userAgent":"Crest","protocolVersion":"1.3"}}"#

    private static func service() throws -> (BrowserLinkService, URL) {
        let directory = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("bl-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let defaults = try #require(UserDefaults(suiteName: "BrowserLinkTests-\(UUID().uuidString)"))
        return (BrowserLinkService(socketPath: directory.appendingPathComponent("cdp.sock").path,
                                   browserRequirement: try ownRequirement(), profilesDirectory: directory, defaults: defaults), directory)
    }

    private static func when(_ condition: @escaping @MainActor @Sendable () -> Bool) async {
        for await met in Observations(condition) where met { return }
    }

    private static func refusedPeer(path: String) async throws {
        let peer = Process()
        peer.executableURL = URL(fileURLWithPath: "/usr/bin/nc")
        peer.arguments = ["-d", "-U", path]
        peer.standardInput = FileHandle.nullDevice
        peer.standardOutput = FileHandle.nullDevice
        peer.standardError = FileHandle.nullDevice
        try await withCheckedThrowingContinuation { (exited: CheckedContinuation<Void, Error>) in
            peer.terminationHandler = { _ in exited.resume() }
            do { try peer.run() } catch {
                peer.terminationHandler = nil
                exited.resume(throwing: error)
            }
        }
    }

    private static func opening(_ endpoint: BrowserLinkEndpoint) async throws -> Task<UInt16, any Error> {
        while true {
            let starting = Task { try await endpoint.start() }
            while endpoint.pending == nil, endpoint.port == nil {
                try Task.checkCancellation()
                await Task.yield()
            }
            if endpoint.pending != nil { return starting }
            _ = try await starting.value
            endpoint.stop()
        }
    }

    private static func ownRequirement() throws -> String {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var requirement: SecRequirement?
        var text: CFString?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopyDesignatedRequirement(staticCode, [], &requirement) == errSecSuccess, let requirement,
              SecRequirementCopyString(requirement, [], &text) == errSecSuccess, let text else { throw POSIXError(.EPERM) }
        return text as String
    }

    private func until(_ condition: () -> Bool) async throws {
        for _ in 0..<200 where !condition() { try await Task.sleep(for: .milliseconds(20)) }
        try #require(condition())
    }
}

private final class IdleLink: BrowserLinkServing {
    func versionDocument(socketURL: String) -> Data? { nil }
    func listDocument() async -> Data? { nil }
    func openChannel(_ client: BrowserLinkClient) -> Int? { nil }
    func clientSent(_ text: String, on channel: Int) {}
    func clientClosed(_ channel: Int) {}
}

/// The browser's end of the socket, as the test plays it.
private final class FakeBrowser: @unchecked Sendable {
    private let fd: Int32
    private var pending = Data()

    init(path: String) throws {
        fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: Array(path.utf8)) }
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard connected == 0 else { throw POSIXError(.ECONNREFUSED) }
    }

    func send(_ line: String) {
        let bytes = Array((line + "\n").utf8)
        _ = bytes.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
    }

    func line() async throws -> String {
        let fd = fd
        let start = pending
        let (line, rest): (String, Data) = try await Task.detached {
            var pending = start
            var buffer = [UInt8](repeating: 0, count: 4096)
            while true {
                if let newline = pending.firstIndex(of: 0x0A) {
                    let line = String(decoding: pending[pending.startIndex..<newline], as: UTF8.self)
                    return (line, Data(pending[pending.index(after: newline)...]))
                }
                let count = read(fd, &buffer, buffer.count)
                guard count > 0 else { throw POSIXError(.ECONNRESET) }
                pending.append(contentsOf: buffer[0..<count])
            }
        }.value
        pending = rest
        return line
    }

    func close() { Darwin.close(fd) }
}
