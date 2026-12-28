import CryptoKit
import Foundation
import Network

/// The WebSocket framing a DevTools client speaks to Sliccy's endpoint, as RFC 6455
/// defines it for a server: frames arrive masked and leave unmasked. The endpoint
/// answers plain HTTP discovery on the same port, so it frames messages itself.
struct BrowserLinkWebSocket: Sendable {
    enum Message: Equatable, Sendable {
        case text(String)
        case ping(Data)
        case close
    }

    enum Failure: Error, Equatable {
        case unmasked
        case tooLarge
        case malformed
    }

    static let maximumMessage = 64 * 1024 * 1024
    private static let acceptSuffix = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    private var buffer = Data()
    private var assembling = Data()
    private var isAssembling = false

    /// The `Sec-WebSocket-Accept` answer to a client's `key`.
    static func acceptance(for key: String) -> String {
        Data(Insecure.SHA1.hash(data: Data((key + acceptSuffix).utf8))).base64EncodedString()
    }

    static func frame(text: String) -> Data { frame(opcode: 1, Data(text.utf8)) }
    static func pong(_ payload: Data) -> Data { frame(opcode: 10, payload) }
    static let closeFrame = frame(opcode: 8, Data([0x03, 0xE8]))

    private static func frame(opcode: UInt8, _ payload: Data) -> Data {
        var frame = Data([0x80 | opcode])
        switch payload.count {
        case ..<126: frame.append(UInt8(payload.count))
        case ..<65536:
            frame.append(126)
            frame.append(contentsOf: [UInt8(payload.count >> 8), UInt8(payload.count & 0xFF)])
        default:
            frame.append(127)
            frame.append(contentsOf: (0..<8).reversed().map { UInt8((UInt64(payload.count) >> (UInt64($0) * 8)) & 0xFF) })
        }
        return frame + payload
    }

    /// Takes what arrived and answers the messages it completed.
    mutating func receive(_ data: Data) throws(Failure) -> [Message] {
        buffer.append(data)
        var messages: [Message] = []
        while let message = try nextFrame() {
            if let message { messages.append(message) }
        }
        return messages
    }

    /// The next whole frame's message: nil when more bytes are needed, `.some(nil)` for
    /// a frame that completes nothing yet.
    private mutating func nextFrame() throws(Failure) -> Message?? {
        let bytes = [UInt8](buffer.prefix(14))
        guard bytes.count >= 2 else { return nil }
        let isFinal = bytes[0] & 0x80 != 0
        let opcode = bytes[0] & 0x0F
        guard bytes[1] & 0x80 != 0 else { throw .unmasked }
        var length = UInt64(bytes[1] & 0x7F)
        var offset = 2
        if length == 126 {
            guard bytes.count >= 4 else { return nil }
            length = UInt64(bytes[2]) << 8 | UInt64(bytes[3])
            offset = 4
        } else if length == 127 {
            guard bytes.count >= 10 else { return nil }
            length = bytes[2..<10].reduce(0) { $0 << 8 | UInt64($1) }
            offset = 10
        }
        guard length <= UInt64(Self.maximumMessage) else { throw .tooLarge }
        guard bytes.count >= offset + 4 else { return nil }
        let mask = Array(bytes[offset..<offset + 4])
        offset += 4
        guard buffer.count >= offset + Int(length) else { return nil }
        let start = buffer.startIndex + offset
        var payload = [UInt8](buffer[start..<start + Int(length)])
        for index in payload.indices { payload[index] ^= mask[index % 4] }
        buffer.removeSubrange(buffer.startIndex..<start + Int(length))
        switch opcode {
        case 0, 1, 2:
            guard opcode == 0 ? isAssembling : !isAssembling else { throw .malformed }
            assembling.append(contentsOf: payload)
            guard assembling.count <= Self.maximumMessage else { throw .tooLarge }
            guard isFinal else {
                isAssembling = true
                return .some(nil)
            }
            let message = assembling
            assembling = Data()
            isAssembling = false
            guard let text = String(data: message, encoding: .utf8) else { throw .malformed }
            return .some(.text(text))
        case 8: return .some(.close)
        case 9: return .some(.ping(Data(payload)))
        case 10: return .some(nil)
        default: throw .malformed
        }
    }
}

/// One HTTP request head a client sent the endpoint.
struct BrowserLinkRequest: Equatable, Sendable {
    enum Route: Equatable, Sendable {
        case version
        case list
        case socket(key: String)
    }

    let method: String
    let path: String
    let headers: [String: String]

    init?(head: String) {
        let lines = head.components(separatedBy: "\r\n")
        let parts = lines.first?.split(separator: " ") ?? []
        guard parts.count == 3, parts[2].hasPrefix("HTTP/1.") else { return nil }
        method = String(parts[0])
        path = String(parts[1].split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
        var headers: [String: String] = [:]
        for line in lines.dropFirst() where !line.isEmpty {
            guard let colon = line.firstIndex(of: ":") else { return nil }
            headers[line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()] =
                line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
        self.headers = headers
    }

    /// Where the request goes, when the endpoint answers it at all: from this Mac by
    /// name (no DNS rebinding), from no web page, and to the socket only with `token`.
    func route(port: UInt16, token: String) -> Route? {
        guard method == "GET", let host = headers["host"]?.lowercased(),
              ["127.0.0.1:\(port)", "localhost:\(port)", "[::1]:\(port)"].contains(host),
              headers["origin"] == nil else { return nil }
        switch path {
        case "/json/version", "/json/version/": return .version
        case "/json", "/json/", "/json/list", "/json/list/": return .list
        case "/devtools/browser/\(token)":
            guard headers["upgrade"]?.lowercased() == "websocket", let key = headers["sec-websocket-key"], !key.isEmpty
            else { return nil }
            return .socket(key: key)
        default: return nil
        }
    }
}

/// What the endpoint asks of the link it serves.
@MainActor
protocol BrowserLinkServing: AnyObject {
    /// `/json/version`, or nil while no browser is connected.
    func versionDocument(socketURL: String) -> Data?
    /// `/json/list`, or nil while no browser is connected.
    func listDocument() async -> Data?
    /// A client opened the browser socket; answers its channel, or nil to refuse it.
    func openChannel(_ client: BrowserLinkClient) -> Int?
    func clientSent(_ text: String, on channel: Int)
    func clientClosed(_ channel: Int)
}

/// The loopback port programs on this Mac reach Sliccy Browser through: Chrome's
/// discovery routes and one browser socket under a token, as a Chrome started with
/// `--remote-debugging-port` serves them.
@MainActor
final class BrowserLinkEndpoint {
    private let token: String
    private unowned let link: any BrowserLinkServing
    private var listener: NWListener?
    /// The listener opening now, before it is ready.
    private(set) var pending: NWListener?
    private var starting: Task<UInt16, any Error>?
    private var clients: [ObjectIdentifier: BrowserLinkClient] = [:]
    private(set) var port: UInt16?

    var socketPath: String { "/devtools/browser/\(token)" }
    var socketURL: String? { port.map { "ws://127.0.0.1:\($0)\(socketPath)" } }

    init(link: any BrowserLinkServing) {
        self.link = link
        var bytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        token = bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// Listens on a free loopback port, and answers it.
    func start() async throws -> UInt16 {
        if let port { return port }
        if let starting { return try await starting.value }
        let task = Task { try await open() }
        starting = task
        defer { if starting == task { starting = nil } }
        return try await task.value
    }

    private func open() async throws -> UInt16 {
        try Task.checkCancellation()
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        parameters.allowLocalEndpointReuse = false
        let listener = try NWListener(using: parameters)
        listener.newConnectionHandler = { [weak self] connection in
            Task { @MainActor in self?.accept(connection) }
        }
        // Held before it is ready, so a stop meanwhile cancels it.
        pending = listener
        let port: UInt16? = await withCheckedContinuation { continuation in
            let once = Once(continuation)
            listener.stateUpdateHandler = { [weak listener] state in
                switch state {
                case .ready: once.resume(listener?.port?.rawValue)
                case .failed, .cancelled: once.resume(nil)
                default: break
                }
            }
            listener.start(queue: .main)
        }
        // A stop while it opened cleared `pending`, and wins.
        guard pending === listener else {
            listener.cancel()
            throw CancellationError()
        }
        pending = nil
        guard let port else {
            listener.cancel()
            throw NWError.posix(.EADDRNOTAVAIL)
        }
        self.listener = listener
        self.port = port
        return port
    }

    func stop() {
        starting?.cancel()
        starting = nil
        pending?.cancel()
        pending = nil
        listener?.cancel()
        listener = nil
        port = nil
        for client in clients.values { client.close() }
        clients = [:]
    }

    private func accept(_ connection: NWConnection) {
        guard let port else { connection.cancel(); return }
        let client = BrowserLinkClient(connection: connection, port: port, token: token, link: link) { [weak self] client in
            self?.clients[ObjectIdentifier(client)] = nil
        }
        clients[ObjectIdentifier(client)] = client
        client.start()
    }
}

/// One TCP connection to the endpoint: an HTTP request that is answered, or becomes
/// a WebSocket and a channel to the browser.
@MainActor
final class BrowserLinkClient {
    private static let maximumHead = 16 * 1024

    private let connection: NWConnection
    private let port: UInt16
    private let token: String
    private unowned let link: any BrowserLinkServing
    private let closed: @MainActor (BrowserLinkClient) -> Void
    private var head = Data()
    private var socket: BrowserLinkWebSocket?
    private var channel: Int?
    private var isClosed = false

    init(connection: NWConnection, port: UInt16, token: String, link: any BrowserLinkServing,
         closed: @escaping @MainActor (BrowserLinkClient) -> Void) {
        self.connection = connection
        self.port = port
        self.token = token
        self.link = link
        self.closed = closed
    }

    func start() {
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled: Task { @MainActor in self?.close() }
            default: break
            }
        }
        connection.start(queue: .main)
        read()
    }

    /// Sends the browser's `text` to the client.
    func deliver(_ text: String) { write(BrowserLinkWebSocket.frame(text: text)) }

    /// Ends the connection; a channel it opened closes with it, unless the browser
    /// already ended it.
    func close(fromBrowser: Bool = false) {
        guard !isClosed else { return }
        isClosed = true
        if let channel, !fromBrowser { link.clientClosed(channel) }
        channel = nil
        if socket != nil, fromBrowser {
            connection.send(content: BrowserLinkWebSocket.closeFrame, completion: .contentProcessed { [connection] _ in connection.cancel() })
        } else {
            connection.cancel()
        }
        closed(self)
    }

    private func read() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { [weak self] data, _, isComplete, error in
            Task { @MainActor in
                guard let self else { return }
                if let data, !data.isEmpty { await self.take(data) }
                if isComplete || error != nil { self.close() } else if !self.isClosed { self.read() }
            }
        }
    }

    private func take(_ data: Data) async {
        guard socket == nil else { takeFrames(data); return }
        head.append(data)
        guard let end = head.range(of: Data("\r\n\r\n".utf8)) else {
            if head.count > Self.maximumHead { respond("400 Bad Request") }
            return
        }
        let remainder = Data(head[end.upperBound...])
        guard end.lowerBound - head.startIndex <= Self.maximumHead,
              let request = BrowserLinkRequest(head: String(decoding: head[..<end.lowerBound], as: UTF8.self)) else {
            respond("400 Bad Request")
            return
        }
        switch request.route(port: port, token: token) {
        case .version:
            let url = "ws://127.0.0.1:\(port)/devtools/browser/\(token)"
            respond(json: link.versionDocument(socketURL: url))
        case .list:
            respond(json: await link.listDocument())
        case .socket(let key):
            guard let channel = link.openChannel(self) else { respond("503 Service Unavailable"); return }
            self.channel = channel
            socket = BrowserLinkWebSocket()
            write(Data(["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade",
                        "Sec-WebSocket-Accept: \(BrowserLinkWebSocket.acceptance(for: key))", "", ""]
                .joined(separator: "\r\n").utf8))
            if !remainder.isEmpty { takeFrames(remainder) }
        case nil:
            respond(request.headers["origin"] == nil ? "404 Not Found" : "403 Forbidden")
        }
    }

    private func takeFrames(_ data: Data) {
        guard var current = socket else { return }
        do {
            let messages = try current.receive(data)
            socket = current
            for message in messages {
                switch message {
                case .text(let text): if let channel { link.clientSent(text, on: channel) }
                case .ping(let payload): write(BrowserLinkWebSocket.pong(payload))
                case .close:
                    write(BrowserLinkWebSocket.closeFrame)
                    close()
                }
            }
        } catch {
            close()
        }
    }

    private func respond(json: Data?) {
        guard let json else { respond("503 Service Unavailable"); return }
        respond("200 OK", body: json, type: "application/json; charset=UTF-8")
    }

    private func respond(_ status: String, body: Data = Data(), type: String? = nil) {
        var lines = ["HTTP/1.1 \(status)"]
        if let type { lines.append("Content-Type: \(type)") }
        lines += ["Content-Length: \(body.count)", "Cache-Control: no-store", "Connection: close", "", ""]
        connection.send(content: Data(lines.joined(separator: "\r\n").utf8) + body,
                        completion: .contentProcessed { [weak self] _ in Task { @MainActor in self?.close() } })
    }

    private func write(_ data: Data) {
        guard !isClosed else { return }
        connection.send(content: data, completion: .contentProcessed { _ in })
    }
}

/// Answers a continuation once, however many states arrive.
private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<UInt16?, Never>?

    init(_ continuation: CheckedContinuation<UInt16?, Never>) { self.continuation = continuation }

    func resume(_ value: UInt16?) {
        lock.lock()
        let waiting = continuation
        continuation = nil
        lock.unlock()
        waiting?.resume(returning: value)
    }
}
