import Foundation
import Observation
import OSLog

/// Sliccy's half of the DevTools link with Sliccy Browser for Mac. While the person
/// leaves it on, Sliccy listens on the app group's socket for the browser, and once
/// one connects serves it on a loopback port to the programs on this Mac, such as
/// playwright-cli and curlwright. Each client of that port is one channel to the
/// browser, which answers it as its own DevTools port would. The port is registered
/// as `DevToolsActivePort` in a SLICC profile folder, where `slicc browsers` and
/// playwright-cli look for running browsers, only while a browser is connected.
/// Without the app group entitlement (development builds) this is not created.
@MainActor @Observable
final class BrowserLinkService: BrowserLinkServing {
    static let isOnKey = "sliccy.browserLink.isOn"
    static let maximumChannels = 32
    private static let listChannel = 0
    private static let listTimeout: Duration = .seconds(2)

    /// Whether Sliccy offers Sliccy Browser to programs on this Mac.
    private(set) var isOn: Bool
    /// What the connected browser calls itself, or nil while none is connected.
    private(set) var browser: String?
    /// Where programs reach the browser while one is connected.
    private(set) var socketURL: String?
    private(set) var failure: String?
    private var showsRefusal = false

    @ObservationIgnored private let socketPath: String
    @ObservationIgnored private let browserRequirement: String
    @ObservationIgnored private let profilesDirectory: URL
    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private var listener: BrowserLinkListener?
    @ObservationIgnored private var connection: BrowserLinkConnection?
    @ObservationIgnored private var listening = 0
    @ObservationIgnored private var loggedRefusal = false
    @ObservationIgnored private var hello: (product: String, userAgent: String, protocolVersion: String)?
    @ObservationIgnored private lazy var endpoint = BrowserLinkEndpoint(link: self)
    @ObservationIgnored private var clients: [Int: BrowserLinkClient] = [:]
    @ObservationIgnored private var nextChannel = 1
    @ObservationIgnored private var listOpen = false
    @ObservationIgnored private var nextListRequest = 1
    @ObservationIgnored private var listWaiting: [Int: CheckedContinuation<Data?, Never>] = [:]
    private let log = Logger(subsystem: "ai.sliccy.mac", category: "BrowserLink")

    init(socketPath: String, browserRequirement: String = BrowserLinkWire.browserRequirement,
         profilesDirectory: URL = LocalBrowserChoice.profilesDirectory, defaults: UserDefaults = .standard) {
        self.socketPath = socketPath
        self.browserRequirement = browserRequirement
        self.profilesDirectory = profilesDirectory
        self.defaults = defaults
        isOn = defaults.object(forKey: Self.isOnKey) as? Bool ?? true
    }

    /// The link for this app, or nil when it isn't entitled to the app group.
    static func app() -> BrowserLinkService? {
        guard BrowserLinkWire.entitled, let path = BrowserLinkWire.socketPath else { return nil }
        return BrowserLinkService(socketPath: path)
    }

    var status: String {
        if !isOn { return "Off. Sliccy Browser’s tabs are not offered to programs on this Mac." }
        if let failure { return failure }
        if let browser, let socketURL { return "\(browser) is connected at \(socketURL)." }
        if showsRefusal {
            return "Sliccy refused a connection because it couldn’t confirm that it came from Sliccy Browser. Update Sliccy and Sliccy Browser, then try again."
        }
        return "Waiting for Sliccy Browser. Open it and turn on Connect to Sliccy in its Settings › Agents."
    }

    // MARK: Lifecycle

    func setOn(_ on: Bool) {
        defaults.set(on, forKey: Self.isOnKey)
        isOn = on
        if on { start() } else { stop() }
    }

    /// Listens for the browser, when the person left the link on.
    func start() {
        guard isOn, listener == nil else { return }
        failure = nil
        listening += 1
        let listening = listening
        let listener = BrowserLinkListener(path: socketPath, requirement: browserRequirement) { [weak self] connection in
            DispatchQueue.main.async { MainActor.assumeIsolated { self?.connected(connection) } }
        } refused: { [weak self] peer in
            DispatchQueue.main.async { MainActor.assumeIsolated { self?.refused(peer, listening: listening) } }
        }
        do {
            try listener.start()
        } catch .inUse {
            failure = "Another copy of Sliccy is connected to Sliccy Browser. Quit it, then turn this off and on again."
            return
        } catch {
            failure = "Sliccy couldn’t listen for Sliccy Browser. Turn this off and on again to try again."
            return
        }
        self.listener = listener
        // A registration a Sliccy that quit left behind; only the copy that holds the
        // socket may remove it, never one another copy refused.
        unregister()
        DistributedNotificationCenter.default().postNotificationName(BrowserLinkWire.listeningNotification, object: nil,
                                                                     userInfo: nil, deliverImmediately: true)
    }

    func stop() {
        listener?.stop()
        listener = nil
        drop(connection)
        endpoint.stop()
        socketURL = nil
        failure = nil
        clearRefusal()
    }

    // MARK: The browser

    private func connected(_ connection: BrowserLinkConnection) {
        guard listener != nil else { connection.close(); return }
        clearRefusal()
        // The newest browser wins: a relaunched one replaces the copy it was.
        drop(self.connection)
        self.connection = connection
        connection.open { [weak self] line in
            DispatchQueue.main.async { MainActor.assumeIsolated { self?.take(line, from: connection) } }
        } ended: { [weak self] in
            DispatchQueue.main.async { MainActor.assumeIsolated { self?.drop(connection) } }
        }
    }

    private func refused(_ peer: pid_t, listening: Int) {
        guard listener != nil, self.listening == listening else { return }
        if !loggedRefusal {
            loggedRefusal = true
            log.error("Refused a connection from process \(peer, privacy: .public): it is not a Sliccy Browser that Sliccy can confirm")
        }
        if connection == nil, !showsRefusal { showsRefusal = true }
    }

    private func clearRefusal() {
        loggedRefusal = false
        if showsRefusal { showsRefusal = false }
    }

    private func take(_ line: Data, from connection: BrowserLinkConnection) {
        guard self.connection === connection else { return }
        guard let report = try? JSONDecoder().decode(BrowserLinkReport.self, from: line) else {
            log.error("Sliccy Browser sent a line that is not a link report")
            drop(connection)
            return
        }
        switch report {
        case let .hello(version, product, userAgent, protocolVersion):
            guard version == BrowserLinkWire.version, hello == nil else { drop(connection); return }
            hello = (product, userAgent, protocolVersion)
            browser = product
            Task { await serve() }
        case let .message(channel, text):
            if channel == Self.listChannel { answerList(text) } else { clients[channel]?.deliver(text) }
        case let .closed(channel):
            if channel == Self.listChannel { listOpen = false } else { clients.removeValue(forKey: channel)?.close(fromBrowser: true) }
        }
    }

    /// Opens the endpoint for the browser that said hello, and registers it.
    private func serve() async {
        do {
            let port = try await endpoint.start()
            guard hello != nil else { return }
            socketURL = endpoint.socketURL
            register(port: port)
        } catch is CancellationError {
            // The link was turned off while the port opened.
        } catch {
            failure = "Sliccy couldn’t open a port for Sliccy Browser."
        }
    }

    private func drop(_ connection: BrowserLinkConnection?) {
        guard let connection, self.connection === connection else { return }
        connection.close()
        self.connection = nil
        hello = nil
        browser = nil
        listOpen = false
        for client in clients.values { client.close(fromBrowser: true) }
        clients = [:]
        for waiting in listWaiting.values { waiting.resume(returning: nil) }
        listWaiting = [:]
        unregister()
        // The port stays while the link is on, so a returning browser keeps its address.
        socketURL = nil
    }

    private func send(_ command: BrowserLinkCommand) {
        guard let connection, let line = try? JSONEncoder().encode(command) else { return }
        connection.send(line)
    }

    // MARK: BrowserLinkServing

    func versionDocument(socketURL: String) -> Data? {
        guard let hello else { return nil }
        return try? JSONSerialization.data(withJSONObject: [
            "Browser": hello.product, "Protocol-Version": hello.protocolVersion, "User-Agent": hello.userAgent,
            "webSocketDebuggerUrl": socketURL,
        ], options: [.sortedKeys])
    }

    /// The browser's pages as `/json/list` lists them, read with `Target.getTargets`
    /// on a channel of Sliccy's own.
    func listDocument() async -> Data? {
        guard hello != nil else { return nil }
        if !listOpen {
            send(.open(channel: Self.listChannel))
            listOpen = true
        }
        let id = nextListRequest
        nextListRequest += 1
        let request = #"{"id":\#(id),"method":"Target.getTargets"}"#
        send(.message(channel: Self.listChannel, text: request))
        let timeout = Task { @MainActor [weak self] in
            try? await Task.sleep(for: Self.listTimeout)
            self?.listWaiting.removeValue(forKey: id)?.resume(returning: nil)
        }
        defer { timeout.cancel() }
        return await withCheckedContinuation { listWaiting[id] = $0 }
    }

    private func answerList(_ text: String) {
        struct Reply: Decodable {
            struct Result: Decodable { let targetInfos: [Target] }
            struct Target: Decodable { let targetId: String; let type: String; let title: String; let url: String }
            let id: Int?
            let result: Result?
        }
        guard let reply = try? JSONDecoder().decode(Reply.self, from: Data(text.utf8)), let id = reply.id,
              let waiting = listWaiting.removeValue(forKey: id) else { return }
        let pages = (reply.result?.targetInfos ?? []).map {
            ["id": $0.targetId, "type": $0.type, "title": $0.title, "url": $0.url]
        }
        waiting.resume(returning: try? JSONSerialization.data(withJSONObject: pages, options: [.sortedKeys]))
    }

    func openChannel(_ client: BrowserLinkClient) -> Int? {
        guard hello != nil, clients.count < Self.maximumChannels else { return nil }
        let channel = nextChannel
        nextChannel += 1
        clients[channel] = client
        send(.open(channel: channel))
        return channel
    }

    func clientSent(_ text: String, on channel: Int) {
        guard clients[channel] != nil else { return }
        send(.message(channel: channel, text: text))
    }

    func clientClosed(_ channel: Int) {
        guard clients.removeValue(forKey: channel) != nil else { return }
        send(.close(channel: channel))
    }

    // MARK: Registration

    private var activePortFile: URL {
        profilesDirectory.appendingPathComponent(BrowserLinkWire.profileName, isDirectory: true)
            .appendingPathComponent("DevToolsActivePort", isDirectory: false)
    }

    /// Writes `DevToolsActivePort` as Chrome does, the port and the socket's path, so
    /// discovery finds the browser and checks the endpoint still answers for it.
    private func register(port: UInt16) {
        let file = activePortFile
        do {
            try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            try Data("\(port)\n\(endpoint.socketPath)\n".utf8).write(to: file, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        } catch {
            log.error("Couldn't register Sliccy Browser's endpoint for discovery")
        }
    }

    private func unregister() {
        try? FileManager.default.removeItem(at: activePortFile)
    }
}
