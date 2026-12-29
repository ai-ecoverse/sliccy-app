import Darwin
import Foundation
import Security

// The DevTools link with Sliccy Browser for Mac, described in docs/BROWSER-LINK.md.
// Sliccy listens on a Unix domain socket in the app group the two apps share; the
// browser dials it. One JSON object per line goes each way, spelled as Swift encodes
// an enum with associated values, as the browser's own types are.

/// What Sliccy says to the browser.
enum BrowserLinkCommand: Codable, Equatable, Sendable {
    /// A DevTools client connected to Sliccy's endpoint as `channel`.
    case open(channel: Int)
    /// The client of `channel` sent `text`, one DevTools protocol message.
    case message(channel: Int, text: String)
    /// The client of `channel` went.
    case close(channel: Int)
}

/// What the browser says to Sliccy.
enum BrowserLinkReport: Codable, Equatable, Sendable {
    /// The browser's first line: the link's revision, and what `/json/version` names.
    case hello(version: Int, product: String, userAgent: String, protocolVersion: String)
    /// A reply or event for the client of `channel`.
    case message(channel: Int, text: String)
    /// The browser ended `channel`, or refused to open it.
    case closed(channel: Int)
}

enum BrowserLinkWire {
    /// The app group Sliccy and Sliccy Browser share.
    static let applicationGroup = "S8LB56P782.ai.sliccy"
    static let socketName = "cdp.sock"
    /// Posted once the socket listens, so a waiting browser dials at once.
    static let listeningNotification = Notification.Name("ai.sliccy.mac.devtools-link.listening")
    /// The link's revision Sliccy speaks.
    static let version = 1
    static let browserRequirement = #"anchor apple generic and identifier "ai.sliccy.browser" and (certificate leaf[subject.OU] = "S8LB56P782" or (certificate leaf[field.1.2.840.113635.100.6.1.25.1] exists or certificate leaf[field.1.2.840.113635.100.6.1.9] exists) and entitlement["com.apple.developer.team-identifier"] = "S8LB56P782")"#
    /// The longest line either side sends: one 64 MiB DevTools message, escaped, and its frame.
    static let maximumLine = 2 * 64 * 1024 * 1024 + 64 * 1024
    static let entitlement = "com.apple.security.application-groups"
    /// The SLICC profile folder the endpoint is registered in, where no Chrome runs.
    static let profileName = "sliccy-browser"

    /// Whether this process may use the app group, as its signature says.
    static var entitled: Bool {
        guard let task = SecTaskCreateFromSelf(nil),
              let value = SecTaskCopyValueForEntitlement(task, entitlement as CFString, nil) else { return false }
        return (value as? [String])?.contains(applicationGroup) == true
    }

    /// The socket's path in the group's container, or nil when it can't hold one.
    static var socketPath: String? {
        guard let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: applicationGroup)
        else { return nil }
        let path = container.appendingPathComponent(socketName, isDirectory: false).path
        return path.utf8.count < MemoryLayout.size(ofValue: sockaddr_un().sun_path) ? path : nil
    }
}

/// The socket Sliccy Browser dials. It binds `path`, readable and writable by its
/// owner alone, replacing one a Sliccy that quit left behind, and hands each
/// connection whose peer meets `requirement` to `connected`, on its own queue.
/// Any other connection is closed before anything is read or written.
final class BrowserLinkListener: @unchecked Sendable {
    enum Failure: Error, Equatable {
        /// Another running Sliccy listens at the path.
        case inUse
        case system(Int32)
    }

    let path: String
    private let requirement: String
    private let queue = DispatchQueue(label: "ai.sliccy.mac.browser-link.listener")
    private let connected: @Sendable (BrowserLinkConnection) -> Void
    private let refused: @Sendable (pid_t) -> Void
    private var source: DispatchSourceRead?

    init(path: String, requirement: String = BrowserLinkWire.browserRequirement,
         connected: @escaping @Sendable (BrowserLinkConnection) -> Void,
         refused: @escaping @Sendable (pid_t) -> Void) {
        self.path = path
        self.requirement = requirement
        self.connected = connected
        self.refused = refused
    }

    deinit { source?.cancel() }

    func start() throws(Failure) {
        guard source == nil else { return }
        let fd = try bind()
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        var bound = stat()
        lstat(path, &bound)
        let (path, device, inode) = (path, bound.st_dev, bound.st_ino)
        source.setEventHandler { [weak self] in
            for _ in 0..<8 {
                let client = Darwin.accept(fd, nil, nil)
                guard client >= 0 else { return }
                guard let self else { Darwin.close(client); continue }
                guard Self.admits(client, requirement: self.requirement) else {
                    if let peer = Self.connectedPeer(client) { self.refused(peer) }
                    Darwin.close(client)
                    continue
                }
                self.connected(BrowserLinkConnection(fd: client))
            }
        }
        source.setCancelHandler {
            Darwin.close(fd)
            // Remove the socket only while it is still the one this listener bound.
            var current = stat()
            if lstat(path, &current) == 0, current.st_dev == device, current.st_ino == inode { unlink(path) }
        }
        self.source = source
        source.resume()
    }

    func stop() {
        source?.cancel()
        source = nil
    }

    /// Whether the peer of `fd` runs as this user and meets `requirement`, by the
    /// audit token macOS keeps for the connection rather than anything it says.
    static func admits(_ fd: Int32, requirement text: String) -> Bool {
        var uid: uid_t = 0, gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, uid == getuid() else { return false }
        var token = audit_token_t()
        var size = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) == 0 else { return false }
        let data = withUnsafeBytes(of: &token) { Data($0) }
        var code: SecCode?
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, let requirement,
              SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: data] as CFDictionary, [], &code) == errSecSuccess,
              let code else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    private static func connectedPeer(_ fd: Int32) -> pid_t? {
        var peer: pid_t = 0
        var size = socklen_t(MemoryLayout<pid_t>.size)
        return getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peer, &size) == 0 ? peer : nil
    }

    private func bind() throws(Failure) -> Int32 {
        try? FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent,
                                                 withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: Array(path.utf8)) }
        var existing = stat()
        if lstat(path, &existing) == 0 {
            // A socket nothing answers is left from a Sliccy that quit; a live one is another Sliccy's.
            let probe = socket(AF_UNIX, SOCK_STREAM, 0)
            let answered = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(probe, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
            }
            Darwin.close(probe)
            guard answered != 0 else { throw .inUse }
            unlink(path)
        }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw .system(errno) }
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard bound == 0, chmod(path, 0o600) == 0, listen(fd, 4) == 0,
              fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) == 0, fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else {
            let code = errno
            Darwin.close(fd)
            throw .system(code)
        }
        return fd
    }
}

/// One browser's connection to the socket: lines in both directions. What arrives
/// is split on the connection's own queue and handed to `receive`; `send` writes a
/// line after those sent before it.
final class BrowserLinkConnection: @unchecked Sendable {
    private let queue = DispatchQueue(label: "ai.sliccy.mac.browser-link.connection")
    private let channel: DispatchIO
    // Touched only on `queue`.
    private var pending = Data()
    private var writing = 0
    private var closing = false
    private var ended = false

    init(fd: Int32) {
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        channel = DispatchIO(type: .stream, fileDescriptor: fd, queue: queue) { _ in Darwin.close(fd) }
        channel.setLimit(lowWater: 1)
    }

    /// Starts reading; `ended` runs once when the browser hangs up, a line grows past
    /// `BrowserLinkWire.maximumLine` or `close` ends the connection.
    func open(receive: @escaping @Sendable (Data) -> Void, ended: @escaping @Sendable () -> Void) {
        channel.read(offset: 0, length: Int.max, queue: queue) { [self] done, data, error in
            if let data, !data.isEmpty { take(data, receive: receive) }
            guard done || error != 0 else { return }
            finish()
            ended()
        }
    }

    func send(_ line: Data) {
        let message = line + [0x0A]
        queue.async { [self] in
            guard !ended, !closing else { return }
            writing += 1
            message.withUnsafeBytes { bytes in
                channel.write(offset: 0, data: DispatchData(bytes: bytes), queue: queue) { [self] done, _, _ in
                    guard done else { return }
                    writing -= 1
                    if closing, writing == 0 { finish() }
                }
            }
        }
    }

    func close() {
        queue.async { [self] in
            closing = true
            if writing == 0 { finish() }
        }
    }

    private func take(_ data: DispatchData, receive: (Data) -> Void) {
        guard !ended, !closing else { return }
        pending.append(contentsOf: data)
        while let newline = pending.firstIndex(of: 0x0A) {
            let line = pending[pending.startIndex..<newline]
            pending.removeSubrange(pending.startIndex...newline)
            guard line.count <= BrowserLinkWire.maximumLine else { finish(); return }
            if !line.isEmpty { receive(Data(line)) }
        }
        if pending.count > BrowserLinkWire.maximumLine { finish() }
    }

    private func finish() {
        guard !ended else { return }
        ended = true
        pending = Data()
        channel.close(flags: .stop)
    }
}
