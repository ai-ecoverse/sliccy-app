import Foundation
import Observation

struct BrowserLeaseRoute: Equatable, Sendable {
    let endpoint: String
    let label: String

    static func loopbackOrigin(_ value: String) -> String? {
        guard let u = URLComponents(string: value, encodingInvalidCharacters: false),
              let host = u.host, ["127.0.0.1", "[::1]"].contains(host),
              let port = u.port, (1...65535).contains(port) else { return nil }
        let origin = "http://\(host):\(port)"
        return (value == origin || value == origin + "/") ? origin : nil
    }

    init?(endpoint: String, label: String) {
        guard let origin = Self.loopbackOrigin(endpoint),
              label.range(of: #"\A[a-z][a-z0-9-]{0,47}\z"#, options: .regularExpression) != nil else { return nil }
        self.endpoint = origin
        self.label = label
    }

    func invocation(join: String) -> CLIInvocation? {
        guard (1...4096).contains(join.utf8.count), join.utf8.allSatisfy({ (33...126).contains($0) }),
              !join.contains("\\"), let u = URLComponents(string: join, encodingInvalidCharacters: false),
              u.scheme == "https", let host = u.host, !host.isEmpty, u.user == nil, u.password == nil else { return nil }
        return .init(arguments: ["-", "follow", "--json", "--lease-browser", endpoint, "--name", label], input: Data((join + "\n").utf8))
    }
}

@MainActor @Observable
final class BrowserLeaseLink {
    let route: BrowserLeaseRoute
    private(set) var control: BrowserLeaseControl?
    private(set) var message = "Starting the lease-only link…"
    let child = CLIProcess()
    @ObservationIgnored private(set) var reader: Task<Void, Never>?

    private let exchange: BrowserLeaseControl.Exchange
    init(route: BrowserLeaseRoute, exchange: @escaping BrowserLeaseControl.Exchange = BrowserLeaseControl.ownedSocket) {
        self.route = route
        self.exchange = exchange
    }

    var runningPID: Int32? { child.runningPID }

    func start(executable: String, join: String, browserIsCurrent: @escaping @MainActor () -> Bool,
               started: @escaping @MainActor () -> Void = {}) {
        guard reader == nil, let invocation = route.invocation(join: join) else { return }
        reader = Task { [self] in
            let ending: String
            do {
                guard browserIsCurrent() else { throw CLIControlError.unavailable }
                message = "Waiting for the lease-only link…"
                let bytes = try child.start(executable: executable, invocation: invocation)
                started()
                var decoder = NDJSONDecoder()
                for try await chunk in bytes {
                    try Task.checkCancellation()
                    guard browserIsCurrent() else { throw CLIControlError.unavailable }
                    for event in try decoder.append(chunk) {
                        guard event.schema == 1 else { throw CLIControlError.invalid }
                        switch event.kind {
                        case "linked":
                            guard let pid = child.runningPID else { throw CLIControlError.unavailable }
                            control?.invalidate()
                            let control = BrowserLeaseControl(pid: pid, route: route, ownsLiveChild: { [weak self] in
                                self?.child.runningPID == pid && browserIsCurrent()
                            }, closeUnverifiedLink: { [weak self] in
                                self?.message = "Lease-only link unavailable: the broker did not confirm an exclusive route."
                                self?.stop()
                            }, exchange: exchange)
                            self.control = control
                            control.refresh()
                        case "link-lost", "connecting", "reconnecting":
                            control?.invalidate(); control = nil
                            message = "No current lease-only link. Waiting for the broker…"
                        case "closed", "error", "browser-gone": throw CLIControlError.unavailable
                        default: break
                        }
                    }
                }
                ending = "The lease-only broker stopped."
            } catch {
                ending = "Lease-only link unavailable. No ordinary browser link was opened instead."
            }
            if !Task.isCancelled { message = ending }
            stop()
        }
    }

    func stop() {
        control?.invalidate(); control = nil
        reader?.cancel(); reader = nil
        child.terminate()
    }
}

extension WorkspaceStore {
    func canStartBrowserLeaseLink(_ id: UUID) -> Bool {
        browserLeaseCapable.contains(id) &&
        session(id)?.isLive == true && session(id)?.localBrowserProfile != nil && session(id)?.connection == .connected &&
        attachedBrowsers[id]?.owned == true && liveProcesses[id]?.runningPID != nil &&
        localBrowserEndpoints[id].flatMap(BrowserLeaseRoute.loopbackOrigin) != nil
    }

    func startBrowserLeaseLink(_ id: UUID, label: String, join: String) {
        guard canStartBrowserLeaseLink(id), browserLeaseLinks[id] == nil,
              let token = liveTokens[id], let executable = liveExecutables[id], let endpoint = localBrowserEndpoints[id],
              let route = BrowserLeaseRoute(endpoint: endpoint, label: label), route.invocation(join: join) != nil else { return }
        let link = BrowserLeaseLink(route: route)
        browserLeaseLinks[id] = link
        link.start(executable: executable, join: join, browserIsCurrent: { [weak self, weak link] in
            guard let self, let link else { return false }
            return self.browserLeaseLinks[id] === link && self.liveTokens[id] == token &&
                self.localBrowserEndpoints[id] == endpoint && self.canStartBrowserLeaseLink(id)
        }, started: { [weak self] in self?.save() })
    }

    func stopBrowserLeaseControl(_ id: UUID) {
        guard let link = browserLeaseLinks.removeValue(forKey: id) else { return }
        link.stop()
        retire(link.child, for: id)
    }
}
