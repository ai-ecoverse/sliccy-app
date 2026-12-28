import Foundation
import Observation
import AppKit

@MainActor @Observable
final class WorkspaceStore {
    var sessions: [Session]
    var linkSessionID: UUID? {
        didSet { defaults?.set(linkSessionID?.uuidString, forKey: "sliccy.links.session") }
    }
    @ObservationIgnored lazy var incomingLinks = IncomingWebLinks(
        open: { [weak self] url in
            guard let self else { throw BrowserTabClient.Failure.missing }
            try await self.openWebLink(url)
        }, report: { [weak self] in self?.errorMessage = $0 })
    var showNewSession = false
    var requestedSelection: UUID?
    var newSessionBrowser: String?
    var newSessionRemote = false
    var reconfiguring: Set<UUID> = []
    var openingBrowser: Set<UUID> = []
    @ObservationIgnored var configurationTasks: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored var retiringProcesses: [UUID: [CLIProcess]] = [:]
    @ObservationIgnored var attachedBrowsers: [UUID: CLIResources.Browser] = [:]
    /// The folders each running local launch offered with `--mount`.
    @ObservationIgnored var offeredFolders: [UUID: [FolderGrant]] = [:]
    /// Folders the running local launch's CLI said it skipped, by path, with its reason.
    var skippedFolders: [UUID: [String: String]] = [:]
    /// Set by the Sliccstart handoff until the default-browser offer is answered.
    var offersDefaultBrowser = false
    @ObservationIgnored var handedOff = false
    var localTabURLs: [UUID: String] = [:]
    var errorMessage: String?
    @ObservationIgnored private let runtime: any SessionRuntime
    @ObservationIgnored let defaults: UserDefaults?
    @ObservationIgnored var runs: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored var connections: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored var generations: [UUID: UUID] = [:]
    var cliExecutable: String {
        didSet { defaults?.set(cliExecutable, forKey: "sliccy.cli.path"); cliVersion = nil }
    }
    var aborting: Set<UUID> = []
    @ObservationIgnored var feedSave: Task<Void, Never>?
    @ObservationIgnored var watchSupported: Set<UUID> = []
    @ObservationIgnored var watchProcesses: [UUID: CLIProcess] = [:]
    @ObservationIgnored var watchTasks: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored var watchTokens: [UUID: UUID] = [:]
    @ObservationIgnored var abortProcesses: [UUID: CLIProcess] = [:]
    var cliVersion: String?
    var checkingCLI = false
    var browserLeaseLinks: [UUID: BrowserLeaseLink] = [:]
    var browserLeaseCapable: Set<UUID> = []
    var credentialAccess: [UUID: CredentialAccess] = [:]
    var leaseSupported: Set<UUID> = []
    var credentialOffers: Set<UUID> = []
    var inventories: [UUID: AgentInventory] = [:]
    @ObservationIgnored var inventorySupported: Set<UUID> = []
    @ObservationIgnored var inventoryProcesses: [UUID: CLIProcess] = [:]
    @ObservationIgnored var inventoryTasks: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored var inventoryTokens: [UUID: UUID] = [:]
    var approvals: [UUID: ApprovalQueue] = [:]
    @ObservationIgnored var approvalsSupported: Set<UUID> = []
    @ObservationIgnored var approvalProcesses: [UUID: CLIProcess] = [:]
    @ObservationIgnored var approvalTasks: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored var approvalTokens: [UUID: UUID] = [:]
    @ObservationIgnored var decideProcesses: [DecideKey: CLIProcess] = [:]
    @ObservationIgnored lazy var approvalNotifier: (any ApprovalNotifying)? = isDemo ? nil : ApprovalNotifier.make(
        answer: { [weak self] session, item, answer in self?.decide(item, answer: answer, for: session) },
        open: { [weak self] session in self?.requestedSelection = session; NSApp.activate(ignoringOtherApps: true) })
    @ObservationIgnored var credentialTasks: [UUID: Task<Void, Never>] = [:]
    var credentialSession: UUID?
    var browserTabs: [UUID: BrowserTabsState] = [:]
    var draggingTab: TabDragPayload?
    @ObservationIgnored let favicons = FaviconCache()
    var playwrightExecutable: String {
        didSet { defaults?.set(playwrightExecutable, forKey: "sliccy.playwright.path") }
    }
    @ObservationIgnored var cdpSupported: Set<UUID> = []
    @ObservationIgnored var tabBridges: [UUID: CLIProcess] = [:]
    @ObservationIgnored var tabBridgeTasks: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored var tabBridgeTokens: [UUID: UUID] = [:]
    @ObservationIgnored var joinCredentials: [UUID: String] = [:]
    /// Keychain storage of remote join URLs; nil in previews and tests that do not inject one.
    @ObservationIgnored let joinVault: JoinURLVault?
    /// iCloud sync of join URLs with slicc's Apple apps; nil without the iCloud entitlement.
    @ObservationIgnored let joinSync: ICloudJoinSync?
    var iCloudJoins: Bool {
        didSet { defaults?.set(iCloudJoins, forKey: "sliccy.joins.icloud"); iCloudJoinsChanged() }
    }
    /// Tab sharing with Sliccy Browser through CloudKit; nil without the CloudKit entitlement.
    @ObservationIgnored let sharedTabs: SharedTabsSync?
    var shareTabs: Bool {
        didSet { defaults?.set(shareTabs, forKey: Self.shareTabsKey); shareTabsChanged() }
    }
    @ObservationIgnored var sharedTabsTask: Task<Void, Never>?
    /// Lists a browser's targets with their full addresses; tests stand in for the endpoint.
    @ObservationIgnored var browserTargets: @MainActor (String) async throws -> [BrowserTabClient.Target] = { try await BrowserTabClient.targets(endpoint: $0) }
    /// Tabs sent here whose failure to open was already reported.
    @ObservationIgnored var reportedRequests: Set<String> = []
    @ObservationIgnored var liveProcesses: [UUID: CLIProcess] = [:]
    @ObservationIgnored var promptProcesses: [UUID: CLIProcess] = [:]
    @ObservationIgnored var liveTokens: [UUID: UUID] = [:]
    /// Observed: the Browser tabs view follows a local browser's endpoint as the CLI reports it.
    var localBrowserEndpoints: [UUID: String] = [:]
    @ObservationIgnored var liveExecutables: [UUID: String] = [:]
    /// Local launches that reached Chrome but have not linked within `linkStallDelay`.
    var linkWaiting: Set<UUID> = []
    /// Most recent redacted stderr status lines of each session's own CLI, newest last.
    @ObservationIgnored var cliStatus: [UUID: [String]] = [:]
    @ObservationIgnored var linkWaitTasks: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored var linkWaitReasons: [UUID: String] = [:]
    @ObservationIgnored var linkWaitCodes: [UUID: String] = [:]
    @ObservationIgnored var linkWaitSupported: Set<UUID> = []
    /// The connection message last derived from status lines, so newer lines can replace it
    /// without overwriting a message from the JSON contract.
    @ObservationIgnored var statusMessages: [UUID: String] = [:]
    @ObservationIgnored var linkStallDelay: Duration = .seconds(20)
    /// The links that were live when Sliccy last stopped, until `resumeAfterRelaunch` reads them.
    @ObservationIgnored var pendingRelaunch: RelaunchLinks?
    /// Processes of the previous launch a resuming session waits for, kept in the record.
    @ObservationIgnored var inheritedProcesses: [UUID: [CLIProcessIdentity]] = [:]
    /// Sessions the relaunch linked again that have not reached SLICC yet.
    @ObservationIgnored var relaunching: Set<UUID> = []
    /// Sessions that were live before the relaunch and couldn't be linked again.
    var relaunchFailed: Set<UUID> = []
    @ObservationIgnored var relaunchSystem = RelaunchSystem()
    /// Running CDP browsers, or nil when the CLI can't say, including a CLI whose
    /// capabilities don't list `browsers --json`. Tests stand in for the CLI.
    @ObservationIgnored var listBrowsers: @MainActor (String, CLICapabilities?) async -> [CLIBrowserEndpoint]? = { path, known in
        let capabilities = if let known { known } else { try? await CLIClient.capabilities(at: path) }
        guard capabilities?.commands["browsers"]?.json == "document" else { return nil }
        return try? await CLIClient.browserEndpoints(at: path)
    }
    /// Set by `shutdown`, so detaching the links doesn't erase the record of them.
    @ObservationIgnored var stopping = false
    let isDemo: Bool
    private var storageKey: String { isDemo ? Self.legacyStorageKey : "sliccy.sessions.v1" }
    private static let legacyStorageKey = "sliccy.demo.sessions.v1"

    init(preview: Bool = false, runtime: any SessionRuntime = MockRuntime(), defaults: UserDefaults? = .standard,
         joinVault: JoinURLVault? = nil, joinSync: ICloudJoinSync? = nil, sharedTabs: SharedTabsSync? = nil) {
        self.isDemo = preview
        self.runtime = runtime
        self.defaults = defaults
        self.joinVault = preview ? nil : joinVault
        self.joinSync = preview ? nil : joinSync
        self.iCloudJoins = defaults?.object(forKey: "sliccy.joins.icloud") as? Bool ?? true
        self.sharedTabs = preview ? nil : sharedTabs
        self.shareTabs = defaults?.object(forKey: Self.shareTabsKey) as? Bool ?? true
        self.linkSessionID = defaults?.string(forKey: "sliccy.links.session").flatMap(UUID.init(uuidString:))
        self.cliExecutable = defaults?.string(forKey: "sliccy.cli.path") ?? CLIClient.defaultExecutable
        self.playwrightExecutable = defaults?.string(forKey: "sliccy.playwright.path") ?? TabRunner.defaultExecutable
        let key = preview ? Self.legacyStorageKey : "sliccy.sessions.v1"
        // Import only real connections from the old mixed demo/live workspace.
        // Keep the legacy data intact; preview uses its own store.
        if let data = defaults?.data(forKey: key) ?? defaults?.data(forKey: Self.legacyStorageKey),
           let saved = try? JSONDecoder().decode([Session].self, from: data) {
            sessions = saved.filter { preview || $0.isLive }.map { session in
                var restored = session
                if restored.isWorking {
                    restored.entries.append(.init(role: .notice, text: restored.isLive ? "Activity stream ended when Sliccy closed. The agent may still be running in SLICC." : "Demo run interrupted when the app closed."))
                }
                restored.management?.screenTarget = nil
                restored.isWorking = false
                restored.queuedPrompts = []
                if restored.isLive || restored.connection == .connecting || restored.connection == .reconnecting {
                    restored.connection = .disconnected
                }
                if restored.isLive {
                    restored.liveFeed?.state = .stopped
                    restored.liveFeed?.busy = nil
                    restored.liveFeed?.retryDelay = nil
                    restored.effectiveResources = nil
                    restored.access = .init(browser: nil, network: false)
                }
                return restored
            }
        } else { sessions = preview ? DemoData.sessions() : [] }
        pendingRelaunch = preview ? nil : Self.loadRelaunchLinks(defaults)
        restoreSavedJoins()
        // A session's URL may reach iCloud after launch, from another device.
        joinSync?.onExternalChange = { [weak self] in self?.restoreSavedJoins() }
    }

    var connectedCount: Int { sessions.filter { $0.connection == .connected }.count }
    var workingCount: Int { sessions.filter(\.isWorking).count }
    func session(_ id: UUID) -> Session? { sessions.first { $0.id == id } }

    func update(_ id: UUID, _ change: (inout Session) -> Void) {
        guard let index = sessions.firstIndex(where: { $0.id == id }) else { return }
        change(&sessions[index])
    }

    func save() {
        let saved = isDemo ? sessions : sessions.filter(\.isLive)
        guard let data = try? JSONEncoder().encode(saved) else { return }
        defaults?.set(data, forKey: storageKey)
        recordLinks()
    }

    @discardableResult
    func rename(_ id: UUID, to proposed: String) -> Bool {
        let name = proposed.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, session(id) != nil else { return false }
        update(id) { $0.name = name }
        save()
        return true
    }

    func sessionName(for proposed: String) -> String {
        let name = proposed.trimmingCharacters(in: .whitespacesAndNewlines)
        if !name.isEmpty { return name }
        let used = Set(sessions.map { $0.name.lowercased() })
        var suffix = 1
        var candidate = "SLICC"
        while used.contains(candidate.lowercased()) {
            suffix += 1
            candidate = "SLICC \(suffix)"
        }
        return candidate
    }

    func create(name: String, kind: SessionKind, browser: String, profile: String) -> UUID? {
        guard isDemo else { return nil }
        let session = Session(name: sessionName(for: name), device: kind == .remote ? "Remote Mac" : "This Mac", kind: kind, profile: profile, connection: .disconnected, access: .init(browser: kind == .browser ? browser : nil))
        sessions.append(session)
        requestedSelection = session.id
        reconnect(session.id)
        return session.id
    }

    func startNew(browser: String? = nil, remote: Bool = false) {
        newSessionRemote = remote
        newSessionBrowser = browser
        showNewSession = true
    }

    func reconnect(_ id: UUID, capabilities: CLICapabilities? = nil) {
        guard !reconfiguring.contains(id), let session = session(id), session.connection == .disconnected else { return }
        if session.isLive {
            if session.localBrowserProfile == nil && joinCredentials[id] == nil { restoreSavedJoins() }
            guard session.localBrowserProfile != nil || joinCredentials[id] != nil else { credentialSession = id; return }
            connectLive(id, capabilities: capabilities)
            return
        }
        guard isDemo else { return }
        update(id) { $0.connection = .connecting }
        connections[id] = Task { [weak self] in
            do { try await Task.sleep(for: .milliseconds(700)) } catch { return }
            guard let self, self.session(id) != nil else { return }
            self.update(id) {
                $0.connection = .connected
                $0.entries.append(.init(role: .notice, text: "Demo connection ready. No resources are shared."))
            }
            self.connections[id] = nil
            self.save()
        }
    }

    func disconnect(_ id: UUID) {
        if session(id)?.isLive == false { setDemoScreen(nil, for: id) }
        if session(id)?.isLive == true { disconnectLive(id); return }
        connections[id]?.cancel()
        connections[id] = nil
        cancelStream(id)
        update(id) {
            $0.connection = .disconnected
            $0.isWorking = false
            $0.queuedPrompts = []
            $0.entries.append(.init(role: .notice, text: "Disconnected from the demo. In a live session, disconnecting does not abort SLICC’s agent."))
        }
        save()
    }

    func send(_ text: String, to id: UUID, mode: DeliveryMode = .followUp) {
        let prompt = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !aborting.contains(id), !prompt.isEmpty, let session = session(id), session.connection == .connected else { return }
        guard prompt.utf8.count <= 16 * 1024 * 1024 else { errorMessage = "Prompts must be smaller than 16 MiB."; return }
        update(id) {
            $0.draft = ""
            $0.entries.append(.init(role: .user, text: prompt))
            $0.lastActivity = Date()
        }
        if session.isWorking && mode == .followUp {
            update(id) { $0.queuedPrompts.append(prompt) }
            save()
            return
        }
        if session.isWorking {
            cancelStream(id)
            update(id) { $0.entries.append(.init(role: .notice, text: session.isLive ? "Sending a new direction to SLICC." : "Steering the simulated response with your latest message.")) }
        }
        begin(prompt, id: id, steer: session.isWorking && mode == .steer)
    }

    func begin(_ prompt: String, id: UUID, steer: Bool = false) {
        guard let session = session(id) else { return }
        if session.isLive { beginLivePrompt(prompt, id: id, steer: steer); return }
        guard isDemo else { return }
        let generation = UUID()
        generations[id] = generation
        update(id) { $0.isWorking = true }
        let stream = runtime.response(to: prompt, sessionName: session.name)
        runs[id] = Task { [weak self] in
            var assistantID: UUID?
            for await event in stream {
                guard !Task.isCancelled, let self, self.generations[id] == generation else { return }
                switch event {
                case .tool(let text):
                    self.update(id) { $0.entries.append(.init(role: .tool, text: text)) }
                case .text(let delta):
                    if let entryID = assistantID {
                        self.update(id) { session in
                            if let index = session.entries.firstIndex(where: { $0.id == entryID }) {
                                session.entries[index].text += delta
                            }
                        }
                    } else {
                        let entry = ActivityEntry(role: .assistant, text: delta)
                        assistantID = entry.id
                        self.update(id) { $0.entries.append(entry) }
                    }
                case .completed: break
                }
            }
            guard !Task.isCancelled, let self, self.generations[id] == generation else { return }
            self.update(id) { $0.isWorking = false }
            self.runs[id] = nil
            if let next = self.session(id)?.queuedPrompts.first {
                self.update(id) { $0.queuedPrompts.removeFirst() }
                self.begin(next, id: id)
            }
            self.save()
        }
        save()
    }

    func stop(_ id: UUID) {
        if session(id)?.isLive == true { abortLive(id); return }
        guard session(id)?.isWorking == true else { return }
        cancelStream(id)
        update(id) {
            $0.isWorking = false
            $0.queuedPrompts = []
            $0.entries.append(.init(role: .notice, text: "Demo response stopped. Queued follow-ups were cleared."))
        }
        save()
    }

    func cancelStream(_ id: UUID) {
        promptProcesses.removeValue(forKey: id)?.terminate()
        generations[id] = nil
        runs[id]?.cancel()
        runs[id] = nil
    }

    func applyAccess(_ access: SessionAccess, to id: UUID) {
        guard session(id)?.isWorking == false, session(id)?.isLive == false else { return }
        update(id) {
            $0.access = access
            $0.entries.append(.init(role: .notice, text: "Demo access settings updated. No real permissions changed."))
        }
        save()
    }

    func remove(_ id: UUID) {
        if session(id)?.isLive == true { disconnectLive(id); forgetJoin(id); joinCredentials[id] = nil }
        relaunchFailed.remove(id)
        inheritedProcesses[id] = nil
        cancelStream(id)
        connections[id]?.cancel()
        connections[id] = nil
        stopTabBridge(id)
        browserTabs[id] = nil
        sessions.removeAll { $0.id == id }
        save()
    }

    func resetDemo() {
        guard isDemo else { return }
        for session in sessions where !session.isLive {
            cancelStream(session.id)
            connections.removeValue(forKey: session.id)?.cancel()
            browserTabs[session.id] = nil
        }
        sessions = sessions.filter(\.isLive) + DemoData.sessions()
        requestedSelection = sessions.first?.id
        save()
    }
}
