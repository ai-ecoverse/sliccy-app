import CloudKit
import Foundation
import Observation
import Security
import SystemConfiguration

/// What the CloudKit transport reports.
enum SharedTabsEvent: Sendable {
    /// Devices and requests whose records arrived or changed.
    case received(devices: [SharedDevice], requests: [SharedTabRequest])
    /// Records deleted from iCloud, by record name.
    case removed([String])
    /// The account changed or the zone went: forget every other device's records.
    case reset
    /// A failure worth showing, or nil once sync works again.
    case status(String?)
}

/// Moves this device's record and tab requests to and from iCloud. CloudKit in the
/// app; memory in tests.
protocol SharedTabsTransport: AnyObject, Sendable {
    func start(events: @escaping @Sendable @MainActor (SharedTabsEvent) -> Void) async
    /// Saves this device's record, or deletes it for nil.
    func publish(device: String, platform: String, modifiedAt: Date, payload: SharedDevicePayload?) async
    func send(_ request: SharedTabRequest) async
    func delete(request id: String) async
    /// Fetches what changed and sends what waits.
    func refresh() async
}

/// Maps the contract's values to CloudKit records and back. Plain fields carry only
/// what places a record; names, titles and addresses are encrypted values.
enum SharedTabsCodec {
    enum Field {
        static let schemaVersion = "schemaVersion"
        static let platform = "platform"
        static let modifiedAt = "modifiedAt"
        static let targetDevice = "targetDevice"
        static let sourceDevice = "sourceDevice"
        static let createdAt = "createdAt"
        static let payload = "payload"
    }
    enum Decoded: Equatable { case device(SharedDevice), request(SharedTabRequest) }

    static let zoneID = CKRecordZone.ID(zoneName: SharedTabs.zone)

    static func recordID(_ name: String) -> CKRecord.ID { CKRecord.ID(recordName: name, zoneID: zoneID) }

    /// `base`, the server's last copy, when it is the same record; otherwise a new one.
    private static func record(_ type: String, _ name: String, over base: CKRecord?) -> CKRecord {
        if let base, base.recordType == type, base.recordID == recordID(name) { return base }
        return CKRecord(recordType: type, recordID: recordID(name))
    }

    static func deviceRecord(device: String, platform: String, modifiedAt: Date, payload: SharedDevicePayload, over base: CKRecord? = nil) throws -> CKRecord {
        let record = record(SharedTabs.deviceType, SharedTabs.deviceName(device), over: base)
        record[Field.schemaVersion] = SharedTabs.schema as NSNumber
        record[Field.platform] = platform as NSString
        record[Field.modifiedAt] = modifiedAt as NSDate
        record.encryptedValues[Field.payload] = try JSONEncoder.sharedTabs.encode(payload.bounded()) as NSData
        return record
    }

    static func requestRecord(_ request: SharedTabRequest, over base: CKRecord? = nil) throws -> CKRecord {
        let record = record(SharedTabs.requestType, SharedTabs.requestName(request.id), over: base)
        record[Field.schemaVersion] = SharedTabs.schema as NSNumber
        record[Field.targetDevice] = request.targetDevice as NSString
        record[Field.sourceDevice] = request.sourceDevice as NSString
        record[Field.createdAt] = request.createdAt as NSDate
        record.encryptedValues[Field.payload] = try JSONEncoder.sharedTabs.encode(request.payload) as NSData
        return record
    }

    /// The device or request `record` holds, or nil for one this build can't read:
    /// another zone or type, a name that isn't its type's, a newer schema, a missing
    /// field, or a payload that doesn't decode. Device payloads are bounded as read.
    static func decode(_ record: CKRecord) -> Decoded? {
        guard record.recordID.zoneID == zoneID,
              let schema = (record[Field.schemaVersion] as? NSNumber)?.intValue, (1...SharedTabs.schema).contains(schema),
              let data = record.encryptedValues[Field.payload] as? Data, data.count <= 1024 * 1024 else { return nil }
        let name = record.recordID.recordName
        switch record.recordType {
        case SharedTabs.deviceType:
            guard name.hasPrefix("device:"), let id = SharedTabs.identity(String(name.dropFirst("device:".count))),
                  SharedTabs.deviceName(id) == name,
                  let platform = record[Field.platform] as? String, let modifiedAt = record[Field.modifiedAt] as? Date,
                  let payload = try? JSONDecoder().decode(SharedDevicePayload.self, from: data) else { return nil }
            let bounded = payload.bounded()
            return .device(.init(id: id, platform: SharedTabs.text(platform, limit: 32), modifiedAt: modifiedAt, name: bounded.name, groups: bounded.groups))
        case SharedTabs.requestType:
            guard name.hasPrefix("request:"), let id = SharedTabs.identity(String(name.dropFirst("request:".count))),
                  SharedTabs.requestName(id) == name,
                  let target = (record[Field.targetDevice] as? String).flatMap(SharedTabs.identity),
                  let source = (record[Field.sourceDevice] as? String).flatMap(SharedTabs.identity),
                  let createdAt = record[Field.createdAt] as? Date,
                  var payload = try? JSONDecoder().decode(SharedTabRequestPayload.self, from: data),
                  SharedTabs.webAddress(payload.url) != nil else { return nil }
            payload.title = SharedTabs.text(payload.title, limit: SharedTabs.maxTitleBytes)
            payload.from = SharedTabs.text(payload.from, limit: SharedTabs.maxNameBytes)
            payload.group = payload.group.map { SharedTabs.text($0, limit: SharedTabs.maxIDBytes) }
            return .request(.init(id: id, targetDevice: target, sourceDevice: source, createdAt: createdAt, payload: payload))
        default:
            return nil
        }
    }
}

extension JSONEncoder {
    static var sharedTabs: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }
}

/// CloudKit's sync engine over the `SliccyTabs` zone of Sliccy Browser's container.
/// It keeps no state between launches: the zone is small, so each launch fetches all
/// of it, and this device's record is published again.
actor CloudKitSharedTabs: SharedTabsTransport, CKSyncEngineDelegate {
    private enum Outgoing {
        case device(platform: String, modifiedAt: Date, payload: SharedDevicePayload)
        case request(SharedTabRequest)
    }
    private let container: String
    private var engine: CKSyncEngine?
    private var events: (@Sendable @MainActor (SharedTabsEvent) -> Void)?
    private var outgoing: [String: Outgoing] = [:]
    /// The server's last copy of each record, which a save writes over.
    private var server: [String: CKRecord] = [:]
    /// Records to delete once the engine runs, asked for before it started.
    private var deletions: Set<String> = []
    private var zone: CKRecordZone { CKRecordZone(zoneID: SharedTabsCodec.zoneID) }

    /// The container is opened only when sharing starts.
    init(container: String = SharedTabs.container) {
        self.container = container
    }

    func start(events: @escaping @Sendable @MainActor (SharedTabsEvent) -> Void) async {
        guard engine == nil else { return }
        self.events = events
        let database = CKContainer(identifier: container).privateCloudDatabase
        let engine = CKSyncEngine(.init(database: database, stateSerialization: nil, delegate: self))
        engine.state.add(pendingDatabaseChanges: [.saveZone(zone)])
        engine.state.add(pendingRecordZoneChanges: outgoing.keys.map { .saveRecord(SharedTabsCodec.recordID($0)) })
        engine.state.add(pendingRecordZoneChanges: deletions.map { .deleteRecord(SharedTabsCodec.recordID($0)) })
        deletions = []
        self.engine = engine
        await refresh()
    }

    func publish(device: String, platform: String, modifiedAt: Date, payload: SharedDevicePayload?) async {
        let name = SharedTabs.deviceName(device)
        if let payload {
            outgoing[name] = .device(platform: platform, modifiedAt: modifiedAt, payload: payload)
            deletions.remove(name)
            engine?.state.add(pendingRecordZoneChanges: [.saveRecord(SharedTabsCodec.recordID(name))])
        } else {
            outgoing[name] = nil
            // Sharing turned off before the engine started still deletes a record an
            // earlier launch left.
            guard let engine else { deletions.insert(name); return }
            engine.state.remove(pendingRecordZoneChanges: [.saveRecord(SharedTabsCodec.recordID(name))])
            engine.state.add(pendingRecordZoneChanges: [.deleteRecord(SharedTabsCodec.recordID(name))])
        }
    }

    func send(_ request: SharedTabRequest) async {
        let name = SharedTabs.requestName(request.id)
        outgoing[name] = .request(request)
        engine?.state.add(pendingRecordZoneChanges: [.saveRecord(SharedTabsCodec.recordID(name))])
    }

    func delete(request id: String) async {
        let name = SharedTabs.requestName(id)
        outgoing[name] = nil
        guard let engine else { deletions.insert(name); return }
        engine.state.add(pendingRecordZoneChanges: [.deleteRecord(SharedTabsCodec.recordID(name))])
    }

    func refresh() async {
        guard let engine else { return }
        do {
            try await engine.fetchChanges(.init(scope: .zoneIDs([SharedTabsCodec.zoneID])))
            try await engine.sendChanges(.init(scope: .zoneIDs([SharedTabsCodec.zoneID])))
        } catch {
            await report(Self.describe(error))
        }
    }

    // MARK: CKSyncEngineDelegate

    func handleEvent(_ event: CKSyncEngine.Event, syncEngine: CKSyncEngine) async {
        switch event {
        case .fetchedRecordZoneChanges(let changes):
            var devices: [SharedDevice] = []
            var requests: [SharedTabRequest] = []
            var removed: [String] = []
            for modification in changes.modifications where modification.record.recordID.zoneID == SharedTabsCodec.zoneID {
                server[modification.record.recordID.recordName] = modification.record
                switch SharedTabsCodec.decode(modification.record) {
                case .device(let device): devices.append(device)
                case .request(let request): requests.append(request)
                case nil: break
                }
            }
            for deletion in changes.deletions where deletion.recordID.zoneID == SharedTabsCodec.zoneID {
                server[deletion.recordID.recordName] = nil
                retireRequest(deletion.recordID.recordName)
                removed.append(deletion.recordID.recordName)
            }
            if !devices.isEmpty || !requests.isEmpty { await emit(.received(devices: devices, requests: requests)) }
            if !removed.isEmpty { await emit(.removed(removed)) }
        case .sentRecordZoneChanges(let sent):
            for record in sent.savedRecords { recordSaved(record) }
            var retry: [CKSyncEngine.PendingRecordZoneChange] = []
            var failure: String?
            for failed in sent.failedRecordSaves {
                let id = failed.record.recordID
                switch failed.error.code {
                case .serverRecordChanged:
                    // Each device owns its record, so this device's copy wins over the server's.
                    server[id.recordName] = failed.error.serverRecord
                    retry.append(.saveRecord(id))
                case .zoneNotFound:
                    syncEngine.state.add(pendingDatabaseChanges: [.saveZone(zone)])
                    server[id.recordName] = nil
                    retry.append(.saveRecord(id))
                case .unknownItem:
                    server[id.recordName] = nil
                    retry.append(.saveRecord(id))
                case .networkFailure, .networkUnavailable, .zoneBusy, .serviceUnavailable, .requestRateLimited, .notAuthenticated, .accountTemporarilyUnavailable:
                    // The engine keeps these and tries again.
                    failure = Self.describe(failed.error)
                default:
                    failure = Self.describe(failed.error)
                }
            }
            for (id, _) in sent.failedRecordDeletes { server[id.recordName] = nil }
            if !retry.isEmpty { syncEngine.state.add(pendingRecordZoneChanges: retry) }
            await report(failure)
        case .fetchedDatabaseChanges(let changes):
            guard changes.deletions.contains(where: { $0.zoneID == SharedTabsCodec.zoneID }) else { return }
            server = [:]
            await emit(.reset)
            syncEngine.state.add(pendingDatabaseChanges: [.saveZone(zone)])
            syncEngine.state.add(pendingRecordZoneChanges: outgoing.keys.map { .saveRecord(SharedTabsCodec.recordID($0)) })
        case .accountChange(let change):
            server = [:]
            switch change.changeType {
            case .signIn: break
            case .signOut, .switchAccounts:
                await emit(.reset)
                // Requests were meant for the old account's devices.
                outgoing = outgoing.filter { if case .device = $0.value { true } else { false } }
            @unknown default: break
            }
            syncEngine.state.add(pendingDatabaseChanges: [.saveZone(zone)])
            syncEngine.state.add(pendingRecordZoneChanges: outgoing.keys.map { .saveRecord(SharedTabsCodec.recordID($0)) })
        default:
            break
        }
    }

    func nextRecordZoneChangeBatch(_ context: CKSyncEngine.SendChangesContext, syncEngine: CKSyncEngine) async -> CKSyncEngine.RecordZoneChangeBatch? {
        let changes = syncEngine.state.pendingRecordZoneChanges.filter { context.options.scope.contains($0) }
        var records: [CKRecord.ID: CKRecord] = [:]
        for change in changes {
            guard case .saveRecord(let id) = change, let record = record(for: id.recordName) else { continue }
            records[id] = record
        }
        let ready = records
        // A save with no record (this device stopped sharing) leaves the queue.
        return await CKSyncEngine.RecordZoneChangeBatch(pendingChanges: changes) { ready[$0] }
    }

    /// The server took `record`. A sent tab is the target's to open and delete
    /// from here on, so rebuilding the zone never sends it again.
    func recordSaved(_ record: CKRecord) {
        server[record.recordID.recordName] = record
        retireRequest(record.recordID.recordName)
    }

    private func retireRequest(_ name: String) {
        guard name.hasPrefix("request:") else { return }
        outgoing[name] = nil
        server[name] = nil
    }

    /// What waits to be saved and deleted, by record name; for tests.
    var queued: (saves: Set<String>, deletions: Set<String>) { (Set(outgoing.keys), deletions) }

    private func record(for name: String) -> CKRecord? {
        switch outgoing[name] {
        case .device(let platform, let modifiedAt, let payload):
            let device = String(name.dropFirst("device:".count))
            return try? SharedTabsCodec.deviceRecord(device: device, platform: platform, modifiedAt: modifiedAt, payload: payload, over: server[name])
        case .request(let request):
            return try? SharedTabsCodec.requestRecord(request, over: server[name])
        case nil:
            return nil
        }
    }

    private func emit(_ event: SharedTabsEvent) async {
        guard let events else { return }
        await events(event)
    }

    private func report(_ message: String?) async { await emit(.status(message)) }

    private static func describe(_ error: Error) -> String {
        switch (error as? CKError)?.code {
        case .notAuthenticated: "Sign in to iCloud in System Settings to share tabs with Sliccy Browser."
        case .networkFailure, .networkUnavailable: "iCloud isn’t reachable. Tabs will sync when this Mac is online."
        case .quotaExceeded: "iCloud storage is full, so tabs can’t sync."
        default: "iCloud couldn’t sync tabs: \(error.localizedDescription)"
        }
    }
}

/// In-memory transport for tests: one shared zone that several devices can use.
final class InMemorySharedTabsZone: @unchecked Sendable {
    var records: [String: CKRecord] = [:]
    var transports: [InMemorySharedTabs] = []
}

@MainActor
final class InMemorySharedTabs: SharedTabsTransport, @unchecked Sendable {
    let zone: InMemorySharedTabsZone
    private var events: (@Sendable @MainActor (SharedTabsEvent) -> Void)?
    init(zone: InMemorySharedTabsZone = .init()) { self.zone = zone; zone.transports.append(self) }

    nonisolated func start(events: @escaping @Sendable @MainActor (SharedTabsEvent) -> Void) async {
        await MainActor.run { self.events = events }
        await refresh()
    }
    nonisolated func publish(device: String, platform: String, modifiedAt: Date, payload: SharedDevicePayload?) async {
        await MainActor.run {
            let name = SharedTabs.deviceName(device)
            if let payload { save(try! SharedTabsCodec.deviceRecord(device: device, platform: platform, modifiedAt: modifiedAt, payload: payload)) }
            else { remove(name) }
        }
    }
    nonisolated func send(_ request: SharedTabRequest) async {
        await MainActor.run { save(try! SharedTabsCodec.requestRecord(request)) }
    }
    nonisolated func delete(request id: String) async {
        await MainActor.run { remove(SharedTabs.requestName(id)) }
    }
    nonisolated func refresh() async {
        await MainActor.run { deliver(Array(zone.records.values)) }
    }
    /// Stands in for another app (Sliccy Browser) writing a record.
    func save(_ record: CKRecord) {
        zone.records[record.recordID.recordName] = record
        for transport in zone.transports { transport.deliver([record]) }
    }
    func remove(_ name: String) {
        guard zone.records.removeValue(forKey: name) != nil else { return }
        for transport in zone.transports { transport.events?(.removed([name])) }
    }
    private func deliver(_ records: [CKRecord]) {
        var devices: [SharedDevice] = []
        var requests: [SharedTabRequest] = []
        for record in records {
            switch SharedTabsCodec.decode(record) {
            case .device(let device): devices.append(device)
            case .request(let request): requests.append(request)
            case nil: break
            }
        }
        events?(.received(devices: devices, requests: requests))
    }
}

/// This Mac's side of tab sharing with Sliccy Browser: it publishes the tabs Sliccy
/// lists for its instances, shows other devices' tabs, and passes on tabs they send.
/// Without the CloudKit entitlement this is not created at all.
@MainActor @Observable
final class SharedTabsSync {
    static let deviceIdKey = "sliccy.tabs.deviceId"
    static let containerEntitlement = "com.apple.developer.icloud-container-identifiers"
    /// Republished at least this often while unchanged, so other devices see it is current.
    static let heartbeat: TimeInterval = 24 * 60 * 60

    /// Other devices' tabs, most recently updated first, with a Mac's Sliccy right after its Sliccy Browser.
    private(set) var devices: [SharedDevice] = []
    private(set) var status: String?
    @ObservationIgnored let deviceId: String
    /// What this Mac calls itself in its record and in the tabs it sends.
    @ObservationIgnored private(set) var deviceName: String
    @ObservationIgnored private let transport: any SharedTabsTransport
    @ObservationIgnored private let clock: () -> Date
    @ObservationIgnored private var known: [String: SharedDevice] = [:]
    @ObservationIgnored private var pending: [String: SharedTabRequest] = [:]
    @ObservationIgnored private var delivered: Set<String> = []
    /// Requests whose opening is under way, so a second delivery doesn't open them twice.
    @ObservationIgnored private var opening: Set<String> = []
    /// Asks the system for this Mac's name; it runs off the main thread at start.
    @ObservationIgnored private let resolveName: (@Sendable () -> String?)?
    @ObservationIgnored private var published: (payload: SharedDevicePayload?, at: Date)?
    /// Opens a tab another device sent here and answers whether it opened. Only an
    /// opened tab's request is deleted; one that didn't open stays for `retryPending`.
    @ObservationIgnored var onRequest: ((SharedTabRequest) async -> Bool)? {
        didSet { deliverPending() }
    }

    init(transport: any SharedTabsTransport, deviceId: String, deviceName: String, clock: @escaping () -> Date = Date.init,
         resolveName: (@Sendable () -> String?)? = nil) {
        self.transport = transport
        self.deviceId = deviceId.lowercased()
        self.deviceName = deviceName
        self.clock = clock
        self.resolveName = resolveName
    }

    /// The app's sharing, when this build is signed with CloudKit. The Mac's name is
    /// looked up when sharing starts, off the main thread, since the lookup can block.
    static func app(defaults: UserDefaults = .standard) -> SharedTabsSync? {
        guard entitled else { return nil }
        return SharedTabsSync(transport: CloudKitSharedTabs(), deviceId: deviceId(defaults: defaults), deviceName: "Mac",
                              resolveName: { SCDynamicStoreCopyComputerName(nil, nil) as String? })
    }

    static var entitled: Bool {
        guard let task = SecTaskCreateFromSelf(nil),
              let value = SecTaskCopyValueForEntitlement(task, containerEntitlement as CFString, nil) else { return false }
        return (value as? [String])?.contains(SharedTabs.container) == true
    }

    static func deviceId(defaults: UserDefaults) -> String {
        if let existing = defaults.string(forKey: deviceIdKey).flatMap(SharedTabs.identity) { return existing }
        let fresh = UUID().uuidString.lowercased()
        defaults.set(fresh, forKey: deviceIdKey)
        return fresh
    }

    func start() async {
        if let resolveName, let name = await Task.detached(operation: resolveName).value, !name.isEmpty {
            deviceName = name
        }
        await transport.start { [weak self] event in self?.apply(event) }
    }

    func refresh() async { await transport.refresh() }

    /// Publishes this Mac's groups, or deletes its record for nil. Unchanged groups
    /// are written again only after `heartbeat`.
    func publish(_ groups: [SharedTabGroup]?) async {
        let now = clock()
        let payload = groups.map { SharedDevicePayload(name: deviceName, groups: $0).bounded() }
        if let published, published.payload == payload, payload == nil || now.timeIntervalSince(published.at) < Self.heartbeat { return }
        published = (payload, now)
        await transport.publish(device: deviceId, platform: SharedPlatform.mac.rawValue, modifiedAt: now, payload: payload)
    }

    /// Asks `device` to open `url`, in `group` there when it has it.
    func send(url: String, title: String, to device: String, group: String? = nil) async -> Bool {
        guard let address = SharedTabs.webAddress(url), let target = SharedTabs.identity(device), target != deviceId else { return false }
        let request = SharedTabRequest(id: UUID().uuidString.lowercased(), targetDevice: target, sourceDevice: deviceId, createdAt: clock(),
                                       payload: .init(url: address, title: SharedTabs.text(title, limit: SharedTabs.maxTitleBytes), group: group, from: deviceName))
        await transport.send(request)
        return true
    }

    func apply(_ event: SharedTabsEvent) {
        let now = clock()
        switch event {
        case .received(let devices, let requests):
            for device in devices where device.id != deviceId { known[device.id] = device }
            for request in requests {
                let age = now.timeIntervalSince(request.createdAt)
                if age > SharedTabs.requestTTL {
                    // Any device clears a request nobody took.
                    Task { await transport.delete(request: request.id) }
                } else if request.targetDevice == deviceId, age >= -SharedTabs.clockSkew, !delivered.contains(request.id) {
                    pending[request.id] = request
                }
            }
            deliverPending()
        case .removed(let names):
            for name in names {
                if name.hasPrefix("device:") { known[String(name.dropFirst("device:".count))] = nil }
                if name.hasPrefix("request:") { pending[String(name.dropFirst("request:".count))] = nil }
            }
        case .reset:
            known = [:]
            pending = [:]
            published = nil
        case .status(let message):
            status = message
        }
        self.devices = known.values.filter {
            let age = now.timeIntervalSince($0.modifiedAt)
            return age >= -SharedTabs.clockSkew && age <= SharedTabs.deviceTTL
        }.sorted { $0.modifiedAt != $1.modifiedAt ? $0.modifiedAt > $1.modifiedAt : $0.id < $1.id }.pairedByMac()
    }

    func device(_ id: String) -> SharedDevice? { devices.first { $0.id == id } }

    /// Offers again the requests whose tab didn't open, such as while no browser was
    /// ready. Expired ones are dropped as they arrive.
    func retryPending() { deliverPending() }

    private func deliverPending() {
        guard let onRequest else { return }
        let now = clock()
        for request in pending.values.sorted(by: { $0.createdAt < $1.createdAt }) where !opening.contains(request.id) {
            guard now.timeIntervalSince(request.createdAt) <= SharedTabs.requestTTL else {
                pending[request.id] = nil
                Task { await transport.delete(request: request.id) }
                continue
            }
            opening.insert(request.id)
            Task { [weak self] in
                let opened = await onRequest(request)
                guard let self else { return }
                self.opening.remove(request.id)
                guard opened else { return }
                self.pending[request.id] = nil
                self.delivered.insert(request.id)
                await self.transport.delete(request: request.id)
            }
        }
    }
}
