import CloudKit
import Foundation
import Testing
@testable import Sliccy

@MainActor
struct SharedTabsTests {
    static let mac = "6f1e0c7a-8d55-4c1b-9a51-1f9e1d2c3b4a"
    static let pad = "0b9b6f1e-2c3d-4e5f-8a9b-0c1d2e3f4a5b"

    private func payload(_ tabs: [SharedTab], name: String = "Lars’s iPad") -> SharedDevicePayload {
        .init(name: name, groups: [.init(id: "space-1", name: "Work", tabs: tabs)])
    }

    @Test func deviceRecordsRoundTripWithEncryptedPayloads() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let tabs = [SharedTab(id: "T1", url: "https://example.com/a?token=secret", title: "A", active: true)]
        let record = try SharedTabsCodec.deviceRecord(device: Self.pad, platform: "ios", modifiedAt: now, payload: payload(tabs))
        #expect(record.recordID.recordName == "device:\(Self.pad)")
        #expect(record.recordID.zoneID.zoneName == "SliccyTabs")
        #expect(record.recordType == "SliccyDevice")
        #expect(record["schemaVersion"] as? Int == 1)
        // Names, titles and addresses never travel in plain fields.
        #expect(record["payload"] == nil)
        #expect(record.encryptedValues["payload"] is Data)
        let json = try #require(record.encryptedValues["payload"] as? Data)
        #expect(String(decoding: json, as: UTF8.self) == #"{"groups":[{"id":"space-1","name":"Work","tabs":[{"active":true,"id":"T1","title":"A","url":"https://example.com/a?token=secret"}]}],"name":"Lars’s iPad"}"#)
        #expect(SharedTabsCodec.decode(record) == .device(.init(id: Self.pad, platform: "ios", modifiedAt: now, name: "Lars’s iPad", groups: payload(tabs).groups)))
    }

    @Test func recordsThisBuildCantReadAreSkipped() throws {
        let good = try SharedTabsCodec.deviceRecord(device: Self.pad, platform: "ios", modifiedAt: .now, payload: payload([]))
        let newer = good.copy() as! CKRecord
        newer["schemaVersion"] = 2 as NSNumber
        #expect(SharedTabsCodec.decode(newer) == nil)
        let renamed = CKRecord(recordType: "SliccyDevice", recordID: .init(recordName: "device:NOT-A-UUID", zoneID: SharedTabsCodec.zoneID))
        renamed["schemaVersion"] = 1 as NSNumber
        renamed["platform"] = "ios" as NSString
        renamed["modifiedAt"] = Date() as NSDate
        renamed.encryptedValues["payload"] = good.encryptedValues["payload"]
        #expect(SharedTabsCodec.decode(renamed) == nil)
        let elsewhere = CKRecord(recordType: "SliccyDevice", recordID: .init(recordName: good.recordID.recordName, zoneID: .init(zoneName: "CrestPrivate")))
        for key in good.allKeys() { elsewhere[key] = good[key] }
        elsewhere.encryptedValues["payload"] = good.encryptedValues["payload"]
        #expect(SharedTabsCodec.decode(elsewhere) == nil)
        let crest = CKRecord(recordType: "CrestTab", recordID: SharedTabsCodec.recordID("tab:\(Self.pad)"))
        #expect(SharedTabsCodec.decode(crest) == nil)
    }

    @Test func payloadsKeepOnlyOpenableAddressesWithinLimits() {
        let long = String(repeating: "é", count: 400)
        let tabs = [
            SharedTab(id: "ok", url: "https://example.com/", title: long, active: nil),
            SharedTab(id: "file", url: "file:///etc/passwd", title: "", active: nil),
            SharedTab(id: "js", url: "javascript:alert(1)", title: "", active: nil),
            SharedTab(id: "creds", url: "https://user:pw@example.com/", title: "", active: nil),
            SharedTab(id: "ok", url: "https://duplicate.example/", title: "", active: nil),
            SharedTab(id: "ctl", url: "https://example.com/\n", title: "", active: nil),
        ]
        let bounded = payload(tabs).bounded()
        #expect(bounded.groups[0].tabs.map(\.id) == ["ok"])
        #expect(bounded.groups[0].tabs[0].title.utf8.count <= SharedTabs.maxTitleBytes)
        let many = SharedDevicePayload(name: "Mac", groups: (0..<100).map { group in
            .init(id: "g\(group)", name: "G", tabs: (0..<20).map { SharedTab(id: "t\($0)", url: "https://e.test/\($0)", title: "", active: nil) })
        }).bounded()
        #expect(many.groups.count <= SharedTabs.maxGroups)
        #expect(many.groups.reduce(0) { $0 + $1.tabs.count } == SharedTabs.maxTabs)
    }

    @Test func requestsRoundTripAndRefuseOtherSchemes() throws {
        let request = SharedTabRequest(id: "5d1c9a1e-0000-4000-8000-000000000001", targetDevice: Self.mac, sourceDevice: Self.pad,
                                       createdAt: Date(timeIntervalSince1970: 1_800_000_000),
                                       payload: .init(url: "https://example.com/x", title: "X", group: nil, from: "iPad"))
        let record = try SharedTabsCodec.requestRecord(request)
        #expect(record.recordType == "SliccyTabRequest")
        #expect(record["targetDevice"] as? String == Self.mac)
        #expect(SharedTabsCodec.decode(record) == .request(request))
        var file = request
        file.payload.url = "file:///Users/lars/secret.txt"
        #expect(SharedTabsCodec.decode(try SharedTabsCodec.requestRecord(file)) == nil)
    }

    @Test func listedTabsResolveToTheBrowsersFullAddressesOrAreLeftOut() {
        let listed = [
            BrowserTab(id: "A", title: "Slack", url: "https://app.slack.com/client/E1?skip=…", isActive: true),
            BrowserTab(id: "B", title: "Docs", url: "https://docs.example/page"),
            BrowserTab(id: "C", title: "Origin only", url: "https://redacted.example/deep/path"),
            BrowserTab(id: "D", title: "Gone", url: "https://gone.example/"),
            BrowserTab(id: "E", title: "Blank", url: "about:blank"),
        ]
        let targets = [
            BrowserTabClient.Target(id: "A", type: "page", url: "https://app.slack.com/client/E1?skip=today"),
            BrowserTabClient.Target(id: "B", type: "page", url: "https://docs.example/page"),
            // A bridge that reports only the origin doesn't give the listed page's address.
            BrowserTabClient.Target(id: "C", type: "page", url: "https://redacted.example/"),
            BrowserTabClient.Target(id: "E", type: "page", url: "about:blank"),
            BrowserTabClient.Target(id: "F", type: "page", url: "https://not-listed.example/"),
        ]
        let shared = SharedTabResolver.resolve(listed, targets: targets)
        #expect(shared.map(\.id) == ["A", "B"])
        #expect(shared[0].url == "https://app.slack.com/client/E1?skip=today")
        #expect(shared[0].active == true && shared[1].active == nil)
        #expect(!SharedTabResolver.agrees(listed: "https://a.example/x", full: "https://b.example/x"))
        #expect(!SharedTabResolver.agrees(listed: "https://a.example/x", full: "https://a.example/x?q=1"))
    }

    @Test func devicesSeeEachOthersTabsButNotTheirOwn() async {
        let zone = InMemorySharedTabsZone()
        let mac = SharedTabsSync(transport: InMemorySharedTabs(zone: zone), deviceId: Self.mac, deviceName: "Mac")
        let pad = SharedTabsSync(transport: InMemorySharedTabs(zone: zone), deviceId: Self.pad, deviceName: "iPad")
        await mac.start()
        await pad.start()
        await mac.publish([.init(id: "instance", name: "seven", tabs: [.init(id: "T", url: "https://example.com/", title: "E", active: nil)])])
        #expect(mac.devices.isEmpty)
        #expect(pad.devices.map(\.name) == ["Mac"])
        #expect(pad.devices.first?.kind == .mac)
        #expect(pad.devices.first?.groups.first?.tabs.first?.url == "https://example.com/")
        await mac.publish(nil)
        #expect(pad.devices.isEmpty)
    }

    @Test func unchangedTabsAreWrittenOnlyOnceADay() async {
        var now = Date(timeIntervalSince1970: 1_800_000_000)
        let zone = InMemorySharedTabsZone()
        let transport = InMemorySharedTabs(zone: zone)
        let mac = SharedTabsSync(transport: transport, deviceId: Self.mac, deviceName: "Mac", clock: { now })
        let groups = [SharedTabGroup(id: "i", name: "seven", tabs: [])]
        await mac.publish(groups)
        let first = zone.records["device:\(Self.mac)"]?["modifiedAt"] as? Date
        now += 60
        await mac.publish(groups)
        #expect(zone.records["device:\(Self.mac)"]?["modifiedAt"] as? Date == first)
        now += SharedTabsSync.heartbeat
        await mac.publish(groups)
        #expect(zone.records["device:\(Self.mac)"]?["modifiedAt"] as? Date == now)
    }

    @Test func staleAndFutureDatedDevicesAreHidden() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let mac = SharedTabsSync(transport: InMemorySharedTabs(), deviceId: Self.mac, deviceName: "Mac", clock: { now })
        func device(_ id: String, _ offset: TimeInterval) -> SharedDevice {
            .init(id: id, platform: "ios", modifiedAt: now + offset, name: id, groups: [])
        }
        mac.apply(.received(devices: [
            device("00000000-0000-4000-8000-000000000001", -60),
            device("00000000-0000-4000-8000-000000000002", -SharedTabs.deviceTTL - 1),
            device("00000000-0000-4000-8000-000000000003", SharedTabs.clockSkew + 60),
            device("00000000-0000-4000-8000-000000000004", -3600),
        ], requests: []))
        #expect(mac.devices.map(\.id) == ["00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000004"])
        mac.apply(.reset)
        #expect(mac.devices.isEmpty)
    }

    private func device(_ number: Int, _ platform: String, _ name: String, _ modifiedAt: Date) -> SharedDevice {
        .init(id: "00000000-0000-4000-8000-00000000000\(number)", platform: platform, modifiedAt: modifiedAt, name: name, groups: [])
    }

    private func labels(_ sync: SharedTabsSync) -> [String] { sync.devices.map(sync.devices.label(for:)) }

    @Test func sliccyBrowserForMacDecodesWithTheMacIcon() throws {
        let record = try SharedTabsCodec.deviceRecord(device: Self.pad, platform: "mac-browser", modifiedAt: .now, payload: payload([], name: "Studio"))
        guard case .device(let browser) = SharedTabsCodec.decode(record) else { Issue.record("the record was refused"); return }
        #expect(browser.kind?.symbol == "laptopcomputer")
        #expect(browser.appName == "Sliccy Browser")
        #expect(device(1, "mac", "Studio", .now).appName == "Sliccy")
        #expect(device(1, "toaster", "Studio", .now).kind == nil)
    }

    @Test func aMacWithBothAppsListsSliccyRightBelowItsBrowser() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let sync = SharedTabsSync(transport: InMemorySharedTabs(), deviceId: Self.mac, deviceName: "Mac", clock: { now })
        sync.apply(.received(devices: [
            device(1, "mac", "Studio", now - 10),
            device(2, "ios", "iPad", now - 20),
            device(3, "mac-browser", "Studio", now - 30),
            device(4, "mac", "Laptop", now - 40),
            device(5, "ios", "Studio", now - 50),
        ], requests: []))
        #expect(labels(sync) == ["iPad", "Studio", "SLICC on Studio", "Laptop", "Studio"])
        #expect(sync.devices.map(\.name) == ["iPad", "Studio", "Studio", "Laptop", "Studio"])
        #expect(sync.devices.map(\.platform) == ["ios", "mac-browser", "mac", "mac", "ios"])
    }

    @Test func macsSharingOneNameAreEachListedOnceBelowABrowser() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let sync = SharedTabsSync(transport: InMemorySharedTabs(), deviceId: Self.mac, deviceName: "Mac", clock: { now })
        sync.apply(.received(devices: [
            device(1, "mac", "Studio", now - 10),
            device(2, "mac-browser", "Studio", now - 20),
            device(3, "mac", "Studio", now - 30),
            device(4, "mac-browser", "Studio", now - 40),
            device(5, "mac", "Studio", now - 50),
        ], requests: []))
        #expect(sync.devices.map(\.id.last) == ["2", "1", "4", "3", "5"])
    }

    @Test func aMacWithOnlySliccyKeepsItsPlainName() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let sync = SharedTabsSync(transport: InMemorySharedTabs(), deviceId: Self.mac, deviceName: "Mac", clock: { now })
        sync.apply(.received(devices: [device(1, "mac", "Studio", now), device(2, "mac-browser", "Laptop", now - 10)], requests: []))
        #expect(labels(sync) == ["Studio", "Laptop"])
    }

    @Test func sliccyGetsItsPlainNameBackWhenTheBrowserAgesOut() {
        var now = Date(timeIntervalSince1970: 1_800_000_000)
        let sync = SharedTabsSync(transport: InMemorySharedTabs(), deviceId: Self.mac, deviceName: "Mac", clock: { now })
        sync.apply(.received(devices: [device(1, "mac", "Studio", now), device(2, "mac-browser", "Studio", now)], requests: []))
        #expect(labels(sync) == ["Studio", "SLICC on Studio"])
        now += SharedTabs.deviceTTL + 1
        sync.apply(.received(devices: [device(1, "mac", "Studio", now)], requests: []))
        #expect(labels(sync) == ["Studio"])
        #expect(sync.devices.map(\.platform) == ["mac"])
    }

    @Test func devicesWithoutANameAreNotPaired() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let sync = SharedTabsSync(transport: InMemorySharedTabs(), deviceId: Self.mac, deviceName: "Mac", clock: { now })
        sync.apply(.received(devices: [device(1, "mac", "", now), device(2, "mac-browser", "", now - 10)], requests: []))
        #expect(labels(sync) == ["Unnamed device", "Unnamed device"])
        #expect(sync.devices.map(\.platform) == ["mac", "mac-browser"])
    }

    @Test(.timeLimit(.minutes(1))) func aFailedSendNamesTheDeviceAsTheMenuDoes() async {
        let sync = SharedTabsSync(transport: InMemorySharedTabs(), deviceId: Self.mac, deviceName: "Mac")
        sync.apply(.received(devices: [device(1, "mac", "Studio", .now), device(2, "mac-browser", "Studio", .now)], requests: []))
        let store = WorkspaceStore(defaults: nil, sharedTabs: sync)
        var session = Session(name: "seven", device: "This Mac", kind: .browser, profile: "Default", connection: .connected, access: .init(browser: "chrome"))
        session.usesLiveRuntime = true
        session.localBrowserProfile = "Default"
        store.sessions = [session]
        store.localBrowserEndpoints[session.id] = "http://127.0.0.1:1"
        store.browserTabs[session.id] = .init(tabs: [BrowserTab(id: "T", title: "Blank", url: "about:blank")], loaded: true)
        store.browserTargets = { _ in [] }
        store.sendTab("T", in: session.id, to: device(1, "mac", "Studio", .now).id)
        while store.errorMessage == nil { await Task.yield() }
        #expect(store.errorMessage?.hasSuffix("sent to SLICC on Studio.") == true)
    }

    @Test func aSentTabOpensOnceOnItsDeviceAndThenGoes() async throws {
        let zone = InMemorySharedTabsZone()
        let mac = SharedTabsSync(transport: InMemorySharedTabs(zone: zone), deviceId: Self.mac, deviceName: "Mac")
        let pad = SharedTabsSync(transport: InMemorySharedTabs(zone: zone), deviceId: Self.pad, deviceName: "iPad")
        var opened: [SharedTabRequest] = []
        mac.onRequest = { request in opened.append(request); return true }
        await mac.start()
        await pad.start()
        #expect(await pad.send(url: "https://example.com/read", title: "Read", to: Self.mac, group: "instance"))
        #expect(await !pad.send(url: "file:///etc/hosts", title: "", to: Self.mac))
        #expect(await !pad.send(url: "https://example.com/", title: "", to: Self.pad))
        #expect(opened.map(\.payload.url) == ["https://example.com/read"])
        #expect(opened.first?.payload.group == "instance")
        #expect(opened.first?.payload.from == "iPad")
        for _ in 0..<10 where !zone.records.isEmpty { await Task.yield() }
        #expect(zone.records.keys.allSatisfy { !$0.hasPrefix("request:") })
        // Delivered again by a fetch, it isn't opened twice.
        await mac.refresh()
        #expect(opened.count == 1)
    }

    @Test func requestsNobodyTookExpireUnopened() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let zone = InMemorySharedTabsZone()
        let transport = InMemorySharedTabs(zone: zone)
        let mac = SharedTabsSync(transport: transport, deviceId: Self.mac, deviceName: "Mac", clock: { now })
        var opened = 0
        mac.onRequest = { _ in opened += 1; return true }
        let old = SharedTabRequest(id: "5d1c9a1e-0000-4000-8000-000000000002", targetDevice: Self.mac, sourceDevice: Self.pad,
                                   createdAt: now - SharedTabs.requestTTL - 1, payload: .init(url: "https://example.com/", title: "", group: nil, from: "iPad"))
        transport.save(try SharedTabsCodec.requestRecord(old))
        await mac.start()
        for _ in 0..<10 where !zone.records.isEmpty { await Task.yield() }
        #expect(opened == 0)
        #expect(zone.records.isEmpty)
    }

    @Test func storeSharesNothingWithSharingOffOrInPreview() async {
        let zone = InMemorySharedTabsZone()
        let defaults = UserDefaults(suiteName: "SharedTabsTests-\(UUID())")!
        let sync = SharedTabsSync(transport: InMemorySharedTabs(zone: zone), deviceId: Self.mac, deviceName: "Mac")
        let store = WorkspaceStore(defaults: defaults, sharedTabs: sync)
        #expect(store.shareTabs)
        await sync.start()
        await store.publishSharedTabs()
        #expect(zone.records["device:\(Self.mac)"] != nil)
        store.shareTabs = false
        #expect(defaults.bool(forKey: WorkspaceStore.shareTabsKey) == false)
        await store.publishSharedTabs()
        #expect(zone.records.isEmpty)
        #expect(WorkspaceStore(preview: true, defaults: nil, sharedTabs: sync).sharedTabs == nil)
    }

    @Test func onlyWebLinksFromOtherDevicesOpen() {
        let store = WorkspaceStore(defaults: nil)
        store.openSharedTab("file:///etc/passwd")
        #expect(store.errorMessage?.contains("HTTP") == true)
    }

    @Test func deviceSelectionTagsRoundTrip() {
        #expect(SharedDeviceView.device(SharedDeviceView.tag(Self.pad)) == Self.pad)
        #expect(SharedDeviceView.device("device:nope") == nil)
        #expect(SharedDeviceView.device(Destination.browsers.rawValue) == nil)
    }

    private func settle(_ zone: InMemorySharedTabsZone, until done: () -> Bool) async {
        for _ in 0..<50 where !done() { await Task.yield() }
    }

    @Test func aTabThatDidntOpenStaysInICloudAndOpensOnRetry() async throws {
        let zone = InMemorySharedTabsZone()
        let mac = SharedTabsSync(transport: InMemorySharedTabs(zone: zone), deviceId: Self.mac, deviceName: "Mac")
        let pad = SharedTabsSync(transport: InMemorySharedTabs(zone: zone), deviceId: Self.pad, deviceName: "iPad")
        var opens = false
        var attempts = 0
        mac.onRequest = { _ in attempts += 1; return opens }
        await mac.start()
        #expect(await pad.send(url: "https://example.com/later", title: "Later", to: Self.mac))
        await settle(zone) { attempts == 1 }
        for _ in 0..<10 { await Task.yield() }
        #expect(attempts == 1)
        // A failed open doesn't acknowledge delivery: the request stays for a retry.
        #expect(zone.records.keys.contains { $0.hasPrefix("request:") })
        opens = true
        mac.retryPending()
        await settle(zone) { !zone.records.keys.contains { $0.hasPrefix("request:") } }
        #expect(attempts == 2)
        #expect(!zone.records.keys.contains { $0.hasPrefix("request:") })
        // Once opened, it isn't offered again.
        mac.retryPending()
        await mac.refresh()
        for _ in 0..<10 { await Task.yield() }
        #expect(attempts == 2)
    }

    @Test func aTabSentWithoutAReadyBrowserIsntAcknowledgedAndIsReportedOnce() async {
        let store = WorkspaceStore(defaults: nil)
        let request = SharedTabRequest(id: "5d1c9a1e-0000-4000-8000-000000000003", targetDevice: Self.mac, sourceDevice: Self.pad,
                                       createdAt: .now, payload: .init(url: "https://example.com/", title: "", group: nil, from: "iPad"))
        #expect(await store.receive(request) == false)
        #expect(store.errorMessage?.contains("iPad") == true)
        #expect(store.showNewSession == false, "a tab sent here never starts a browser")
        store.errorMessage = nil
        #expect(await store.receive(request) == false)
        #expect(store.errorMessage == nil)
    }

    @Test func queryOnlyNavigationIsPublishedThoughTheListingIsUnchanged() async throws {
        let zone = InMemorySharedTabsZone()
        let sync = SharedTabsSync(transport: InMemorySharedTabs(zone: zone), deviceId: Self.mac, deviceName: "Mac")
        let store = WorkspaceStore(defaults: nil, sharedTabs: sync)
        var session = Session(name: "seven", device: "This Mac", kind: .browser, profile: "Default", connection: .connected, access: .init(browser: "chrome"))
        session.usesLiveRuntime = true
        session.localBrowserProfile = "Default"
        store.sessions = [session]
        store.localBrowserEndpoints[session.id] = "http://127.0.0.1:9222"
        store.browserTabs[session.id] = .init(tabs: [BrowserTab(id: "T", title: "Search", url: "https://example.com/search?q=…")], loaded: true)
        var query = "one"
        store.browserTargets = { _ in [BrowserTabClient.Target(id: "T", type: "page", url: "https://example.com/search?q=\(query)")] }
        func published() throws -> String? {
            guard let data = zone.records["device:\(Self.mac)"]?.encryptedValues["payload"] as? Data else { return nil }
            return try JSONDecoder().decode(SharedDevicePayload.self, from: data).groups.first?.tabs.first?.url
        }
        await store.publishSharedTabs()
        #expect(try published() == "https://example.com/search?q=one")
        query = "two"
        await store.publishSharedTabs()
        #expect(try published() == "https://example.com/search?q=two")
    }

    @Test func theMacsNameIsLookedUpWhenSharingStarts() async {
        let zone = InMemorySharedTabsZone()
        let mac = SharedTabsSync(transport: InMemorySharedTabs(zone: zone), deviceId: Self.mac, deviceName: "Mac",
                                 resolveName: { "Lars’s MacBook Pro" })
        #expect(mac.deviceName == "Mac")
        await mac.start()
        #expect(mac.deviceName == "Lars’s MacBook Pro")
    }

    @Test func payloadsStayWithinWhatEveryReaderTakes() throws {
        // 200 tabs with 6,000-character queries meet every per-field limit but
        // would serialize past the 1 MiB readers accept.
        let query = String(repeating: "q", count: 6_000)
        let tabs = (0..<200).map { SharedTab(id: "t\($0)", url: "https://example.com/\($0)?q=\(query)", title: "Tab \($0)", active: nil) }
        let bounded = SharedDevicePayload(name: "Mac", groups: [.init(id: "g", name: "seven", tabs: tabs)]).bounded()
        let data = try JSONEncoder.sharedTabs.encode(bounded)
        #expect(data.count <= SharedTabs.maxPayloadBytes)
        #expect(bounded.groups[0].tabs.count > 50 && bounded.groups[0].tabs.count < 200)
        #expect(bounded.groups[0].tabs.map(\.id) == tabs.prefix(bounded.groups[0].tabs.count).map(\.id), "the first tabs are kept")
        let record = try SharedTabsCodec.deviceRecord(device: Self.mac, platform: "mac", modifiedAt: .now, payload: bounded)
        guard case .device(let device) = SharedTabsCodec.decode(record) else { Issue.record("its own reader refused it"); return }
        #expect(device.tabCount == bounded.groups[0].tabs.count)
    }

    @Test func sharingTurnedOffBeforeSyncStartsStillDeletesTheRecord() async {
        let transport = CloudKitSharedTabs(container: "iCloud.ai.sliccy.test")
        await transport.publish(device: Self.mac, platform: "mac", modifiedAt: .now, payload: nil)
        #expect(await transport.queued.deletions == ["device:\(Self.mac)"])
        await transport.publish(device: Self.mac, platform: "mac", modifiedAt: .now, payload: .init(name: "Mac", groups: []))
        #expect(await transport.queued.deletions.isEmpty)
        #expect(await transport.queued.saves == ["device:\(Self.mac)"])
    }

    @Test func aSavedRequestIsNeverSentAgain() async throws {
        let transport = CloudKitSharedTabs(container: "iCloud.ai.sliccy.test")
        let request = SharedTabRequest(id: "5d1c9a1e-0000-4000-8000-000000000004", targetDevice: Self.pad, sourceDevice: Self.mac,
                                       createdAt: .now, payload: .init(url: "https://example.com/", title: "", group: nil, from: "Mac"))
        await transport.send(request)
        await transport.publish(device: Self.mac, platform: "mac", modifiedAt: .now, payload: .init(name: "Mac", groups: []))
        #expect(await transport.queued.saves == ["request:\(request.id)", "device:\(Self.mac)"])
        await transport.recordSaved(try SharedTabsCodec.requestRecord(request))
        // Rebuilding the zone after an account change or its deletion re-saves this alone.
        #expect(await transport.queued.saves == ["device:\(Self.mac)"])
    }
}
