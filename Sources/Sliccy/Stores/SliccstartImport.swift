import Foundation

extension WorkspaceStore {
    /// Set once Sliccstart's settings were read, whatever they held, so they're imported once.
    static let sliccstartImportKey = "sliccy.sliccstart.imported"
    /// Set once the default-browser offer after a handoff was answered or wasn't needed.
    static let defaultBrowserOfferKey = "sliccy.sliccstart.default-browser-offered"

    /// Sliccstart opened Sliccy (`--from-sliccstart`). Starts or links the local session in
    /// SLICC six's Chrome profile (`--profile six`), where the CLI opens `/7/` and seven moves
    /// six's profile in place. A session for that profile is reused, so a relaunch with the
    /// argument never adds a second one, and a linked session is left as it is.
    ///
    /// The first handoff also imports Sliccstart's mount table into the session's folders.
    /// Sliccstart's preferences are only read.
    @discardableResult
    func handOffFromSliccstart(settings: () -> SliccstartSettings = { SliccstartSettings(reading: SliccstartPreferences()) }) -> UUID? {
        guard !isDemo, !handedOff else { return nil }
        handedOff = true
        let profile = LocalBrowserChoice.chrome.defaultProfile
        let id: UUID
        if let existing = sessions.first(where: { $0.isLive && $0.localBrowserProfile == profile }) {
            id = existing.id
        } else {
            let session = Self.localSession(name: sessionName(for: ""), browser: .chrome, profile: profile)
            sessions.append(session)
            id = session.id
        }
        var addedFolders = false
        if defaults?.bool(forKey: Self.sliccstartImportKey) != true {
            let imported = settings()
            let before = session(id)?.localAccess?.folders ?? []
            let after = imported.folderGrants(adding: before)
            if after.count > before.count {
                update(id) {
                    var access = $0.localAccess ?? .init()
                    access.folders = after
                    $0.localAccess = access
                }
                addedFolders = true
                let count = after.count - before.count
                notice("Imported \(count) shared \(count == 1 ? "folder" : "folders") from Sliccstart.", id: id)
            }
            defaults?.set(true, forKey: Self.sliccstartImportKey)
        }
        if defaults?.bool(forKey: Self.defaultBrowserOfferKey) != true { offersDefaultBrowser = true }
        requestedSelection = id
        save()
        // A linked session takes new folders by relinking, as an access change does.
        if addedFolders && session(id)?.connection == .connected {
            restartLocalConnection(id, offerCredentials: credentialOffers.contains(id))
        } else {
            reconnect(id)
        }
        return id
    }

    /// Ends the default-browser offer for good: answered, or Sliccy already holds the role.
    func finishDefaultBrowserOffer() {
        offersDefaultBrowser = false
        defaults?.set(true, forKey: Self.defaultBrowserOfferKey)
    }

    static func localSession(name: String, browser: LocalBrowserChoice, profile: String) -> Session {
        Session(name: name, device: "This Mac", kind: .browser,
                profile: profile == browser.defaultProfile ? "SLICC \(browser.name) profile" : profile, connection: .disconnected,
                access: .init(browser: nil, network: false), usesLiveRuntime: true,
                localBrowserProfile: profile, localBrowser: browser, localAccess: .init())
    }
}

extension WorkspaceStore {
    /// Folders change while the session is linked (it reconnects) or disconnected (saved for
    /// the next link), never while a link is starting.
    func canEditLocalFolders(_ id: UUID) -> Bool {
        guard let session = session(id), session.isLive, session.localBrowserProfile != nil,
              !reconfiguring.contains(id) else { return false }
        return session.connection == .connected || session.connection == .disconnected
    }

    func setLocalFolder(_ folderID: UUID, enabled: Bool? = nil, readOnly: Bool? = nil, for id: UUID) {
        changeLocalFolders(id) { folders in
            guard let index = folders.firstIndex(where: { $0.id == folderID }) else { return }
            if let enabled { folders[index].enabled = enabled }
            if let readOnly { folders[index].readOnly = readOnly }
        }
    }

    /// A new folder is read only until changes are allowed.
    func addLocalFolder(_ url: URL, for id: UUID) {
        let path = url.standardizedFileURL.path
        changeLocalFolders(id) { folders in
            if let index = folders.firstIndex(where: { $0.path == path }) {
                folders[index].enabled = true
                return
            }
            let name = FolderGrant.uniqueName(FolderGrant.mountName(url.lastPathComponent), among: folders)
            folders.append(.init(name: name, path: path))
        }
    }

    private func changeLocalFolders(_ id: UUID, _ change: (inout [FolderGrant]) -> Void) {
        guard canEditLocalFolders(id), let before = session(id)?.localAccess else { return }
        var access = before
        var folders = access.folders ?? []
        change(&folders)
        access.folders = folders
        guard access != before else { return }
        update(id) { $0.localAccess = access }
        save()
        if session(id)?.connection == .connected {
            restartLocalConnection(id, offerCredentials: credentialOffers.contains(id))
        }
    }
}
