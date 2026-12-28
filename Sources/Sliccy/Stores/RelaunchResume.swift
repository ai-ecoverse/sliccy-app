import Darwin
import Foundation

/// The links Sliccy had open when it last stopped, so the next launch links them again.
///
/// A quit, a crash, a manual app swap and Sparkle's relaunch all end the same way: the
/// CLI children exit or are orphaned, and the SLICC browsers stay open (local links
/// run with `--keep-browsers`; follow never owns a browser). The record is rewritten on
/// every save while Sliccy runs, and once more by `shutdown` before it detaches the
/// links, so a crash leaves the last known state. It lists a session only while it is
/// linked, linking or reconnecting: Disconnect, switching browser access off, or a link
/// that ended on its own removes it, so nothing the person stopped comes back.
///
/// It holds session IDs and the identities of their CLI processes, never a join URL:
/// remote sessions reconnect with the join URL saved in the keychain (`SavedJoins`).
/// Credential offering stays memory-only and is not resumed; only an in-app update
/// carries it across (`UpdateResume`).
struct RelaunchLinks: Codable, Equatable, Sendable {
    struct Link: Codable, Equatable, Sendable {
        var id: UUID
        var local: Bool
        /// The session's own CLI children when the record was written.
        var processes: [CLIProcessIdentity] = []
    }

    var v = 1
    var written: Date
    var links: [Link]

    static let key = "sliccy.relaunch.links"
    /// How long processes from the previous launch get to exit on their own before an
    /// orphan is asked to detach (`SIGTERM`, which keeps its browser open).
    static let graceWait: Duration = .seconds(2)
    static let detachWait: Duration = .seconds(8)
}

/// A process identified by PID and start time, so a reused PID never matches.
struct CLIProcessIdentity: Codable, Equatable, Sendable {
    var pid: Int32
    /// Start time in microseconds since 1970.
    var started: UInt64

    struct Facts: Equatable, Sendable {
        var started: UInt64
        var parent: Int32
        var uid: uid_t
    }

    nonisolated static func facts(_ pid: Int32) -> Facts? {
        guard pid > 0 else { return nil }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return Facts(started: UInt64(info.pbi_start_tvsec) * 1_000_000 + UInt64(info.pbi_start_tvusec),
                     parent: Int32(bitPattern: info.pbi_ppid), uid: info.pbi_uid)
    }

    nonisolated static func current(_ pid: Int32) -> Self? {
        facts(pid).map { Self(pid: pid, started: $0.started) }
    }
}

/// How the relaunch looks at the processes and browsers the previous launch left behind.
/// Tests stand in for the system.
struct RelaunchSystem: Sendable {
    var facts: @Sendable (Int32) -> CLIProcessIdentity.Facts? = CLIProcessIdentity.facts
    var signal: @Sendable (Int32, Int32) -> Int32 = { kill($0, $1) }
    var uid: uid_t = getuid()

    func isRunning(_ process: CLIProcessIdentity) -> Bool { facts(process.pid)?.started == process.started }
    /// The previous launch's process, now orphaned (its parent exited) and owned by this user.
    func isOrphan(_ process: CLIProcessIdentity) -> Bool {
        guard let facts = facts(process.pid) else { return false }
        return facts.started == process.started && facts.parent == 1 && facts.uid == uid
    }
}

extension WorkspaceStore {
    /// Sessions that count as linked for the record: linked, linking or reconnecting,
    /// including an access change or resume that is waiting for an old process.
    var linksToRecord: [RelaunchLinks.Link] {
        sessions.filter { $0.isLive && ($0.connection != .disconnected || reconfiguring.contains($0.id)) }
            .map { RelaunchLinks.Link(id: $0.id, local: $0.localBrowserProfile != nil, processes: cliProcesses($0.id)) }
    }

    /// Every CLI child this launch runs for a session, and ones a resume still waits for.
    func cliProcesses(_ id: UUID) -> [CLIProcessIdentity] {
        let pids = [liveProcesses[id], inventoryProcesses[id], approvalProcesses[id],
                     watchProcesses[id], tabBridges[id]].compactMap { $0?.runningPID }
        let owned = (pids + [browserLeaseLinks[id]?.runningPID].compactMap { $0 } +
                     (retiringProcesses[id] ?? []).compactMap(\.runningPID)).compactMap(CLIProcessIdentity.current)
        return owned + (inheritedProcesses[id] ?? [])
    }

    /// Writes the record of live links. Called by `save`; `shutdown` writes it once more
    /// before it detaches the links, then leaves it alone.
    func recordLinks(now: Date = Date()) {
        guard !isDemo, !stopping, let defaults else { return }
        let links = linksToRecord
        guard !links.isEmpty, let data = try? JSONEncoder().encode(RelaunchLinks(written: now, links: links)) else {
            defaults.removeObject(forKey: RelaunchLinks.key)
            return
        }
        defaults.set(data, forKey: RelaunchLinks.key)
    }

    static func loadRelaunchLinks(_ defaults: UserDefaults?) -> RelaunchLinks? {
        guard let data = defaults?.data(forKey: RelaunchLinks.key),
              let record = try? JSONDecoder().decode(RelaunchLinks.self, from: data), record.v == 1 else { return nil }
        return record
    }

    /// Links again the sessions that were live when Sliccy last stopped, read once at launch.
    ///
    /// Sessions an update relaunch already resumes are skipped. The others show as connecting
    /// while the previous launch's CLI processes exit; an orphan that is still linked after
    /// `graceWait` is asked to detach. A local session links again only when its browser is
    /// still open with its profile, so a relaunch never opens a browser the person closed;
    /// a remote one only with its saved join URL. Anything that can't link stays disconnected
    /// in a visible "Couldn't reconnect" state with the reason; nothing asks the person.
    @discardableResult
    func resumeAfterRelaunch(graceWait: Duration = RelaunchLinks.graceWait,
                             detachWait: Duration = RelaunchLinks.detachWait) -> Task<Void, Never>? {
        guard !isDemo, let record = pendingRelaunch else { return nil }
        pendingRelaunch = nil
        var resumed: [RelaunchLinks.Link] = []
        for link in record.links {
            guard let session = session(link.id), session.isLive, session.connection == .disconnected,
                  !reconfiguring.contains(link.id), link.local == (session.localBrowserProfile != nil) else { continue }
            // Without a saved join URL nothing can link again, but a CLI the previous launch
            // left running is still detached first (the task below), then reported.
            guard link.local || joinCredentials[link.id] != nil || !link.processes.isEmpty else {
                couldNotReconnect(link.id, "this join URL wasn't saved. Connect to enter it again.")
                continue
            }
            resumed.append(link)
        }
        guard !resumed.isEmpty else { save(); return nil }
        for link in resumed {
            reconfiguring.insert(link.id)
            inheritedProcesses[link.id] = link.processes
            relaunchFailed.remove(link.id)
            update(link.id) {
                $0.connection = .connecting
                $0.connectionMessage = link.local ? "Reconnecting after Sliccy restarted… Your browser stays open."
                                                  : "Reconnecting after Sliccy restarted…"
            }
        }
        save()
        let system = relaunchSystem
        let executable = cliExecutable
        var tasks: [Task<Void, Never>] = []
        for link in resumed {
            let task = Task { [weak self] in
                await Self.waitForExit(link.processes, system: system, for: graceWait)
                // Deliberately also after Disconnect cancelled the wait: the orphan has no
                // reader, and detaching it is what Disconnect asks for. The browser stays open.
                // A crash leaves its CLIs running with no one reading them. Only an orphan with
                // the same PID and start time is ours; SIGTERM detaches it and keeps its browser open.
                for process in link.processes where system.isOrphan(process) { _ = system.signal(process.pid, SIGTERM) }
                await Self.waitForExit(link.processes, system: system, for: detachWait)
                var open: [CLIBrowserEndpoint]?
                var capabilities: CLICapabilities?
                if link.local, !Task.isCancelled, let self {
                    capabilities = try? await CLIClient.capabilities(at: executable)
                    open = await self.listBrowsers(executable, capabilities)
                }
                // Disconnect cancels this task and clears `reconfiguring`.
                guard let self, !Task.isCancelled, self.reconfiguring.contains(link.id) else { return }
                self.configurationTasks[link.id] = nil
                self.reconfiguring.remove(link.id)
                guard !link.processes.contains(where: system.isRunning) else {
                    // Kept, so a later Connect still waits for it instead of overlapping it.
                    self.couldNotReconnect(link.id, "the previous CLI has not exited. Quit that process, then connect.")
                    return
                }
                self.inheritedProcesses[link.id] = nil
                // When the CLI can't list browsers, link anyway: it reuses an open one.
                if let profile = self.session(link.id)?.localBrowserProfile, let open,
                   !open.contains(where: { $0.hosts(profile: profile) }) {
                    let name = self.session(link.id)?.localBrowserChoice.name ?? "The browser"
                    self.couldNotReconnect(link.id, "\(name) isn't open with this profile any more. Connect opens it again.")
                    return
                }
                guard link.local || self.joinCredentials[link.id] != nil else {
                    self.couldNotReconnect(link.id, "this join URL wasn't saved. Connect to enter it again.")
                    return
                }
                self.update(link.id) { $0.connection = .disconnected; $0.connectionMessage = nil }
                self.relaunching.insert(link.id)
                self.reconnect(link.id, capabilities: self.cliExecutable == executable ? capabilities : nil)
            }
            configurationTasks[link.id] = task
            tasks.append(task)
        }
        return Task { for task in tasks { await task.value } }
    }

    /// Shows a session that was live before the relaunch as not linked again, with why.
    func couldNotReconnect(_ id: UUID, _ reason: String) {
        relaunching.remove(id)
        relaunchFailed.insert(id)
        let message = "Couldn't reconnect after Sliccy restarted: " + reason
        update(id) { $0.connection = .disconnected; $0.connectionMessage = message }
        notice(message, id: id)
        save()
    }

    /// A link the relaunch started reached SLICC, or ended before it did.
    func finishRelaunch(_ id: UUID, linked: Bool, reason: String? = nil) {
        guard relaunching.remove(id) != nil else { return }
        if linked { notice("Reconnected after Sliccy restarted.", id: id); return }
        relaunchFailed.insert(id)
        let message = "Couldn't reconnect after Sliccy restarted" + (reason.map { ": " + $0 } ?? ". Connect to try again.")
        update(id) { $0.connectionMessage = message }
    }

    nonisolated static func waitForExit(_ processes: [CLIProcessIdentity], system: RelaunchSystem, for wait: Duration) async {
        let deadline = ContinuousClock.now.advanced(by: wait)
        while processes.contains(where: system.isRunning), ContinuousClock.now < deadline {
            do { try await Task.sleep(for: .milliseconds(50)) } catch { return }
        }
    }
}

extension ConnectionState {
    static let couldNotReconnect = "Couldn't reconnect"
}

extension WorkspaceStore {
    /// A live session's connection state for its sidebar row.
    func statusTitle(_ session: Session) -> String {
        session.connection == .disconnected && relaunchFailed.contains(session.id)
            ? ConnectionState.couldNotReconnect : session.connection.title
    }
}
