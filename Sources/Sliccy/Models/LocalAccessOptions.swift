import Foundation

/// Requested settings, distinct from the live capability report. A relaunch reuses them (`RelaunchLinks`).
struct LocalAccessOptions: Codable, Equatable, Sendable {
    var network = true
    var shell = false
    var sftp = false
    /// Mac folders offered to seven with `--mount`. Optional, so older saved sessions decode.
    var folders: [FolderGrant]?

    /// The folders a launch offers: switched on, and an existing folder at launch.
    func offeredFolders(isFolder: (String) -> Bool = Self.isFolder) -> [FolderGrant] {
        (folders ?? []).filter { $0.isEnabled && isFolder($0.path) }
    }
    static func isFolder(_ path: String) -> Bool {
        var directory: ObjCBool = false
        return FileManager.default.fileExists(atPath: path, isDirectory: &directory) && directory.boolValue
    }

    // The CLI uses longest-prefix policy matching. Override its more-specific local
    // allow rules as well as the two default routes; /0 alone does NOT block LAN access.
    static let blockedNetworks = ["0.0.0.0/0", "::/0", "127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
    static let localPolicy = "every public address, this machine, and the local network"
    static let blockedPolicy = localPolicy + "; also denies " + blockedNetworks.joined(separator: ", ")

    /// The default flow's `linked` event has no `resources`. Its `fs` cap says only that the
    /// link offers some folder, not which, so `offered` must already leave out the folders the
    /// CLI said on stderr that it skipped (`skippedFolder(in:offered:)`).
    /// The folder a CLI status line says it skipped, `--mount <spec>: <reason>, skipping`,
    /// with the reason. Lines are matched on the exact spec the app passed.
    static func skippedFolder(in line: String, offered: [FolderGrant]) -> (path: String, reason: String)? {
        guard line.hasSuffix(", skipping") else { return nil }
        for folder in offered {
            let prefix = "--mount \(folder.mountSpec): "
            guard line.hasPrefix(prefix) else { continue }
            return (folder.path, String(line.dropFirst(prefix.count).dropLast(", skipping".count)))
        }
        return nil
    }

    func resources(from event: CLIEvent, browser: CLIResources.Browser?, offered: [FolderGrant] = []) -> CLIResources? {
        guard event.kind == "linked", let caps = event.caps, let policy = event.policy else { return nil }
        // Only report a policy state understood by this adapter. Never show a requested
        // reduction as effective just because we passed a command-line flag.
        guard policy == Self.localPolicy || policy == Self.blockedPolicy else { return nil }
        return .init(jerk: .init(offered: caps.contains("jerk"), seal: caps.contains("jerk-seal")),
                     browsers: caps.contains("cdp") ? browser.map { [$0] } ?? [] : [],
                     mounts: caps.contains("fs") ? offered.map { .init(name: FolderGrant.mountName($0.name), path: $0.path, readOnly: $0.readOnly) } : [],
                     rejectedMounts: [],
                     network: .init(exit: caps.contains("net") && policy == Self.localPolicy, policy: policy),
                     compute: .init(ssh: caps.contains("ssh"), sftp: caps.contains("ssh") && shell && sftp))
    }
}
