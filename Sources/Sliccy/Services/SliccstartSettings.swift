import CoreFoundation
import Foundation

/// Sliccstart (SLICC six's launcher) opens Sliccy with this argument, through
/// `NSWorkspace.OpenConfiguration.arguments`. macOS passes it only to a newly started
/// Sliccy, so an instance that is already running never sees it.
enum SliccstartHandoff {
    static let argument = "--from-sliccstart"
    static func requested(_ arguments: [String] = ProcessInfo.processInfo.arguments) -> Bool {
        arguments.dropFirst().contains(argument)
    }
}

/// Read-only access to another app's preferences domain.
protocol PreferencesReading {
    func value(forKey key: String) -> Any?
}

/// Reads Sliccstart's defaults with `CFPreferencesCopyAppValue`, which can't write.
/// Sliccy never changes Sliccstart's domain.
struct SliccstartPreferences: PreferencesReading {
    static let domain = "com.slicc.sliccstart"
    func value(forKey key: String) -> Any? {
        CFPreferencesCopyAppValue(key as CFString, Self.domain as CFString)
    }
}

/// The settings Sliccy takes over from Sliccstart, once, on the first handoff.
/// Key names and parsing follow slicc's `MountTablePreference` and `StartupPreference`.
struct SliccstartSettings: Equatable {
    /// Sliccstart's mount table: one `<os-path>:<slicc-path>` per line, such as
    /// `~/Projects/foo:/mnt/foo`, which six mounted at boot, read and write.
    static let mountTableKey = "autoMountTable"
    /// Whether Sliccstart starts a browser session when it opens.
    static let startupKey = "launchBrowserAtStartup"
    /// The older form of `startupKey`: a non-empty app path meant on.
    static let legacyStartupKey = "autoLaunchAppId"

    struct Mount: Equatable {
        var hostPath: String
        var path: String
    }

    var mounts: [Mount]
    /// Sliccstart's startup preference, if it has one. Sliccy has no equivalent: it never
    /// connects a session by itself when it opens.
    var launchBrowserAtStartup: Bool?

    init(mounts: [Mount] = [], launchBrowserAtStartup: Bool? = nil) {
        self.mounts = mounts
        self.launchBrowserAtStartup = launchBrowserAtStartup
    }

    init(reading source: any PreferencesReading, homeDirectory: String = NSHomeDirectory()) {
        mounts = Self.mounts(from: source.value(forKey: Self.mountTableKey) as? String ?? "", homeDirectory: homeDirectory)
        if let enabled = source.value(forKey: Self.startupKey) {
            launchBrowserAtStartup = (enabled as? Bool) ?? (enabled as? NSNumber)?.boolValue
        } else if let legacy = source.value(forKey: Self.legacyStartupKey) as? String {
            launchBrowserAtStartup = !legacy.isEmpty
        }
    }

    /// Parses the table as Sliccstart does: the last `:` splits a line, `~` is the home
    /// directory, both sides are absolute paths without `.`, `..` or empty segments, and
    /// a later line for the same SLICC path is dropped.
    static func mounts(from text: String, homeDirectory: String = NSHomeDirectory()) -> [Mount] {
        var seen = Set<String>()
        var result: [Mount] = []
        for line in text.split(omittingEmptySubsequences: true, whereSeparator: \.isNewline) {
            guard let mount = mount(fromLine: String(line), homeDirectory: homeDirectory),
                  seen.insert(mount.path).inserted else { continue }
            result.append(mount)
        }
        return result
    }

    static func mount(fromLine line: String, homeDirectory: String) -> Mount? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard let separator = trimmed.lastIndex(of: ":"), separator != trimmed.startIndex else { return nil }
        var host = String(trimmed[..<separator]).trimmingCharacters(in: .whitespaces)
        let target = String(trimmed[trimmed.index(after: separator)...]).trimmingCharacters(in: .whitespaces)
        if host == "~" || host.hasPrefix("~/") {
            guard !homeDirectory.isEmpty else { return nil }
            host = homeDirectory + host.dropFirst()
        }
        guard let hostPath = absolutePath(host), let path = absolutePath(target), path != "/" else { return nil }
        return Mount(hostPath: hostPath, path: path)
    }

    private static func absolutePath(_ value: String) -> String? {
        guard value.hasPrefix("/") else { return nil }
        var path = value
        while path.count > 1, path.hasSuffix("/") { path.removeLast() }
        if path != "/" {
            let segments = path.dropFirst().split(separator: "/", omittingEmptySubsequences: false)
            guard segments.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else { return nil }
        }
        return path
    }

    /// Folder grants for a local session. Seven names a shared folder instead of placing
    /// it at a path, so each name is the last part of six's SLICC path (`/mnt/foo` is
    /// `foo`), as the CLI suggests for six's `--mount` form. Grants stay read and write,
    /// as they were in six. A folder already granted keeps its settings.
    func folderGrants(adding existing: [FolderGrant]) -> [FolderGrant] {
        var grants = existing
        for mount in mounts where !grants.contains(where: { $0.path == mount.hostPath }) {
            let base = FolderGrant.mountName(URL(fileURLWithPath: mount.path).lastPathComponent)
            grants.append(.init(name: FolderGrant.uniqueName(base, among: grants), path: mount.hostPath, readOnly: false))
        }
        return grants
    }
}

extension FolderGrant {
    /// A name the CLI's `--mount <path>:<name>[:ro]` reads back unchanged: no `/`, `\`,
    /// `:` or control characters, not `.` or `..`, and not `ro`, which reads as the flag.
    static func mountName(_ proposed: String) -> String {
        var name = String(proposed.unicodeScalars.map { scalar -> Character in
            CharacterSet.controlCharacters.contains(scalar) || "/\\:".unicodeScalars.contains(scalar) ? "-" : Character(scalar)
        }).trimmingCharacters(in: .whitespaces)
        if name.isEmpty || name == "." || name == ".." { name = "folder" }
        if name == "ro" { name = "ro-folder" }
        return name
    }

    static func uniqueName(_ base: String, among grants: [FolderGrant]) -> String {
        var name = base
        var suffix = 2
        while grants.contains(where: { $0.name == name }) { name = "\(base)-\(suffix)"; suffix += 1 }
        return name
    }

    /// `--mount` argument for the CLI. The name is always given, so the CLI never reads a
    /// part of the path as one.
    var mountSpec: String { path + ":" + Self.mountName(name) + (readOnly ? ":ro" : "") }
}
