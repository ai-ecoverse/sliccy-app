import Foundation

/// Runs one short playwright-cli command. Unlike `CLIProcess`, stderr is kept
/// (bounded), since playwright-cli reports refusals there in sanitized form.
/// Teleport documents hold session cookies: they are passed on stdin and
/// returned in memory only, never written to disk, argv or logs.
enum TabRunner {
    struct Result: Sendable { var status: Int32; var stdout: Data; var stderr: String }
    static let limit = 8 * 1024 * 1024

    static var defaultExecutable: String {
        if let path = Bundle.main.path(forResource: "playwright-cli", ofType: nil), FileManager.default.isExecutableFile(atPath: path) { return path }
        return FileManager.default.homeDirectoryForCurrentUser.appending(path: ".local/bin/playwright-cli").path
    }

    /// Blocking pipe I/O runs on GCD threads, never on Swift's cooperative pool: with
    /// several commands in flight, a starved stdin writer would leave `teleport --from -`
    /// waiting for input forever.
    static func run(_ executable: String, _ command: TabCommand, deadline: Duration = .seconds(20)) async throws -> Result {
        guard FileManager.default.isExecutableFile(atPath: executable) else { throw TabCommandError.missing }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = command.arguments
        process.environment = CLIProcess.environment()
        let output = Pipe(), errors = Pipe(), input = Pipe()
        process.standardOutput = output
        process.standardError = errors
        process.standardInput = input
        try process.run()
        try? output.fileHandleForWriting.close()
        try? errors.fileHandleForWriting.close()
        try? input.fileHandleForReading.close()
        let timedOut = Flag()
        let timer = DispatchWorkItem { if process.isRunning { timedOut.set(); process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + deadline.seconds, execute: timer)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let group = DispatchGroup()
                let box = Box()
                let writer = input.fileHandleForWriting, data = command.input
                DispatchQueue.global().async(group: group) { try? writer.write(contentsOf: data); try? writer.close() }
                DispatchQueue.global().async(group: group) { box.out = drain(output.fileHandleForReading) }
                DispatchQueue.global().async(group: group) { box.err = drain(errors.fileHandleForReading) }
                group.notify(queue: .global()) {
                    process.waitUntilExit()
                    timer.cancel()
                    if timedOut.value { continuation.resume(throwing: TabCommandError.timeout); return }
                    guard let out = box.out, let err = box.err else { continuation.resume(throwing: TabCommandError.oversized); return }
                    continuation.resume(returning: Result(status: process.terminationStatus, stdout: out, stderr: String(decoding: err, as: UTF8.self)))
                }
            }
        } onCancel: {
            if process.isRunning { process.terminate() }
        }
    }

    private final class Box: @unchecked Sendable { var out: Data?; var err: Data? }
    private final class Flag: @unchecked Sendable {
        private let lock = NSLock(); private var raised = false
        func set() { lock.withLock { raised = true } }
        var value: Bool { lock.withLock { raised } }
    }

    /// Runs and returns stdout as text, or throws playwright-cli's first stderr line.
    static func text(_ executable: String, _ command: TabCommand, deadline: Duration = .seconds(20)) async throws -> String {
        let result = try await run(executable, command, deadline: deadline)
        guard result.status == 0 else { throw TabCommandError.from(status: result.status, stderr: result.stderr) }
        return String(decoding: result.stdout, as: UTF8.self)
    }

    /// Reads to EOF. Past the limit it keeps reading (and discarding) so the child can't block on a full pipe.
    private static func drain(_ handle: FileHandle) -> Data? {
        defer { try? handle.close() }
        var data = Data()
        var overflow = false
        while true {
            let chunk = handle.availableData
            if chunk.isEmpty { return overflow || data.count > limit ? nil : data }
            if data.count <= limit { data.append(chunk) } else { overflow = true }
        }
    }
}

private extension Duration {
    var seconds: Double { Double(components.seconds) + Double(components.attoseconds) / 1e18 }
}
