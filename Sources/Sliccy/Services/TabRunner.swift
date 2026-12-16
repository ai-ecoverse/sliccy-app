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

    static func run(_ executable: String, _ command: TabCommand, deadline: Duration = .seconds(20)) async throws -> Result {
        guard FileManager.default.isExecutableFile(atPath: executable) else { throw TabCommandError.missing }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = command.arguments
        // playwright-cli may read the environment for a default endpoint; --cdp always wins.
        let output = Pipe(), errors = Pipe(), input = Pipe()
        process.standardOutput = output
        process.standardError = errors
        process.standardInput = input
        try process.run()
        try? output.fileHandleForWriting.close()
        try? errors.fileHandleForWriting.close()
        try? input.fileHandleForReading.close()
        let writer = input.fileHandleForWriting
        let data = command.input
        Task.detached { defer { try? writer.close() }; try? writer.write(contentsOf: data) }
        let timer = Task.detached {
            try? await Task.sleep(for: deadline)
            guard !Task.isCancelled else { return false }
            if process.isRunning { process.terminate() }
            return true
        }
        let stdoutTask = Task.detached { drain(output.fileHandleForReading) }
        let stderrTask = Task.detached { drain(errors.fileHandleForReading) }
        return try await withTaskCancellationHandler {
            let out = await stdoutTask.value
            let err = await stderrTask.value
            await Task.detached { process.waitUntilExit() }.value
            timer.cancel()
            if await timer.value { throw TabCommandError.timeout }
            guard let out, let err else { throw TabCommandError.oversized }
            return Result(status: process.terminationStatus, stdout: out, stderr: String(decoding: err, as: UTF8.self))
        } onCancel: {
            if process.isRunning { process.terminate() }
        }
    }

    /// Runs and returns stdout as text, or throws playwright-cli's first stderr line.
    static func text(_ executable: String, _ command: TabCommand, deadline: Duration = .seconds(20)) async throws -> String {
        let result = try await run(executable, command, deadline: deadline)
        guard result.status == 0 else { throw TabCommandError.from(status: result.status, stderr: result.stderr) }
        return String(decoding: result.stdout, as: UTF8.self)
    }

    private static func drain(_ handle: FileHandle) -> Data? {
        defer { try? handle.close() }
        var data = Data()
        while true {
            let chunk = handle.availableData
            if chunk.isEmpty { return data }
            data.append(chunk)
            if data.count > limit { return nil }
        }
    }
}
