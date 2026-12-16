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
    /// `observe` hands tests the per-command state, to check that it is released.
    static func run(_ executable: String, _ command: TabCommand, deadline: Duration = .seconds(20),
                    observe: (@Sendable (AnyObject) -> Void)? = nil) async throws -> Result {
        guard FileManager.default.isExecutableFile(atPath: executable) else { throw TabCommandError.missing }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = command.arguments
        process.environment = CLIProcess.environment()
        let output = Pipe(), errors = Pipe(), input = Pipe()
        process.standardOutput = output
        process.standardError = errors
        process.standardInput = input
        let run = Run(process)
        observe?(run)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Result, Error>) in
                run.continuation = continuation
                // Nothing here parks a thread on the child: its exit arrives as a callback and
                // DispatchIO reads the pipes, so many commands can't exhaust GCD's threads.
                process.terminationHandler = { _ in
                    run.timer.cancel()
                    // A descendant that inherited the pipes can hold them open, so don't wait
                    // for EOF for long once the command itself has exited.
                    run.group.notify(queue: .global()) { run.finish() }
                    DispatchQueue.global().asyncAfter(deadline: .now() + 1) { run.finish() }
                }
                // Start reading before the child exists, so an instant exit can't finish first.
                run.read(output.fileHandleForReading, into: run.out)
                run.read(errors.fileHandleForReading, into: run.err)
                do { try process.run() } catch { run.fail(error); return }
                // Cancellation that came before the child existed couldn't stop it; do it now.
                if run.isCancelled { process.terminate() }
                try? output.fileHandleForWriting.close()
                try? errors.fileHandleForWriting.close()
                try? input.fileHandleForReading.close()
                DispatchQueue.global().asyncAfter(deadline: .now() + deadline.seconds, execute: run.timer)
                let writer = input.fileHandleForWriting, data = command.input
                // A teleport document can outgrow the pipe buffer. If the child exits before
                // reading it all, the write must fail instead of raising SIGPIPE in Sliccy.
                _ = fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1)
                DispatchQueue.global().async { try? writer.write(contentsOf: data); try? writer.close() }
            }
        } onCancel: {
            run.cancel()
        }
    }

    /// One command's state, shared by its callbacks. The result is delivered exactly once.
    private final class Run: @unchecked Sendable {
        let process: Process
        let group = DispatchGroup()
        let out = Collector(), err = Collector()
        private let lock = NSLock()
        private var channels: [DispatchIO] = []
        private var done = false
        private var expired = false
        var continuation: CheckedContinuation<Result, Error>?
        private var cancelled = false
        var isCancelled: Bool { lock.withLock { cancelled } }
        func cancel() {
            lock.withLock { cancelled = true }
            if process.isRunning { process.terminate() }
        }
        lazy var timer = DispatchWorkItem { [weak self] in
            guard let self, self.process.isRunning else { return }
            self.lock.withLock { self.expired = true }
            self.process.terminate()
        }

        init(_ process: Process) { self.process = process; _ = timer }

        /// Reads to EOF without holding a thread. Past the limit the collector discards
        /// chunks, so the child can't block on a full pipe.
        func read(_ handle: FileHandle, into collector: Collector) {
            group.enter()
            let channel = DispatchIO(type: .stream, fileDescriptor: handle.fileDescriptor, queue: .global()) { _ in try? handle.close() }
            channel.setLimit(lowWater: 1)
            channel.read(offset: 0, length: Int.max, queue: .global()) { [group] finished, data, _ in
                if let data, !data.isEmpty { collector.append(Data(data)) }
                if finished { group.leave() }
            }
            lock.withLock { channels.append(channel) }
        }

        func finish() {
            let (channels, continuation, expired): ([DispatchIO], CheckedContinuation<Result, Error>?, Bool) = lock.withLock {
                guard !done else { return ([], nil, false) }
                done = true
                defer { self.channels = []; self.continuation = nil }
                return (self.channels, self.continuation, self.expired)
            }
            guard let continuation else { return }
            release(channels)
            if expired { continuation.resume(throwing: TabCommandError.timeout); return }
            guard let stdout = out.data, let stderr = err.data else { continuation.resume(throwing: TabCommandError.oversized); return }
            continuation.resume(returning: Result(status: process.terminationStatus, stdout: stdout, stderr: String(decoding: stderr, as: UTF8.self)))
        }

        func fail(_ error: Error) {
            let continuation: CheckedContinuation<Result, Error>? = lock.withLock {
                guard !done else { return nil }
                done = true
                defer { self.continuation = nil }
                return self.continuation
            }
            release(lock.withLock { defer { self.channels = [] }; return self.channels })
            continuation?.resume(throwing: error)
        }

        /// The termination handler captures this object; clearing it breaks the cycle, so the
        /// process and its output (a teleport document holds cookies) are freed once delivered.
        private func release(_ channels: [DispatchIO]) {
            for channel in channels { channel.close(flags: .stop) }
            process.terminationHandler = nil
            timer.cancel()
        }
    }

    /// Bytes read so far; nil once past the limit.
    private final class Collector: @unchecked Sendable {
        private let lock = NSLock(); private var bytes = Data(); private var overflow = false
        func append(_ chunk: Data) {
            lock.withLock {
                guard !overflow else { return }
                if bytes.count + chunk.count > TabRunner.limit { overflow = true; bytes = Data() } else { bytes.append(chunk) }
            }
        }
        var data: Data? { lock.withLock { overflow ? nil : bytes } }
    }

    /// Runs and returns stdout as text, or throws playwright-cli's first stderr line.
    static func text(_ executable: String, _ command: TabCommand, deadline: Duration = .seconds(20)) async throws -> String {
        let result = try await run(executable, command, deadline: deadline)
        guard result.status == 0 else { throw TabCommandError.from(status: result.status, stderr: result.stderr) }
        return String(decoding: result.stdout, as: UTF8.self)
    }

}

private extension Duration {
    var seconds: Double { Double(components.seconds) + Double(components.attoseconds) / 1e18 }
}
