import Foundation
import Observation

@MainActor func when(_ condition: @escaping @MainActor @Sendable () -> Bool) async throws {
    for await met in Observations(condition) where met { return }
    throw CancellationError()
}

@MainActor func settled<Result>(_ body: () async throws -> Result) async throws -> Result {
    let (tasks, finished) = AsyncStream<Void>.makeStream()
    let result = try await StartedTasks.$current.withValue(StartedTasks(finished)) { try await body() }
    for await _ in tasks {}
    try Task.checkCancellation()
    return result
}

private final class StartedTasks: Sendable {
    @TaskLocal static var current: StartedTasks?
    private let finished: AsyncStream<Void>.Continuation

    init(_ finished: AsyncStream<Void>.Continuation) { self.finished = finished }
    deinit { finished.finish() }
}
