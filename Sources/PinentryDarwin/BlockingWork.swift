// SPDX-License-Identifier: MIT
// Copyright 2026 Ryan Whitworth.
//
// BlockingWork.swift — run a blocking keychain call without holding up the main actor, and stop
// waiting for it after a deadline.

import Dispatch
import Foundation
import os

/// Thrown by `runBlocking` when `work` did not finish in time.
struct DeadlineExceeded: Error {}

/// Run `work` on a background thread and wait for it for at most `limit` seconds (nil: forever).
///
/// A blocked system call cannot be stopped, so after `DeadlineExceeded` the work may still be
/// running. The caller must not modify anything it uses. A late result is discarded.
func runBlocking<T: Sendable>(
    limit: TimeInterval?,
    _ work: @escaping @Sendable () throws -> T
) async throws -> T {
    try await withCheckedThrowingContinuation { continuation in
        let pending = OSAllocatedUnfairLock<CheckedContinuation<T, any Error>?>(
            initialState: continuation)
        // Whichever of the work and the deadline is first takes the continuation.
        let finish: @Sendable (Result<T, any Error>) -> Void = { result in
            let waiter = pending.withLock { waiter in
                defer { waiter = nil }
                return waiter
            }
            waiter?.resume(with: result)
        }
        let queue = DispatchQueue.global(qos: .userInitiated)
        queue.async { finish(Result(catching: work)) }
        if let limit {
            queue.asyncAfter(deadline: .now() + limit) { finish(.failure(DeadlineExceeded())) }
        }
    }
}
