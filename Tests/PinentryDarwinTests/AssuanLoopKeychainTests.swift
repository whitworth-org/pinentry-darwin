// SPDX-License-Identifier: MIT
// Copyright 2026 Ryan Whitworth.
//
// AssuanLoopKeychainTests: a keychain call that blocks must not hold up gpg-agent. No test reaches
// the point where a dialog would be shown.

import AssuanProtocol
import Foundation
import KeychainStore
import LocalAuthentication
import PinentryUI
import SecureMemory
import XCTest
import os
@testable import PinentryDarwin

/// Stands in for the keychain, whose Touch ID sheet cannot be driven from a test.
private final class FakeStore: PassphraseStore {
    let onLookup: @Sendable (LAContext?) throws -> SecureBytes?
    let onStore: @Sendable () throws -> Void

    init(
        onLookup: @escaping @Sendable (LAContext?) throws -> SecureBytes? = { _ in nil },
        onStore: @escaping @Sendable () throws -> Void = {}
    ) {
        self.onLookup = onLookup
        self.onStore = onStore
    }

    func lookup(
        fingerprint: String, policy: KeyPolicy?, context: LAContext?
    ) throws -> SecureBytes? {
        try onLookup(context)
    }

    func store(
        fingerprint: String, label: String?, passphrase: SecureBytes, policy: KeyPolicy?
    ) throws {
        try onStore()
    }

    func clear(fingerprint: String) throws {}
}

@MainActor
final class AssuanLoopKeychainTests: XCTestCase {

    private static let keyInfo = "SETKEYINFO n/00112233445566778899AABBCCDDEEFF00112233\n"

    private let input = Pipe()
    private let output = Pipe()

    private func makeLoop(_ store: FakeStore) throws -> AssuanLoop {
        let suite = "pinentry-darwin-test-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        let prefs = UserPrefs(defaults: defaults, gpgToolsDefaults: nil)
        return AssuanLoop(
            session: Session(
                input: input.fileHandleForReading, output: output.fileHandleForWriting),
            coordinator: PinentryCoordinator(userPrefs: prefs),
            keychain: store,
            prefs: prefs
        )
    }

    /// Run `commands` to the end, and return the lines sent in reply.
    private func run(_ loop: AssuanLoop, _ commands: String) async throws -> [String] {
        try input.fileHandleForWriting.write(contentsOf: Data((commands + "BYE\n").utf8))
        await loop.run()
        return Self.available(output).split(separator: "\n").map(String.init)
    }

    /// What has been written to `pipe` so far, without waiting for more.
    private nonisolated static func available(_ pipe: Pipe) -> String {
        let handle = pipe.fileHandleForReading
        var descriptor = pollfd(fd: handle.fileDescriptor, events: Int16(POLLIN), revents: 0)
        guard unsafe poll(&descriptor, 1, 0) == 1 else { return "" }
        return String(decoding: handle.availableData, as: UTF8.self)
    }

    // MARK: Lookup

    private static let lookup = "OPTION allow-external-password-cache\n" + keyInfo

    func testUnansweredTouchIDEndsWithATimeout() async throws {
        let seen = OSAllocatedUnfairLock<LAContext?>(uncheckedState: nil)
        let release = DispatchSemaphore(value: 0)
        defer { release.signal() }
        let loop = try makeLoop(FakeStore(onLookup: { context in
            seen.withLockUnchecked { $0 = context }
            _ = release.wait(timeout: .now() + 5)
            return SecureBytes(Array("late".utf8))
        }))

        let start = ContinuousClock.now
        let replies = try await run(
            loop, Self.lookup + "SETTIMEOUT 1\nGETPIN\nGETINFO flavor\n")

        XCTAssertLessThan(ContinuousClock.now - start, .seconds(4))
        XCTAssertEqual(
            replies.suffix(4), ["ERR 83886142 Operation timed out", "D darwin", "OK", "OK"])
        // Invalidating the context is what takes the sheet off the screen.
        let context = try XCTUnwrap(seen.withLockUnchecked { $0 })
        var error: NSError?
        XCTAssertFalse(unsafe context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error))
        XCTAssertEqual(error?.code, LAError.invalidContext.rawValue)
    }

    func testSavedPassphraseIsReturnedWithoutADialog() async throws {
        let onMainThread = OSAllocatedUnfairLock(initialState: true)
        let loop = try makeLoop(FakeStore(onLookup: { _ in
            onMainThread.withLock { $0 = Thread.isMainThread }
            return SecureBytes(Array("hunter2".utf8))
        }))

        let replies = try await run(loop, Self.lookup + "SETTIMEOUT 0\nGETPIN\n")

        XCTAssertEqual(
            replies.suffix(4), ["S PASSWORD_FROM_CACHE", "D hunter2", "OK", "OK"])
        XCTAssertFalse(onMainThread.withLock { $0 })
    }

    // MARK: Save

    func testPassphraseIsSentBeforeItIsSavedAndThenErased() async throws {
        let sentBeforeSave = OSAllocatedUnfairLock(initialState: "")
        let loop = try makeLoop(FakeStore(onStore: { [output] in
            let sent = Self.available(output)
            sentBeforeSave.withLock { $0 = sent }
        }))
        _ = try await run(loop, Self.keyInfo)

        let secure = SecureBytes(Array("hunter2".utf8))
        await loop.deliver(secure, save: true)

        XCTAssertEqual(sentBeforeSave.withLock { $0 }, "D hunter2\nOK\n")
        XCTAssertTrue(secure.isEmpty)
    }

    func testFailedSaveStillErasesThePassphrase() async throws {
        let loop = try makeLoop(FakeStore(onStore: { throw KeychainStoreError.userCanceled }))
        _ = try await run(loop, Self.keyInfo)

        let secure = SecureBytes(Array("hunter2".utf8))
        await loop.deliver(secure, save: true)

        XCTAssertEqual(Self.available(output), "D hunter2\nOK\n")
        XCTAssertTrue(secure.isEmpty)
    }

    func testHungSaveIsAbandonedWithItsPassphraseIntact() async throws {
        let release = DispatchSemaphore(value: 0)
        defer { release.signal() }
        let loop = try makeLoop(FakeStore(onStore: { _ = release.wait(timeout: .now() + 5) }))
        loop.saveLimitSeconds = 0.2
        _ = try await run(loop, Self.keyInfo)

        let secure = SecureBytes(Array("hunter2".utf8))
        let start = ContinuousClock.now
        await loop.deliver(secure, save: true)

        XCTAssertLessThan(ContinuousClock.now - start, .seconds(3))
        // The save may still be reading it, so it must not be erased underneath.
        XCTAssertEqual(secure.count, 7)
    }

    func testNothingIsSavedUnlessAsked() async throws {
        let loop = try makeLoop(FakeStore(onStore: { XCTFail("must not save") }))
        _ = try await run(loop, Self.keyInfo)
        await loop.deliver(SecureBytes(Array("a".utf8)), save: false)

        _ = try await run(loop, "RESET\n")
        await loop.deliver(SecureBytes(Array("a".utf8)), save: true)
    }
}
