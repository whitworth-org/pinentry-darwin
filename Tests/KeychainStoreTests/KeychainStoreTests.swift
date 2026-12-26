// SPDX-License-Identifier: MIT
// Copyright 2026 Ryan Whitworth.
//
// KeychainStoreTests: round-trip tests against the real macOS Keychain.
//
// These tests touch the developer's keychain and may trigger an "allow access"
// prompt the first time they run. They are gated behind the
// PINENTRY_DARWIN_RUN_KEYCHAIN_TESTS=1 environment variable so a plain
// `swift test` run stays hermetic. Each test uses a unique service name
// (UUID-suffixed) so a stray pinentry-mac entry under service="GnuPG" cannot
// be observed or modified.
//
// To run:   PINENTRY_DARWIN_RUN_KEYCHAIN_TESTS=1 swift test --filter KeychainStoreTests

import CryptoKit
import Security
import XCTest
@testable import KeychainStore
import SecureMemory
import LocalAuthentication

final class KeychainStoreTests: XCTestCase {

    // MARK: - Gating

    private static var enabled: Bool {
        ProcessInfo.processInfo.environment["PINENTRY_DARWIN_RUN_KEYCHAIN_TESTS"] == "1"
    }

    private func skipIfDisabled() throws {
        if !Self.enabled {
            throw XCTSkip("set PINENTRY_DARWIN_RUN_KEYCHAIN_TESTS=1 to run")
        }
    }

    // MARK: - Helpers

    /// Build a `(KeychainStore, fingerprint)` pair where `service` is unique
    /// per call. Using a per-test service keeps these tests from observing or
    /// disturbing real `service="GnuPG"` entries on the developer's machine.
    ///
    /// `useDataProtectionKeychain: false` keeps these tests on the legacy
    /// keychain. The `swift test` binary is typically ad-hoc-signed and
    /// cannot establish a stable data-protection-keychain identity, so
    /// hitting that path here would surface as errSecMissingEntitlement.
    /// Production code uses the default (true) which routes through the
    /// modern, code-signature-ACL'd keychain.
    ///
    /// `useSecureEnclaveWrap: false` isolates the raw keychain layer from
    /// the Tier 3 SE wrap path. Production `lookup` threads a
    /// `SETDESC`-derived `LAContext` through `AssuanLoop` to unwrap; the
    /// raw-keychain tests below construct no such context and only need
    /// to exercise store/lookup/clear of plain bytes. SE wrap has its
    /// own coverage in `SecureEnclaveWrapTests`.
    private func makeStore() -> (KeychainStore, String) {
        let unique = UUID().uuidString
        return (
            KeychainStore(
                service: "GnuPG-test-\(unique)",
                useDataProtectionKeychain: false,
                useSecureEnclaveWrap: false
            ),
            "fingerprint-\(unique)"
        )
    }

    /// Convenience: build a SecureBytes from a Swift array. Used only for
    /// test inputs — production passphrases enter as bytes from the Assuan
    /// parser.
    private func secureBytes(_ bytes: [UInt8]) -> SecureBytes {
        SecureBytes(bytes)
    }

    /// Read a SecureBytes back into a [UInt8] for assertions. Test-only.
    private func read(_ bytes: SecureBytes) -> [UInt8] {
        bytes.withSpan { span in (0..<span.count).map { span[$0] } }
    }

    // MARK: - Round trip

    func testStoreLookupClearRoundTrip() throws {
        try skipIfDisabled()

        let (store, fpr) = makeStore()
        defer { try? store.clear(fingerprint: fpr) }

        let secret: [UInt8] = Array("hunter2".utf8)
        try store.store(fingerprint: fpr, label: "test@example.com", passphrase: secureBytes(secret))

        let got = try store.lookup(fingerprint: fpr)
        XCTAssertNotNil(got)
        XCTAssertEqual(read(got!), secret)

        try store.clear(fingerprint: fpr)
        XCTAssertNil(try store.lookup(fingerprint: fpr))
    }

    // MARK: - Overwrite

    func testStoreOverwrite() throws {
        try skipIfDisabled()

        let (store, fpr) = makeStore()
        defer { try? store.clear(fingerprint: fpr) }

        try store.store(fingerprint: fpr, label: "first", passphrase: secureBytes(Array("first".utf8)))
        try store.store(fingerprint: fpr, label: "second", passphrase: secureBytes(Array("second".utf8)))

        let got = try store.lookup(fingerprint: fpr)
        XCTAssertEqual(read(got!), Array("second".utf8))
    }

    // MARK: - Lookup miss

    func testLookupNotFound() throws {
        try skipIfDisabled()

        let (store, fpr) = makeStore()
        XCTAssertNil(try store.lookup(fingerprint: fpr))
    }

    // MARK: - Clear is idempotent

    func testClearIdempotent() throws {
        try skipIfDisabled()

        let (store, fpr) = makeStore()
        // Clearing a non-existent entry must not throw.
        XCTAssertNoThrow(try store.clear(fingerprint: fpr))
        XCTAssertNoThrow(try store.clear(fingerprint: fpr))
    }

    // MARK: - Nil label uses service name fallback

    func testStoreWithNilLabel() throws {
        try skipIfDisabled()

        let (store, fpr) = makeStore()
        defer { try? store.clear(fingerprint: fpr) }

        try store.store(fingerprint: fpr, label: nil, passphrase: secureBytes(Array("p".utf8)))
        let got = try store.lookup(fingerprint: fpr)
        XCTAssertEqual(read(got!), Array("p".utf8))
    }

    // MARK: - KC-12: legacy reads are read-only compatibility

    /// Plant an entry on the legacy backend, then look it up through a
    /// data-protection-primary store. The value must be returned, the
    /// legacy entry must SURVIVE (no promote-and-delete laundering), and
    /// nothing must be written to the data-protection store as a side
    /// effect of the legacy read.
    ///
    /// On a properly-signed binary the data-protection probe succeeds and
    /// the migration branch is reachable: the pre-fix code re-stored the
    /// bytes into the DP/SE store and deleted the legacy entry, so this
    /// test fails without the fix. On an ad-hoc-signed `swift test` binary
    /// the DP probe degrades to a read-only legacy probe, so the entry is
    /// preserved on both code paths — the test still passes, just without
    /// exercising the migration branch.
    func testLegacyEntryIsServedReadOnlyNotPromoted() throws {
        try skipIfDisabled()

        let unique = UUID().uuidString
        let service = "GnuPG-migrate-test-\(unique)"
        let fpr = "fingerprint-\(unique)"

        // Legacy-backend store used to plant + inspect the legacy entry.
        let legacy = KeychainStore(
            service: service,
            useDataProtectionKeychain: false,
            useSecureEnclaveWrap: false
        )
        // Data-protection-primary store under the SAME service — this is
        // the production lookup path that probes legacy on a DP miss.
        let dp = KeychainStore(
            service: service,
            useDataProtectionKeychain: true,
            useSecureEnclaveWrap: false
        )
        defer {
            try? legacy.clear(fingerprint: fpr)
            try? dp.clear(fingerprint: fpr)
        }

        let secret = Array("legacy-secret".utf8)
        try legacy.store(fingerprint: fpr, label: nil, passphrase: secureBytes(secret))

        // Look up through the DP-primary store; the value must come back.
        let got = try dp.lookup(fingerprint: fpr)
        XCTAssertNotNil(got, "legacy entry must be served read-only on a DP miss")
        XCTAssertEqual(read(got!), secret)

        // The legacy entry must still be present — NOT deleted by a
        // promote-and-delete migration.
        let legacyStill = try legacy.lookup(fingerprint: fpr)
        XCTAssertNotNil(legacyStill, "legacy entry must NOT be deleted by a read")
        XCTAssertEqual(read(legacyStill!), secret)
    }

    // MARK: - Data-protection delete

    /// Runs without the keychain opt-in: it only deletes entries that do not exist. The query is
    /// validated before the entitlement check, so an ad-hoc-signed test binary still exercises it.
    func testClearIssuesAValidDataProtectionDelete() {
        let unique = UUID().uuidString
        let handleStore = SEWrapKeyStore(service: "GnuPG-SEWrap-test-\(unique)")
        let store = KeychainStore(service: "GnuPG-clear-test-\(unique)", seWrapStore: handleStore)

        XCTAssertNoThrow(try store.clear(fingerprint: "fingerprint-\(unique)"))
        XCTAssertNotEqual(handleStore.remove(fingerprint: "fingerprint-\(unique)"), errSecParam)
    }

    // MARK: - SE wrap through the store (no prompt: ungated keys, or UI disabled)

    /// A wrapping store on unique services, and a reader for the raw bytes of its rows.
    private struct WrapFixture {
        let fpr = "fingerprint-\(UUID().uuidString)"
        let handles: SEWrapKeyStore
        let handleService: String
        let store: KeychainStore
        let raw: KeychainStore

        init(handles replacement: SEWrapKeyStore? = nil) {
            let made = makeHandleStore()
            handles = replacement ?? made.store
            handleService = made.service
            let service = "GnuPG-wrap-test-\(UUID().uuidString)"
            store = KeychainStore(
                service: service, useDataProtectionKeychain: false, seWrapStore: handles)
            raw = KeychainStore(
                service: service, useDataProtectionKeychain: false, useSecureEnclaveWrap: false)
        }

        func saveRow(_ blob: Data) throws {
            try raw.store(fingerprint: fpr, label: nil, passphrase: SecureBytes(Array(blob)))
        }

        func row() throws -> Data? {
            try raw.lookup(fingerprint: fpr).map { bytes in
                bytes.withSpan { span in Data((0..<span.count).map { span[$0] }) }
            }
        }
    }

    private func skipUnlessWrapTestable() throws {
        try skipIfDisabled()
        guard SecureEnclaveWrap.isAvailable else { throw XCTSkip("no Secure Enclave") }
    }

    /// A blob for an enclave key without a user-presence gate, so that opening it never prompts.
    private func ungatedBlob(_ text: String, fingerprint: String) throws -> Data {
        let key = try SecureEnclave.MLKEM1024.PrivateKey()
        return try SecureEnclaveWrap.seal(
            passphrase: secureBytes(Array(text.utf8)), fingerprint: fingerprint,
            to: key.publicKey, handle: key.dataRepresentation
        )
    }

    /// Rewrite a current blob as release 1.4.0 saved it: the key handle apart from the blob.
    private func asVersion2(_ blob: Data) throws -> (blob: Data, handle: Data) {
        let handle = try XCTUnwrap(SecureEnclaveWrap.parse(blob).handle)
        return (Data([0x02, 0x04]) + blob.dropFirst(4 + handle.count), handle)
    }

    func testLookupOpensAnEntryThatCarriesItsOwnKey() throws {
        try skipUnlessWrapTestable()
        let f = WrapFixture()
        defer { try? f.store.clear(fingerprint: f.fpr) }
        try f.saveRow(ungatedBlob("hunter2", fingerprint: f.fpr))

        let got = try XCTUnwrap(try f.store.lookup(fingerprint: f.fpr))
        XCTAssertEqual(read(got), Array("hunter2".utf8))
    }

    func testVersion2EntryIsReadableAndBecomesOneItemWhenSaved() throws {
        try skipUnlessWrapTestable()
        let f = WrapFixture()
        defer { try? f.store.clear(fingerprint: f.fpr) }
        let old = try asVersion2(ungatedBlob("hunter2", fingerprint: f.fpr))
        try f.saveRow(old.blob)
        try saveSeparateHandle(old.handle, service: f.handleService, fingerprint: f.fpr)

        let got = try XCTUnwrap(try f.store.lookup(fingerprint: f.fpr))
        XCTAssertEqual(read(got), Array("hunter2".utf8))

        try f.store.store(
            fingerprint: f.fpr, label: nil, passphrase: secureBytes(Array("new".utf8)))
        XCTAssertNotNil(try SecureEnclaveWrap.parse(XCTUnwrap(f.row())).handle)
        XCTAssertNil(try f.handles.loadDataRepresentation(fingerprint: f.fpr))
    }

    /// Neither a cancelled check nor an unusable context may cost the user their entry, or hand
    /// its ciphertext to the caller.
    func testEntrySurvivesWhenTheKeyCannotBeUsedThisTime() throws {
        try skipUnlessWrapTestable()
        let f = WrapFixture()
        defer { try? f.store.clear(fingerprint: f.fpr) }
        try f.store.store(
            fingerprint: f.fpr, label: nil, passphrase: secureBytes(Array("hunter2".utf8)))
        let saved = try XCTUnwrap(f.row())
        XCTAssertTrue(SecureEnclaveWrap.isWrapped(saved))

        let noUI = LAContext()
        noUI.interactionNotAllowed = true
        let invalidated = LAContext()
        invalidated.invalidate()
        for context in [noUI, invalidated] {
            XCTAssertNil(try f.store.lookup(fingerprint: f.fpr, context: context))
            XCTAssertEqual(try f.row(), saved)
        }
    }

    /// Every save must replace the SE key so that a changed policy takes effect.
    func testEachStoreReplacesTheKey() throws {
        try skipUnlessWrapTestable()
        let f = WrapFixture()
        defer { try? f.store.clear(fingerprint: f.fpr) }
        let secret = secureBytes(Array("hunter2".utf8))

        try f.store.store(fingerprint: f.fpr, label: nil, passphrase: secret)
        let first = try SecureEnclaveWrap.parse(XCTUnwrap(f.row())).handle
        // Not a biometry-only policy: those need an enrolled fingerprint, which CI Macs lack.
        try f.store.store(
            fingerprint: f.fpr, label: nil, passphrase: secret,
            policy: KeyPolicy(biometry: .devicePasscode)
        )
        XCTAssertNotEqual(try SecureEnclaveWrap.parse(XCTUnwrap(f.row())).handle, first)

        try f.store.clear(fingerprint: f.fpr)
        XCTAssertNil(try f.row())
    }

    func testVersion2EntrySurvivesWhenItsHandleCannotBeRead() throws {
        try skipUnlessWrapTestable()
        var (handles, _) = makeHandleStore()
        handles.copyMatching = { _ in (errSecInteractionNotAllowed, nil) }
        let f = WrapFixture(handles: handles)
        defer { try? f.store.clear(fingerprint: f.fpr) }
        let old = try asVersion2(ungatedBlob("hunter2", fingerprint: f.fpr)).blob
        try f.saveRow(old)

        XCTAssertNil(try f.store.lookup(fingerprint: f.fpr))
        XCTAssertEqual(try f.row(), old)
    }

    /// The handle is the only key to the entry, so a rejected one must be kept too.
    func testRejectedHandleDeletesNeitherEntryNorHandle() throws {
        try skipUnlessWrapTestable()
        let f = WrapFixture()
        defer { try? f.store.clear(fingerprint: f.fpr) }
        let old = try asVersion2(ungatedBlob("hunter2", fingerprint: f.fpr)).blob
        let rejected = Data(repeating: 0xFF, count: 32)
        try f.saveRow(old)
        try saveSeparateHandle(rejected, service: f.handleService, fingerprint: f.fpr)

        XCTAssertNil(try f.store.lookup(fingerprint: f.fpr))
        XCTAssertEqual(try f.row(), old)
        XCTAssertEqual(try f.handles.loadDataRepresentation(fingerprint: f.fpr), rejected)
    }

    /// After a downgrade, the newer build's entry must be neither used as a passphrase nor lost.
    func testEntryFromANewerVersionIsKept() throws {
        try skipUnlessWrapTestable()
        let f = WrapFixture()
        defer { try? f.store.clear(fingerprint: f.fpr) }
        let newer = Data([SecureEnclaveWrap.currentVersion + 1, 0x04, 0xAA, 0xBB])
        try f.saveRow(newer)

        XCTAssertNil(try f.store.lookup(fingerprint: f.fpr))
        XCTAssertEqual(try f.row(), newer)
    }

    func testEntryThatCanNeverBeOpenedIsDeleted() throws {
        try skipUnlessWrapTestable()
        let f = WrapFixture()
        defer { try? f.store.clear(fingerprint: f.fpr) }
        let withoutHandle = try asVersion2(ungatedBlob("hunter2", fingerprint: f.fpr)).blob
        let ofAnotherKey = try ungatedBlob("hunter2", fingerprint: "other")
        for blob in [withoutHandle, ofAnotherKey, Data([0x01, 0x04, 0xAA]), Data([0x03, 0x04])] {
            try f.saveRow(blob)
            XCTAssertNil(try f.store.lookup(fingerprint: f.fpr))
            XCTAssertNil(try f.row())
        }
    }

    /// An unsigned test binary may not write to the data-protection keychain, so the save fails.
    /// The handle of the earlier 1.4.0 entry must still be there.
    func testFailedSaveKeepsThePreviousHandle() throws {
        try skipUnlessWrapTestable()
        let (handles, handleService) = makeHandleStore()
        let fpr = "fingerprint-\(UUID().uuidString)"
        let store = KeychainStore(
            service: "GnuPG-failed-save-test-\(UUID().uuidString)", seWrapStore: handles)
        defer { handles.remove(fingerprint: fpr) }
        let previous = Data("previous key".utf8)
        try saveSeparateHandle(previous, service: handleService, fingerprint: fpr)

        XCTAssertThrowsError(
            try store.store(
                fingerprint: fpr, label: nil, passphrase: secureBytes(Array("new".utf8)))
        ) {
            XCTAssertEqual($0 as? KeychainStoreError, .degradedNoEntitlement)
        }
        XCTAssertEqual(try handles.loadDataRepresentation(fingerprint: fpr), previous)
    }

    // MARK: - FV-2: SE-unavailable downgrade is observable

    /// When the Secure Enclave is unavailable, a store that requested SE
    /// wrap falls back to an unwrapped write and flips the process-wide
    /// `secureEnclaveDowngradeObserved` posture flag. This is only
    /// exercisable on a host genuinely lacking an SE (pre-T2 Intel); CI
    /// Macs are Apple Silicon and always have an SE, so the assertion is
    /// gated on `!SecureEnclaveWrap.isAvailable`.
    func testSecureEnclaveUnavailableFlipsDowngradeFlag() throws {
        try skipIfDisabled()
        if SecureEnclaveWrap.isAvailable {
            throw XCTSkip("host has a Secure Enclave; downgrade path not reachable here")
        }

        let unique = UUID().uuidString
        let store = KeychainStore(
            service: "GnuPG-downgrade-test-\(unique)",
            useDataProtectionKeychain: false,
            requireUserPresence: false,
            useSecureEnclaveWrap: true
        )
        let fpr = "fingerprint-\(unique)"
        defer { try? store.clear(fingerprint: fpr) }

        try store.store(fingerprint: fpr, label: nil, passphrase: secureBytes(Array("p".utf8)))
        XCTAssertTrue(
            KeychainStore.secureEnclaveDowngradeObserved,
            "SE-unavailable store must flip the downgrade posture flag"
        )
    }
}
