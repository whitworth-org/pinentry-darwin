// SPDX-License-Identifier: MIT
// Copyright 2026 Ryan Whitworth.
//
// SecureEnclaveWrapTests: Tier 3 wrap/unwrap coverage.
//
// Two layers:
//   1. Always-on unit tests for the wire-format detection, SE key store
//      persistence, sealing, and error paths. None of them prompt; those
//      that need an SE skip without one.
//   2. Hardware round-trip tests gated by PINENTRY_DARWIN_RUN_SE_TESTS=1
//      AND `SecureEnclave.isAvailable`. These actually create an SE
//      key and decapsulate with it; the .userPresence ACL means the test runner
//      will see a Touch ID prompt on unwrap. Opt-in only.

import XCTest
@testable import KeychainStore
import SecureMemory
import LocalAuthentication
import CryptoKit
import os

final class SecureEnclaveWrapTests: XCTestCase {

    // MARK: - Wire format detection

    func testIsWrappedRejectsEmpty() {
        XCTAssertFalse(SecureEnclaveWrap.isWrapped(Data()))
    }

    func testIsWrappedRejectsSingleByte() {
        XCTAssertFalse(SecureEnclaveWrap.isWrapped(Data([0x01])))
    }

    func testIsWrappedRejectsLegacyPassphraseBytes() {
        // "hunter2" — first byte 'h' (0x68).
        XCTAssertFalse(SecureEnclaveWrap.isWrapped(Data("hunter2".utf8)))
    }

    func testIsWrappedRejectsVersion1FollowedByNonMarker() {
        // 0x01 0x01 — version is right but marker byte is wrong.
        XCTAssertFalse(SecureEnclaveWrap.isWrapped(Data([0x01, 0x01, 0x02, 0x03])))
    }

    func testIsWrappedAcceptsVersion1AndMarker() {
        // 0x01 0x04 — version + marker byte.
        XCTAssertTrue(SecureEnclaveWrap.isWrapped(Data([0x01, 0x04, 0xAA, 0xBB])))
    }

    func testIsWrappedAcceptsCurrentVersionButNotUnknownOnes() {
        let current = SecureEnclaveWrap.currentVersion
        XCTAssertTrue(SecureEnclaveWrap.isWrapped(Data([current, 0x04, 0xAA])))
        XCTAssertFalse(SecureEnclaveWrap.isWrapped(Data([0x00, 0x04, 0xAA])))
        XCTAssertFalse(SecureEnclaveWrap.isWrapped(Data([current + 1, 0x04, 0xAA])))
    }

    /// The `SecureBytes` overload (used on keychain read-back, where the payload may be a
    /// plaintext passphrase) must classify every input exactly like the `Data` one.
    func testIsWrappedOnSecureBytesAgreesWithDataOverload() {
        let samples: [[UInt8]] = [
            [0x01],
            Array("hunter2".utf8),
            [0x01, 0x01, 0x02, 0x03],
            [0x01, 0x04, 0xAA, 0xBB],
            [0x04, 0x01],
        ]
        for sample in samples {
            XCTAssertEqual(
                SecureEnclaveWrap.isWrapped(SecureBytes(sample)),
                SecureEnclaveWrap.isWrapped(Data(sample)),
                "disagreement for \(sample)"
            )
        }
        XCTAssertTrue(SecureEnclaveWrap.isWrapped(SecureBytes([0x01, 0x04, 0xAA, 0xBB])))
        XCTAssertFalse(SecureEnclaveWrap.isWrapped(SecureBytes(Array("hunter2".utf8))))
    }

    // MARK: - SL-5: handle-decode failure is a distinct error case

    /// `keyHandleDecodeFailed` must be a value distinct from
    /// `authenticationFailed` so the keychain layer can tell a corrupt
    /// handle (drop only the wrap key) from a genuine auth failure (delete
    /// the row). This guards the Equatable contract the catch-site relies
    /// on; it needs no SE hardware.
    func testHandleDecodeErrorIsDistinctFromAuthFailure() {
        XCTAssertNotEqual(
            SecureEnclaveWrapError.keyHandleDecodeFailed,
            SecureEnclaveWrapError.authenticationFailed
        )
        XCTAssertEqual(
            SecureEnclaveWrapError.keyHandleDecodeFailed,
            SecureEnclaveWrapError.keyHandleDecodeFailed
        )
    }

    // MARK: - SEWrapKeyStore: separate key handles written by release 1.4.0
    //
    // Gated behind PINENTRY_DARWIN_RUN_KEYCHAIN_TESTS=1, like KeychainStoreTests.
    // Each test uses a unique service name and the legacy backend (the swift-test
    // binary is ad-hoc-signed and cannot use the data-protection backend).

    private static var keychainTestsEnabled: Bool {
        ProcessInfo.processInfo.environment["PINENTRY_DARWIN_RUN_KEYCHAIN_TESTS"] == "1"
    }

    private func skipIfKeychainDisabled() throws {
        if !Self.keychainTestsEnabled {
            throw XCTSkip("set PINENTRY_DARWIN_RUN_KEYCHAIN_TESTS=1 to run keychain-backed handle-store tests")
        }
    }

    private func keychainHandleStore() -> SEWrapKeyStore { makeHandleStore().store }

    func testLoadAndRemoveHandle() throws {
        try skipIfKeychainDisabled()
        let (store, service) = makeHandleStore()
        let fpr = "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcd"
        defer { store.remove(fingerprint: fpr) }

        XCTAssertNil(try store.loadDataRepresentation(fingerprint: fpr))
        try saveSeparateHandle(Data([0xCA, 0xFE]), service: service, fingerprint: fpr)
        XCTAssertEqual(
            try store.loadDataRepresentation(fingerprint: fpr.uppercased()), Data([0xCA, 0xFE]))

        store.remove(fingerprint: fpr)
        XCTAssertNil(try store.loadDataRepresentation(fingerprint: fpr))
        XCTAssertEqual(store.remove(fingerprint: fpr), errSecItemNotFound)
    }

    /// "Could not read" must not look like "missing", which deletes the entry.
    func testLoadHandleReportsFailuresAndRetriesASpuriousOne() throws {
        var store = keychainHandleStore()
        for status in [errSecInteractionNotAllowed, errSecAuthFailed, errSecNotAvailable] {
            store.copyMatching = { _ in (status, nil) }
            assertThrows(.handleReadFailed(status)) {
                _ = try store.loadDataRepresentation(fingerprint: "fpr")
            }
        }
        let calls = OSAllocatedUnfairLock(initialState: 0)
        store.copyMatching = { _ in
            let call = calls.withLock { $0 += 1; return $0 }
            return call == 1 ? (errSecAuthFailed, nil) : (errSecSuccess, Data([1]) as CFData)
        }
        XCTAssertEqual(try store.loadDataRepresentation(fingerprint: "fpr"), Data([1]))
    }

    // MARK: - unwrap error paths (no SE key material used)
    //
    // These tests exercise blob validation only and never touch SE key
    // material, but they still require SE availability: `unwrap` fail-closes
    // with `enclaveUnavailable` before any parsing when `isAvailable` is
    // false, so on a non-SE host they would see the wrong error. Hence
    // `skipIfNoSE()` — do not remove it.

    @MainActor
    func testUnwrapRejectsShortBlob() throws {
        try skipIfNoSE()
        let store = keychainHandleStore()
        let context = LAContext()
        do {
            _ = try SecureEnclaveWrap.unwrap(
                blob: Data([SecureEnclaveWrap.currentVersion]),
                fingerprint: "abcd",
                context: context,
                store: store
            )
            XCTFail("expected malformedBlob")
        } catch SecureEnclaveWrapError.malformedBlob {
            // expected
        }
    }

    @MainActor
    func testUnwrapRejectsBadVersion() throws {
        try skipIfNoSE()
        let store = keychainHandleStore()
        let context = LAContext()
        // A version 0x01 blob (never openable) is shorter than any current
        // one; it must be reported by version, not as malformed.
        var blob = Data([0x01])
        blob.append(contentsOf: repeatElement(UInt8(0xAA), count: 100))
        do {
            _ = try SecureEnclaveWrap.unwrap(
                blob: blob,
                fingerprint: "abcd",
                context: context,
                store: store
            )
            XCTFail("expected unsupportedVersion")
        } catch SecureEnclaveWrapError.unsupportedVersion(let v) {
            XCTAssertEqual(v, 0x01)
        }
    }

    @MainActor
    func testUnwrapRejectsBadMarker() throws {
        try skipIfNoSE()
        let store = keychainHandleStore()
        let context = LAContext()
        // Version and length are right but the byte at offset 1 is not 0x04.
        var blob = Data([SecureEnclaveWrap.currentVersion, 0x05])
        blob.append(contentsOf: repeatElement(UInt8(0x00), count: 2000))
        do {
            _ = try SecureEnclaveWrap.unwrap(
                blob: blob,
                fingerprint: "abcd",
                context: context,
                store: store
            )
            XCTFail("expected malformedBlob")
        } catch SecureEnclaveWrapError.malformedBlob {
            // expected
        }
    }

    @MainActor
    func testUnwrapOfASeparateHandleBlobWithoutItsHandleThrows() throws {
        try skipIfNoSE()
        try skipIfKeychainDisabled()
        assertThrows(.missingWrapKey) {
            _ = try SecureEnclaveWrap.unwrap(
                blob: releasedV2Blob(), fingerprint: "fpr", context: LAContext(),
                store: keychainHandleStore()
            )
        }
    }

    // MARK: - Seal / open with a software key (no SE, no prompt)

    private func open(
        _ blob: Data, fingerprint: String = "fpr", with key: MLKEM1024.PrivateKey
    ) throws -> [UInt8] {
        byteArray(of: try SecureEnclaveWrap.open(
            SecureEnclaveWrap.parse(blob), fingerprint: fingerprint, sePublic: key.publicKey,
            decapsulate: { try key.decapsulate($0) }
        ))
    }

    private func assertThrows(
        _ expected: SecureEnclaveWrapError, line: UInt = #line, _ body: () throws -> Void
    ) {
        XCTAssertThrowsError(try body(), line: line) {
            XCTAssertEqual($0 as? SecureEnclaveWrapError, expected, line: line)
        }
    }

    func testSealOpenRoundTrip() throws {
        let key = try MLKEM1024.PrivateKey()
        for text in ["x", "correct horse battery staple"] {
            let blob = try SecureEnclaveWrap.seal(
                passphrase: bytesOf(text), fingerprint: "FPR",
                to: key.publicKey, handle: Self.handle
            )
            XCTAssertTrue(SecureEnclaveWrap.isWrapped(blob))
            XCTAssertEqual(try open(blob, with: key), Array(text.utf8))
        }
    }

    func testOpenRejectsWrongKeyWrongFingerprintAndTampering() throws {
        let key = try MLKEM1024.PrivateKey()
        let blob = try SecureEnclaveWrap.seal(
            passphrase: bytesOf("hunter2"), fingerprint: "fpr",
            to: key.publicKey, handle: Self.handle
        )
        var tamperedTag = blob
        tamperedTag[tamperedTag.count - 1] ^= 1
        // Inside the ML-KEM ciphertext, which decapsulates without an error.
        var tamperedKey = blob
        tamperedKey[4 + Self.handle.count] ^= 1

        assertThrows(.authenticationFailed) { _ = try open(blob, with: MLKEM1024.PrivateKey()) }
        assertThrows(.authenticationFailed) { _ = try open(blob, fingerprint: "other", with: key) }
        assertThrows(.authenticationFailed) { _ = try open(tamperedTag, with: key) }
        assertThrows(.authenticationFailed) { _ = try open(tamperedKey, with: key) }
    }

    /// A blob built outside this code base from the layout documented in SecureEnclaveWrap.swift.
    /// Saved passphrases on users' Macs look like this. If this test fails, they can no longer be
    /// opened: restore the format, or bump `currentVersion`. Do not regenerate the blob.
    func testOpensABlobInTheReleasedFormat() throws {
        XCTAssertNil(try SecureEnclaveWrap.parse(releasedV2Blob()).handle)
        try assertOpensReleasedPassphrase(releasedV2Blob())
    }

    /// The current layout, written out by hand: the same encryption, with the key handle and its
    /// length after the header. The same rule applies: do not change this to make it pass.
    func testOpensABlobWithAnEmbeddedHandle() throws {
        let handle = Data(repeating: 0xAB, count: 0x0102)
        let blob = try Data([0x03, 0x04, 0x01, 0x02]) + handle + releasedV2Blob().dropFirst(2)
        XCTAssertEqual(try SecureEnclaveWrap.parse(blob).handle, handle)
        try assertOpensReleasedPassphrase(blob)
    }

    private func assertOpensReleasedPassphrase(_ blob: Data, line: UInt = #line) throws {
        let key = try MLKEM1024.PrivateKey(seedRepresentation: Data(0..<64), publicKey: nil)
        let opened = try open(
            blob, fingerprint: "00112233445566778899AABBCCDDEEFF00112233", with: key)
        XCTAssertEqual(opened, Array("made-up test passphrase".utf8), line: line)
    }

    private func releasedV2Blob() throws -> Data {
        try XCTUnwrap(Data(base64Encoded: Self.releasedBlob, options: .ignoreUnknownCharacters))
    }

    func testParseRejectsBadHandleLengths() {
        let tail = Data(repeating: 0, count: 2000)
        for length: [UInt8] in [[0, 0], [0xFF, 0xFF], [0x07, 0xD0]] {
            assertThrows(.malformedBlob) {
                _ = try SecureEnclaveWrap.parse(Data([0x03, 0x04] + length) + tail)
            }
        }
        for header: [UInt8] in [[0x03, 0x04], [0x03, 0x04, 0x01]] {
            assertThrows(.malformedBlob) { _ = try SecureEnclaveWrap.parse(Data(header)) }
        }
    }

    /// `SecureBytes` traps above its limit, so an oversized blob must be refused, not returned.
    func testSealRejectsWhatCannotBeReadBack() throws {
        let key = try MLKEM1024.PrivateKey()
        func seal(_ count: Int, handle: Data) throws -> Data {
            try SecureEnclaveWrap.seal(
                passphrase: SecureBytes([UInt8](repeating: 0x61, count: count)),
                fingerprint: "fpr", to: key.publicKey, handle: handle
            )
        }
        let overhead = try seal(1, handle: Self.handle).count - 1
        let longest = SecureBytes.maxLength - overhead
        XCTAssertEqual(try seal(longest, handle: Self.handle).count, SecureBytes.maxLength)
        assertThrows(.sealedBoxFailed("passphrase too long to save")) {
            _ = try seal(longest + 1, handle: Self.handle)
        }
        assertThrows(.sealedBoxFailed("key handle is 0 bytes")) { _ = try seal(1, handle: Data()) }
    }

    func testSealingTwiceSharesNoSecretOrNonce() throws {
        let key = try MLKEM1024.PrivateKey()
        let parts = try (0..<2).map { _ in
            try SecureEnclaveWrap.parse(SecureEnclaveWrap.seal(
                passphrase: bytesOf("hunter2"), fingerprint: "fpr",
                to: key.publicKey, handle: Self.handle
            ))
        }
        XCTAssertNotEqual(parts[0].encapsulated, parts[1].encapsulated)
        XCTAssertNotEqual(Data(parts[0].sealed.nonce), Data(parts[1].sealed.nonce))
    }

    func testOpenRejectsEveryAlteredByteAndEveryWrongLength() throws {
        let key = try MLKEM1024.PrivateKey()
        let blob = try SecureEnclaveWrap.seal(
            passphrase: bytesOf("hunter2"), fingerprint: "fpr",
            to: key.publicKey, handle: Self.handle
        )
        // A software key ignores the handle, so altering it has no effect here. With a real one
        // the enclave rejects the handle, or it names another key and the tag check fails.
        let handleBytes = 4..<(4 + Self.handle.count)
        for offset in blob.indices where !handleBytes.contains(offset) {
            var altered = blob
            altered[offset] ^= 1
            XCTAssertThrowsError(try open(altered, with: key), "altered byte \(offset)")
        }
        for length in 0..<blob.count {
            XCTAssertThrowsError(try open(blob.prefix(length), with: key), "length \(length)")
        }
        XCTAssertThrowsError(try open(blob + [0], with: key), "one byte too long")
    }

    /// `SecureBytes(copying:)` traps on empty input, so neither side may let one through.
    func testEmptyPassphraseIsRejected() throws {
        let key = try MLKEM1024.PrivateKey()
        assertThrows(.sealedBoxFailed("empty passphrase")) {
            _ = try SecureEnclaveWrap.seal(
                passphrase: SecureBytes(capacity: 1), fingerprint: "fpr",
                to: key.publicKey, handle: Self.handle
            )
        }
        let blob = try SecureEnclaveWrap.seal(
            passphrase: bytesOf("x"), fingerprint: "fpr",
            to: key.publicKey, handle: Self.handle
        )
        assertThrows(.malformedBlob) { _ = try SecureEnclaveWrap.parse(blob.dropLast()) }
    }

    func testOnlyARefusedKeyIsReportedAsABadBlob() throws {
        let key = try MLKEM1024.PrivateKey()
        let blob = try SecureEnclaveWrap.seal(
            passphrase: bytesOf("hunter2"), fingerprint: "fpr",
            to: key.publicKey, handle: Self.handle
        )
        func openFailing(with error: any Error) throws {
            _ = try SecureEnclaveWrap.open(
                SecureEnclaveWrap.parse(blob), fingerprint: "fpr", sePublic: key.publicKey,
                decapsulate: { _ in throw error }
            )
        }
        for code: LAError.Code in [.userCancel, .biometryLockout, .invalidContext] {
            assertThrows(.keyUseFailed) { try openFailing(with: LAError(code)) }
        }
        // What the enclave reports for an invalidated LAContext.
        assertThrows(.keyUseFailed) {
            try openFailing(with: NSError(domain: "CryptoTokenKit", code: -2))
        }
        // -1009: the enclave refuses the key itself, which no retry can fix.
        assertThrows(.authenticationFailed) {
            try openFailing(with: NSError(domain: LAError.errorDomain, code: -1009))
        }
    }

    // MARK: - SE key usability (SE required; UI disabled, so no prompt)

    /// The enclave must answer "authentication needed", not "operation not allowed". The latter
    /// means the key lacks `.privateKeyUsage` and can never unwrap anything.
    func testWrapKeyIsUsableUnderEveryPolicy() throws {
        try skipIfNoSE()
        guard unsafe LAContext().canEvaluatePolicy(
            .deviceOwnerAuthenticationWithBiometrics, error: nil
        ) else {
            throw XCTSkip("no enrolled biometrics on this host")
        }
        for biometry in KeyPolicy.BiometryRequirement.allCases {
            let context = LAContext()
            context.interactionNotAllowed = true
            let generated = try SecureEnclaveWrap.generateWrapKey(policy: KeyPolicy(biometry: biometry))
            let key = try SecureEnclave.MLKEM1024.PrivateKey(
                dataRepresentation: generated.dataRepresentation, authenticationContext: context
            )
            let encapsulated = try generated.publicKey.encapsulate().encapsulated
            XCTAssertThrowsError(try key.decapsulate(encapsulated)) {
                XCTAssertEqual(($0 as? LAError)?.code, .notInteractive, "\(biometry): \($0)")
            }
        }
    }

    /// Full round trip through the enclave with a key that has no user-presence gate.
    func testSealOpenRoundTripWithUngatedEnclaveKey() throws {
        try skipIfNoSE()
        let key = try SecureEnclave.MLKEM1024.PrivateKey()
        let blob = try SecureEnclaveWrap.seal(
            passphrase: bytesOf("hunter2"), fingerprint: "fpr",
            to: key.publicKey, handle: Self.handle
        )
        let opened = try SecureEnclaveWrap.open(
            SecureEnclaveWrap.parse(blob), fingerprint: "fpr", sePublic: key.publicKey,
            decapsulate: { try key.decapsulate($0) }
        )
        XCTAssertEqual(byteArray(of: opened), Array("hunter2".utf8))
    }

    // MARK: - Round trip (SE hardware required)

    @MainActor
    func testWrapUnwrapRoundTrip() throws {
        try skipUnlessSERunEnabled()
        let store = keychainHandleStore()
        let fpr = "round-trip-\(UUID().uuidString)"
        let plaintext = "correct horse battery staple"
        let payload = bytesOf(plaintext)
        let policy = KeyPolicy(biometry: .userPresence)

        let blob = try SecureEnclaveWrap.wrap(
            passphrase: payload,
            fingerprint: fpr,
            policy: policy
        )
        XCTAssertTrue(SecureEnclaveWrap.isWrapped(blob))

        let context = LAContext()
        let unwrapped = try SecureEnclaveWrap.unwrap(
            blob: blob,
            fingerprint: fpr,
            context: context,
            store: store
        )
        XCTAssertEqual(byteArray(of: unwrapped), Array(plaintext.utf8))

    }

    @MainActor
    func testEachWrapHasItsOwnKeyAndStaysReadable() throws {
        try skipUnlessSERunEnabled()
        let fpr = "re-wrap-\(UUID().uuidString)"
        let context = LAContext()
        let blobs = try (0..<2).map { _ in
            try SecureEnclaveWrap.wrap(
                passphrase: bytesOf("secret"), fingerprint: fpr,
                policy: KeyPolicy(biometry: .userPresence)
            )
        }
        XCTAssertNotEqual(
            try SecureEnclaveWrap.parse(blobs[0]).handle,
            try SecureEnclaveWrap.parse(blobs[1]).handle
        )
        for blob in blobs {
            let opened = try SecureEnclaveWrap.unwrap(
                blob: blob, fingerprint: fpr, context: context, store: keychainHandleStore()
            )
            XCTAssertEqual(byteArray(of: opened), Array("secret".utf8))
        }
    }

    // MARK: - SL-5: AAD binds the blob to its fingerprint

    /// A blob sealed under fingerprint A must NOT open when it is moved to
    /// fingerprint B's row, although it brings its key with it. With the
    /// fingerprint authenticated as AES-GCM AAD the tag check fails.
    @MainActor
    func testUnwrapWithDifferentFingerprintFailsAuth() throws {
        try skipUnlessSERunEnabled()
        let store = keychainHandleStore()
        let fprA = "aaaa-\(UUID().uuidString)"
        let fprB = "bbbb-\(UUID().uuidString)"
        let plaintext = "correct horse battery staple"
        let payload = bytesOf(plaintext)
        let policy = KeyPolicy(biometry: .userPresence)

        let blob = try SecureEnclaveWrap.wrap(
            passphrase: payload, fingerprint: fprA, policy: policy
        )

        let context = LAContext()
        // Sanity: A still round-trips with its own AAD.
        let okA = try SecureEnclaveWrap.unwrap(
            blob: blob, fingerprint: fprA, context: context, store: store
        )
        XCTAssertEqual(byteArray(of: okA), Array(plaintext.utf8))

        // The relocated blob must NOT decrypt under B — AAD mismatch.
        do {
            _ = try SecureEnclaveWrap.unwrap(
                blob: blob, fingerprint: fprB, context: context, store: store
            )
            XCTFail("expected authenticationFailed: AAD must bind blob to fingerprint")
        } catch SecureEnclaveWrapError.authenticationFailed {
            // expected
        }
    }

    // MARK: - SL-5: corrupt wrap-key handle is a decode failure, not auth

    @MainActor
    func testUnwrapWithCorruptHandleReportsDecodeFailure() throws {
        try skipIfNoSE()
        let blob = try SecureEnclaveWrap.seal(
            passphrase: bytesOf("hunter2"), fingerprint: "fpr",
            to: MLKEM1024.PrivateKey().publicKey, handle: Data(repeating: 0xFF, count: 32)
        )
        assertThrows(.keyHandleDecodeFailed) {
            _ = try SecureEnclaveWrap.unwrap(
                blob: blob, fingerprint: "fpr", context: LAContext(), store: keychainHandleStore()
            )
        }
    }

    // MARK: - Helpers

    /// Stands in for a key handle where a software key opens the blob.
    private static let handle = Data("handle".utf8)

    private static let releasedBlob = """
        AgQC+mcfxZQVg/fpOzl1pv0FvbyR2N0z7y8RWl8GJ6HzzLnVtE2OnTdgE9jKz08E0xaNO1WebzmF
        UMtzRr79DUfTgZ9uK5Ov8TJAaqBnqVNzdzyw1xltcwW5okUhgvgdFft71+30Pp3GjFbXr+fYSysg
        U3uI69vvP527W26gUscTAV8XjKHiE2WuCXQDia7afhRpIG1h3HjE32LBQE19emrSD+4aTq1VSujL
        KofSseumjaOXfw9V1Bk9wZVZlyYDQQbYO8i8jGMD5MzxEdZOsojNWI2yQ17hJyheY+j6ELaFl4mu
        r+JJphZY/xBGcJB7Y8Cx6RozuaeManyKfCHqzdPbUx68UfEvopJNzQC2KS+QUBN/3Z4Ng2zBoS/O
        YDVwtznRFJkczOzGTWFOxJ18EHDQl7Q3yDuHUvNTtk1tv/BG/lsX1bwTw2SYYw5+zRajb8T7ojCJ
        aWrDclxSPLsZ+jmCwiMCEUbFB1lpaEwhL5Ae40LxNkx1T0QgAryA1SYkT+zZ8/jqQn/UKEoSjXc/
        2/unQCQ1xQy1S5EhkeAp4+KzIDO2qJEuqpVCBNc3z2QKJC04kQmbRFvfF8TFFoTtwU1sezeRUy7v
        dyj75PYmF+IvMEnSSSN6yAabD0XD9oDLaeR3Us8i0jQlbsl1iFZ3kEDwIzHehmjOJZl8Bo+7AZMu
        AE+lt+htl4wBxrKyqFpxQFgHAm82HTpOKzwisVONlWafpjn/iqHF3wWj1JARDOY0VF8X0DxoAbep
        JxpJRQDpkwdV8imk+ij02GRMmoY2Zk3FsGwxxvdnxu0fBQQq2T72MCuUlEey1o4vLvcLdgCkQSnu
        3xoMgDSEW3GBee2+I9UxQuQVZdkwc5echfBRKMjM32rxpm1HwqUZyv2VjJi7p07IN6lVBB1Foqmg
        jBbQ5hUHschXQ827YgVqaM/01kE95IfN6wuINrKLnVaXPFsueTcbSEDSnt2ZTkNBjjVEiLb3jYAW
        pU/l/1si5kGJdRmdXgEHUOMmIbtUtbxkXlGWC96JOsqAe2fgs8PTbSsVR1OyoLBJ8aGLmJfPhx6X
        vTf8R4sPzBwMH4dcneFjWNXnWA7HtgNjvRMMMQnn6DCAb2IGMn4bfBGvQ/OFJQpbLmnji8Bzx/F0
        aLOiN9hVNWPZ+/AZJoU6nvTpESTCiV1L10QEjtXToH0rlUBgykEtZrwgLh9v3wS81cRlveVtvK5e
        bvVSgF397B9/SCt8EYNB2DxgE9mjRSed5kqDbQLS7wUXfKSsudhbNpC7sfZENfvONEVCSUv8Wctn
        4TJ7AIY38qOf1I8pa8qpTwmU5E+bVlIqCeTGZPMGteiv7dzEeqgk+Ps2LUAIJ5MUwt72MzO6HcKd
        pPPmtvgxOKmqsN3qcIyF84ZttvGM9zaeXoG6nSl/K+56Umou6soUjxBy0EQaXIsArCXLALZGW78B
        pHEn89BXo/otSrqLCQ/TpAgRcnWCKufj0FChmFZCtFfTV1HqXDPLFUZhDk8UtbkNf1gk/QTZiwwP
        XNH4intVToSsM6YYdYiBEu0FAfvBKG+dqrAZQmI/z2EebsdbF09/IO2Fptu+Rb2Qh9k0qxRmImsF
        JklNFekMchqJx42NF+RjX87Gmu4SY7NGMs8DLvF4YPb4PwWMzD1ywohKCOAGbRm90mirkDgclJvZ
        NHsL/Zj6pYIbJDpjjVwJ/M9i40EgdyzCO7lH6C3KdzjUcPnYlVcYftC6nqDXtSr/nd2d/yq35BKM
        gc7W+0iMs2spwsI4pfU9EDxmCAWFSad4P8E+j9l+VIm4BfiZNzl8kR1Gv54rPMlMERcDw6BeOGcP
        SSyeH1nRCP3xWa+be8FpV8HvM+Y1vLX6vvZ8UyduX97YrwBBF0VMEZpBJQRx9p5tPtaoH1bS1Lcc
        6tVzaxGw260rpAIQXLwoBDwLcvloOtUwtAORds+vJ6pEiNaJTcrcaYmdAUioHkqJE1s/Gq01wDvC
        e4Ve3U0CqIndKu8Mojt7spQNkhqXtD6Blw7xqUIlosE2gzBsxmRA3E0gsbifEhuM9y7SbTOhXbSp
        h6NAZ4rZDciep+yb2M3AQ2HSqosebC6iytocKMeZvE6ccnfkv9j8/nFMaxFvyqTcGQ6xM9BpA86E
        vmws+ZruOgRzRNj9orkAyK+DqB5y1rndDQ==
        """

    private func bytesOf(_ s: String) -> SecureBytes {
        SecureBytes(Array(s.utf8))
    }

    private func byteArray(of secure: SecureBytes) -> [UInt8] {
        secure.withSpan { span in (0..<span.count).map { span[$0] } }
    }

    private func skipIfNoSE() throws {
        if !SecureEnclaveWrap.isAvailable {
            throw XCTSkip("SecureEnclave unavailable on this host")
        }
    }

    private func skipUnlessSERunEnabled() throws {
        try skipIfNoSE()
        if ProcessInfo.processInfo.environment["PINENTRY_DARWIN_RUN_SE_TESTS"] != "1" {
            throw XCTSkip("set PINENTRY_DARWIN_RUN_SE_TESTS=1 to exercise SE hardware paths (will prompt for Touch ID)")
        }
    }
}
