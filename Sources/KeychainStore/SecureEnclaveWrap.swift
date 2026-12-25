// SPDX-License-Identifier: MIT
// Copyright 2026 Ryan Whitworth.
//
// SecureEnclaveWrap.swift — Tier 3 of the validation remediation plan.
//
// What this adds
// --------------
// Passphrases stored in the data-protection keychain are now wrapped under
// a per-fingerprint ML-KEM-1024 key resident in the Secure Enclave (SE).
// A new wrap key is generated on every store and persisted as
// CryptoKit's opaque `dataRepresentation` (an SE-encrypted handle, safe to
// store anywhere — only the same SE can unwrap it).
//
// What this defends against
// --------------------------
// Pre-Tier-3, a keychain dump from a same-user attacker who has coerced
// the `.userPresence` prompt yields plaintext. Post-Tier-3 the attacker
// must additionally coerce the SE chip into decapsulating with a
// biometric-gated key — kernel-level access to the keychain alone is no
// longer sufficient.
//
// Blob layout (stored as the keychain entry's `kSecValueData`)
// -------------------------------------------------------------
//   offset  length  field
//   0       1       version byte (0x02)
//   1       1       marker byte (0x04), see "Detection" below
//   2       1568    ML-KEM-1024 encapsulated key
//   1570    ≥29     AES-GCM SealedBox.combined: nonce(12) || ct(N) || tag(16)
//
// Total = 1598 + N bytes for an N-byte plaintext.
//
// Key derivation
// --------------
//   HKDF-SHA256(ikm  = ML-KEM-1024 shared secret,
//               salt = SE public key,
//               info = "pinentry-darwin-wrap-v2" || encapsulated key)
// The fingerprint is authenticated as AAD.
//
// ML-KEM is used alone rather than combined with P-256: a hybrid needs two
// SE operations, each gated by its own access control, for every unwrap.
//
// Version 0x01 blobs (P-256 ECDH) cannot be opened by any build. Their SE keys lacked
// `.privateKeyUsage`, so the enclave refuses to use them. They are still
// recognised as wrapped, so that they are dropped rather than handed to
// gpg-agent as a passphrase.
//
// Detection of unwrapped entries (pinentry-mac, pre-Tier-3 pinentry-darwin):
//   first byte is a known version AND second byte == 0x04 → wrapped.
//   Anything else → unwrapped passphrase.
// A human-typed UTF-8 passphrase whose first two bytes are a control
// character + EOT is essentially impossible; binary passphrases that happen to
// start with that pair would be misinterpreted (acceptable: pinentry's
// own GETPIN flow produces only UTF-8 passphrases).
//
// Per-fingerprint SE key storage
// ------------------------------
// One SE key per GPG fingerprint, persisted to the data-protection
// keychain under service `GnuPG-SEWrap`, account `<fingerprint-lower>`,
// holding the `dataRepresentation` bytes.
//
// SL-4: storing the handle in UserDefaults (the prior design) let any
// same-user process enumerate, relocate, or delete it — the lever for
// downgrade / cache-poisoning attacks on the wrap path. The keychain
// gives the handle the same code-signature ACL the passphrase entry
// gets. No `.userPresence` ACL is applied: the handle is itself
// SE-encrypted and useless without the chip, and gating its read on
// Touch ID would fire a redundant prompt before the real SE
// decapsulation prompt fires on unwrap.
//
// Lifecycle
// ---------
//   - Every store → a fresh SE key replaces the previous one, so the key
//     always carries the current KeyPolicy and the current biometric set.
//   - CLEARPASSPHRASE (or per-key Forget) → delete the handle. The blob
//     cannot be decrypted after that, even if its row survives.
//   - Biometric re-enrollment (with policy = biometryCurrentSet) → the
//     SE chip refuses the key. Unwrap fails and the caller re-prompts.
//   - Migration Assistant → SE keys do not transfer; the
//     dataRepresentation is opaque to the destination SE. Unwrap fails;
//     caller treats as cache miss + cleans up.
//   - Pre-T2 Intel Macs (no SE) → `isAvailable` reports false; the
//     wrap path falls back to writing the passphrase unwrapped (legacy
//     layout). The `.userPresence` ACL on the keychain entry is the
//     only protection in this mode.

import CryptoKit
public import Foundation
public import LocalAuthentication
import Security
public import SecureMemory
import os

private let log = Logger(
    subsystem: "org.whitworth.pinentry-darwin",
    category: "se-wrap"
)

// MARK: - Errors

public enum SecureEnclaveWrapError: Error, Equatable {
    case enclaveUnavailable
    case malformedBlob
    case unsupportedVersion(UInt8)
    case generationFailed(String)
    case encapsulationFailed(String)
    case sealedBoxFailed(String)
    case missingWrapKey
    /// AES-GCM tag verification failed, or the SE refused the key —
    /// typically SE key invalidation or the wrong wrap key for this
    /// fingerprint. Callers treat this as a cache miss + cleanup.
    case authenticationFailed
    /// The user did not complete the Touch ID / passcode check (cancelled,
    /// locked out, or no UI available). The blob is still good, so callers
    /// must keep it.
    case userNotAuthenticated
    /// The keychain refused to persist the wrap-key handle.
    case handleStoreFailed(OSStatus)
    /// The stored handle bytes were rejected by
    /// `SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation:)`
    /// (SL-5). This is a corrupt / foreign-SE handle, NOT a genuine
    /// biometric or auth failure. Kept distinct from
    /// `authenticationFailed` so `unwrapIfNeeded` can drop only the
    /// regenerable wrap key without deleting the user's real keychain
    /// row.
    case keyHandleDecodeFailed
}

// MARK: - SEWrapKeyStore

/// Persists CryptoKit `SecureEnclave.MLKEM1024.PrivateKey`
/// `dataRepresentation` per fingerprint in the data-protection keychain.
///
/// SL-4: the prior design stored these handles in UserDefaults, where any
/// same-user process could enumerate, relocate, or delete them. A keychain
/// row gives the handle the same code-signature ACL the passphrase entry
/// gets. The bytes are themselves SE-encrypted (only the same SE chip can
/// use them), so no `.userPresence` ACL is applied — `whenUnlocked,
/// ThisDeviceOnly` is sufficient and avoids a redundant Touch ID prompt on
/// handle read.
///
/// `service` and `useDataProtectionKeychain` are injectable for the same
/// reason `KeychainStore` injects them: the `swift test` binary is
/// ad-hoc-signed and cannot establish a data-protection identity, so tests
/// pin themselves to the legacy backend with a unique service name.
public struct SEWrapKeyStore: @unchecked Sendable {

    /// Keychain service for SE wrap-key handles. Distinct from the
    /// passphrase service ("GnuPG") so handle and passphrase rows never
    /// collide on `(service, account)`.
    public static let defaultService = "GnuPG-SEWrap"

    private let service: String
    private let useDataProtectionKeychain: Bool

    public init(
        service: String = SEWrapKeyStore.defaultService,
        useDataProtectionKeychain: Bool = true
    ) {
        self.service = service
        self.useDataProtectionKeychain = useDataProtectionKeychain
    }

    public func loadDataRepresentation(fingerprint: String) -> Data? {
        var query = baseQuery(fingerprint: fingerprint)
        query[kSecReturnData as String] = kCFBooleanTrue as Any
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        // The handle is SE-encrypted, not ACL-gated; a read must never
        // block on an auth prompt.
        query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUISkip

        var item: CFTypeRef?
        // `&item` is a valid out-pointer for the duration of the call.
        let status = unsafe SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess,
              let data = item as? Data,
              !data.isEmpty
        else {
            return nil
        }
        return data
    }

    /// Insert or replace the handle for `fingerprint`.
    ///
    /// Throws `handleStoreFailed` when the keychain refuses the write. A blob sealed to a
    /// handle that was not saved could never be opened.
    public func store(dataRepresentation: Data, fingerprint: String) throws {
        // Upsert: try add, fall back to update on a duplicate.
        var add = baseQuery(fingerprint: fingerprint)
        add[kSecValueData as String] = dataRepresentation as CFData
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        var status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let attrs: [String: Any] = [
                kSecValueData as String: dataRepresentation as CFData,
            ]
            status = SecItemUpdate(
                baseQuery(fingerprint: fingerprint) as CFDictionary, attrs as CFDictionary
            )
        }
        guard status == errSecSuccess else {
            throw SecureEnclaveWrapError.handleStoreFailed(status)
        }
    }

    /// Delete the handle for `fingerprint`. Idempotent: `errSecItemNotFound` is not an error.
    @discardableResult
    public func remove(fingerprint: String) -> OSStatus {
        var query = baseQuery(fingerprint: fingerprint)
        if !useDataProtectionKeychain {
            // Only the legacy keychain can prompt on delete. The data-protection keychain
            // rejects this key in SecItemDelete with errSecParam.
            query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUISkip
        }
        let status = SecItemDelete(query as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            log.error("wrap-key handle delete failed: OSStatus=\(status, privacy: .public)")
        }
        return status
    }

    private func baseQuery(fingerprint: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String:              kSecClassGenericPassword,
            kSecAttrService as String:        service,
            kSecAttrAccount as String:        fingerprint.lowercased(),
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        if useDataProtectionKeychain {
            query[kSecUseDataProtectionKeychain as String] = kCFBooleanTrue as Any
        }
        return query
    }
}

// MARK: - SecureEnclaveWrap

public enum SecureEnclaveWrap {

    /// Magic / version byte of the wrap blob. Bumped on any layout change.
    public static let currentVersion: UInt8 = 0x02

    /// Second byte of every blob. With the version byte it says "this is a
    /// wrapped blob, not a passphrase that happens to start with a control
    /// character." Version 0x01 had the same value here.
    private static let wrapMarker: UInt8 = 0x04

    /// version(1) || marker(1)
    private static let headerBytes = 2

    /// HKDF info label — bumped on any KDF / cipher change.
    private static let hkdfLabel = Data("pinentry-darwin-wrap-v2".utf8)

    /// ML-KEM-1024 ciphertext length (FIPS 203, table 3).
    private static let encapsulatedBytes = 1568

    /// `true` on every Mac with a usable Secure Enclave (Apple Silicon
    /// and post-2017 Intel with T2). Cached after first call.
    public static var isAvailable: Bool {
        SecureEnclave.isAvailable
    }

    // MARK: Wire format helpers

    /// Quick discriminator: does `blob` carry a known version + marker byte?
    /// `false` means treat as an unwrapped passphrase.
    public static func isWrapped(_ blob: Data) -> Bool {
        blob.count >= 2
            && isMarker(blob[blob.startIndex], blob[blob.index(after: blob.startIndex)])
    }

    /// Same discriminator for a keychain payload still held in `SecureBytes`. Inspects only the
    /// two marker bytes so a legacy plaintext passphrase is never copied out of locked memory.
    static func isWrapped(_ bytes: SecureBytes) -> Bool {
        bytes.withSpan { span in
            span.count >= 2 && isMarker(span[0], span[1])
        }
    }

    private static func isMarker(_ version: UInt8, _ marker: UInt8) -> Bool {
        (0x01...currentVersion).contains(version) && marker == wrapMarker
    }

    // MARK: Wrap

    /// Wrap `passphrase` under a new SE key, which replaces any previous
    /// key for `fingerprint`. Generating the key does not prompt.
    ///
    /// The key is never reused: its access control is fixed at creation, so
    /// an old key would keep an old, possibly weaker, `policy`, or a
    /// biometric set that has since changed. `policy` maps to the same flags
    /// as the keychain entry, so a single LAContext can unlock both.
    ///
    /// CONCURRENCY: two concurrent wraps for one fingerprint leave only the
    /// last blob readable. gpg-agent drives pinentry from a serial loop, so
    /// callers do not do this; the loser would be a cache miss.
    ///
    /// Throws `enclaveUnavailable` on hardware without an SE — the
    /// caller falls back to non-wrapped storage.
    public static func wrap(
        passphrase: SecureBytes,
        fingerprint: String,
        policy: KeyPolicy,
        store: SEWrapKeyStore = SEWrapKeyStore()
    ) throws -> Data {
        guard isAvailable else { throw SecureEnclaveWrapError.enclaveUnavailable }

        let seKey = try generateWrapKey(policy: policy)
        let blob = try seal(passphrase: passphrase, fingerprint: fingerprint, to: seKey.publicKey)
        try store.store(dataRepresentation: seKey.dataRepresentation, fingerprint: fingerprint)
        return blob
    }

    /// Encrypt `passphrase` to `sePublic` and assemble the blob. Software only.
    static func seal(
        passphrase: SecureBytes,
        fingerprint: String,
        to sePublic: MLKEM1024.PublicKey
    ) throws -> Data {
        guard !passphrase.isEmpty else {
            throw SecureEnclaveWrapError.sealedBoxFailed("empty passphrase")
        }

        // 1. Encapsulate a fresh shared secret to the SE key. Software only;
        //    only unwrap needs the SE.
        let encapsulation: KEM.EncapsulationResult
        do {
            encapsulation = try sePublic.encapsulate()
        } catch {
            throw SecureEnclaveWrapError.encapsulationFailed(String(describing: error))
        }

        // 2. Derive the AES key.
        let aesKey = deriveKey(
            encapsulation.sharedSecret,
            sePublic: sePublic,
            encapsulated: encapsulation.encapsulated
        )

        // 3. AES-GCM seal. CryptoKit picks a random 12-byte nonce. The
        //    plaintext is passed as a raw buffer view over the SecureBytes
        //    page so Foundation does not allocate a separate (un-mlock'd,
        //    un-zeroed) heap copy of it. CryptoKit may still copy internally
        //    for its own scratch buffer — that copy is outside our control and
        //    is the residual SL-2 risk.
        //
        //    SL-5: authenticate the (lowercased) fingerprint as AAD so the
        //    blob is cryptographically bound to the account it is filed
        //    under. A blob relocated to a different fingerprint's keychain
        //    row fails `open` (tag mismatch) instead of decrypting under a
        //    matching SE key — closing the relocation lever together with
        //    the keychain-backed handle store (SL-4).
        let aad = Data(fingerprint.lowercased().utf8)
        let sealed = try unsafe passphrase.withUnsafeBytes { buf -> AES.GCM.SealedBox in
            do {
                // The view is only read during `seal` and not retained past this closure.
                return try unsafe AES.GCM.seal(
                    UnsafeRawBufferPointer(buf), using: aesKey, authenticating: aad
                )
            } catch {
                throw SecureEnclaveWrapError.sealedBoxFailed(String(describing: error))
            }
        }
        guard let combined = sealed.combined else {
            throw SecureEnclaveWrapError.sealedBoxFailed("SealedBox.combined returned nil")
        }

        // 4. Assemble blob: version(1) || marker(1) || encapsulated(1568) || combined(N+28).
        var out = Data(capacity: headerBytes + encapsulatedBytes + combined.count)
        out.append(currentVersion)
        out.append(wrapMarker)
        out.append(encapsulation.encapsulated)
        out.append(combined)
        return out
    }

    // MARK: Unwrap

    /// Unwrap a blob produced by `wrap`. Prompts for Touch ID / passcode
    /// unless `context` is already authenticated.
    public static func unwrap(
        blob: Data,
        fingerprint: String,
        context: LAContext,
        store: SEWrapKeyStore = SEWrapKeyStore()
    ) throws -> SecureBytes {
        guard isAvailable else { throw SecureEnclaveWrapError.enclaveUnavailable }

        // Reject a malformed blob before touching the keychain or the SE.
        let parts = try parse(blob)

        // Load the SE key for this fingerprint. Missing wrap key
        // means: Migration-Assistant-ed keychain or manually deleted SE
        // key. Surface as a distinct error so the caller can decide to
        // treat as cache miss + cleanup.
        guard let rep = store.loadDataRepresentation(fingerprint: fingerprint) else {
            throw SecureEnclaveWrapError.missingWrapKey
        }

        let seKey: SecureEnclave.MLKEM1024.PrivateKey
        do {
            seKey = try SecureEnclave.MLKEM1024.PrivateKey(
                dataRepresentation: rep,
                authenticationContext: context
            )
        } catch {
            // SL-5: dataRepresentation rejected — corrupt handle bytes, a
            // key produced by a different SE (Migration Assistant), or SE
            // re-enrollment that invalidated the handle. This is a
            // handle-DECODE failure, not a genuine biometric/auth failure,
            // so it gets its own error case: `unwrapIfNeeded` must NOT
            // delete the user's real keychain row on this path — it drops
            // only the regenerable wrap key and re-prompts.
            log.error("SE key handle decode failed; treating as cache miss")
            throw SecureEnclaveWrapError.keyHandleDecodeFailed
        }

        return try open(parts, fingerprint: fingerprint, sePublic: seKey.publicKey) {
            // THIS is where the biometric prompt fires (gated by the SecAccessControl baked
            // into the SE key). The sheet displays the LAContext's `localizedReason`, set by
            // AssuanLoop from SETDESC.
            try seKey.decapsulate($0)
        }
    }

    /// The fields of a wrap blob.
    struct BlobParts {
        let encapsulated: Data
        let sealed: AES.GCM.SealedBox
    }

    /// Split `blob` into its fields, rejecting unknown versions and bad layouts.
    static func parse(_ blob: Data) throws -> BlobParts {
        guard let version = blob.first else { throw SecureEnclaveWrapError.malformedBlob }
        guard version == currentVersion else {
            throw SecureEnclaveWrapError.unsupportedVersion(version)
        }
        // AES-GCM overhead (12 nonce + 16 tag) + at least one byte of passphrase:
        // `SecureBytes(copying:)` traps on an empty plaintext.
        let minLen = headerBytes + encapsulatedBytes + 28 + 1
        guard blob.count >= minLen, isWrapped(blob) else {
            throw SecureEnclaveWrapError.malformedBlob
        }

        let body = blob.dropFirst(headerBytes)
        do {
            return BlobParts(
                encapsulated: Data(body.prefix(encapsulatedBytes)),
                sealed: try AES.GCM.SealedBox(combined: body.dropFirst(encapsulatedBytes))
            )
        } catch {
            throw SecureEnclaveWrapError.malformedBlob
        }
    }

    /// Decrypt `parts`. `decapsulate` uses the private half of `sePublic`.
    ///
    /// ML-KEM does not report a wrong key or an altered ciphertext: it returns an unrelated
    /// secret, and the AES-GCM tag check below is what rejects the blob.
    static func open(
        _ parts: BlobParts,
        fingerprint: String,
        sePublic: MLKEM1024.PublicKey,
        decapsulate: (Data) throws -> SymmetricKey
    ) throws -> SecureBytes {
        let shared: SymmetricKey
        do {
            shared = try decapsulate(parts.encapsulated)
        } catch let error as LAError where isIncompleteAuthentication(error.code) {
            log.info("user authentication not completed; keeping entry")
            throw SecureEnclaveWrapError.userNotAuthenticated
        } catch {
            log.error("SE decapsulation failed; treating as auth failure")
            throw SecureEnclaveWrapError.authenticationFailed
        }

        let aesKey = deriveKey(shared, sePublic: sePublic, encapsulated: parts.encapsulated)

        // SL-5: re-supply the fingerprint AAD the seal bound in. A blob
        // relocated to a different fingerprint's row fails the tag check
        // here (the AAD no longer matches) → authenticationFailed → the
        // caller treats it as a cache miss and re-prompts.
        let aad = Data(fingerprint.lowercased().utf8)
        var plaintext: Data
        do {
            plaintext = try AES.GCM.open(parts.sealed, using: aesKey, authenticating: aad)
        } catch {
            log.error("AES-GCM open failed; treating as auth failure")
            throw SecureEnclaveWrapError.authenticationFailed
        }

        // Copy into SecureBytes and wipe the intermediate Data. The
        // plaintext buffer Foundation hands us is not mlock'd and is
        // not zeroed on dealloc; explicitly overwrite it with
        // memset_s (volatile-safe) before returning so the plaintext
        // residency window is bounded to this scope. CryptoKit may
        // have made additional internal copies before returning — that
        // is the documented residual SL-2 risk and matches the
        // encrypt-side acceptance.
        defer {
            // `memset_s` is not elided by the optimizer, and writes only within the buffer.
            unsafe plaintext.withUnsafeMutableBytes { raw in
                if let base = raw.baseAddress, raw.count > 0 {
                    _ = unsafe memset_s(base, raw.count, 0, raw.count)
                }
            }
        }
        return SecureBytes(copying: plaintext.span)
    }

    // MARK: SE key lifecycle

    /// Delete the per-fingerprint SE key. Idempotent. Call from the
    /// keychain `clear` path so a re-cache generates a fresh SE key.
    public static func deleteWrapKey(
        fingerprint: String,
        store: SEWrapKeyStore = SEWrapKeyStore()
    ) {
        store.remove(fingerprint: fingerprint)
    }

    // MARK: Internals

    /// HKDF-SHA256 over the ML-KEM secret (see "Key derivation" above).
    private static func deriveKey(
        _ shared: SymmetricKey,
        sePublic: MLKEM1024.PublicKey,
        encapsulated: Data
    ) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: shared,
            salt: sePublic.rawRepresentation,
            info: hkdfLabel + encapsulated,
            outputByteCount: 32
        )
    }

    /// Whether `code` means the user check did not complete, as opposed to the key being unusable.
    private static func isIncompleteAuthentication(_ code: LAError.Code) -> Bool {
        switch code {
        case .userCancel, .systemCancel, .appCancel, .userFallback, .notInteractive,
             .authenticationFailed, .biometryLockout, .biometryNotAvailable:
            return true
        default:
            return false
        }
    }

    /// Generate an SE key gated by `policy`. Does NOT prompt: the
    /// SecAccessControl gate fires only on use.
    static func generateWrapKey(
        policy: KeyPolicy
    ) throws -> SecureEnclave.MLKEM1024.PrivateKey {
        let control: SecAccessControl
        do {
            control = try policy.makeSecAccessControl(additionalFlags: .privateKeyUsage)
        } catch {
            throw SecureEnclaveWrapError.generationFailed("access-control: \(error.detail)")
        }
        do {
            return try SecureEnclave.MLKEM1024.PrivateKey(accessControl: control)
        } catch {
            throw SecureEnclaveWrapError.generationFailed(String(describing: error))
        }
    }
}
