// SPDX-License-Identifier: MIT
// Copyright 2026 Ryan Whitworth.
//
// SecureEnclaveWrap.swift — Tier 3 of the validation remediation plan.
//
// What this adds
// --------------
// Passphrases stored in the data-protection keychain are now wrapped under
// a per-fingerprint ML-KEM-1024 key resident in the Secure Enclave (SE).
// A new wrap key is generated on every store and persisted inside the blob as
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
//   0       1       version byte (0x03)
//   1       1       marker byte (0x04), see "Detection" below
//   2       2       H, length of the key handle (big-endian)
//   4       H       SE key handle (`dataRepresentation`, about 2 KB)
//   4+H     1568    ML-KEM-1024 encapsulated key
//   1572+H  ≥29     AES-GCM SealedBox.combined: nonce(12) || ct(N) || tag(16)
//
// The handle and the ciphertext share one keychain item so that one write replaces both. An
// interrupted save leaves the previous entry complete and readable.
//
// Version 0x02 (release 1.4.0) has no length or handle field: the handle is a separate keychain
// item, see `SEWrapKeyStore`. Such entries are still read, and become 0x03 when next saved.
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
//   first byte is 0x01...0x1F AND second byte == 0x04 → wrapped.
//   Anything else → unwrapped passphrase.
// That range is reserved for versions, so a build also recognises entries saved by a newer one. It
// cannot open them, but keeps them and never hands them to gpg-agent as a passphrase.
// A human-typed UTF-8 passphrase whose first two bytes are a control
// character + EOT is essentially impossible; binary passphrases that happen to
// start with that pair would be misinterpreted (acceptable: pinentry's
// own GETPIN flow produces only UTF-8 passphrases).
//
// Lifecycle
// ---------
//   - Every store → a fresh SE key replaces the previous one, so the key
//     always carries the current KeyPolicy and the current biometric set.
//   - CLEARPASSPHRASE (or per-key Forget) → delete the entry, and the
//     separate handle of a version 0x02 entry.
//   - Biometric re-enrollment (with policy = biometryCurrentSet) → the
//     SE chip refuses the key. Unwrap fails and the caller re-prompts.
//   - Migration Assistant → SE keys do not transfer; the
//     dataRepresentation is opaque to the destination SE. Unwrap fails;
//     caller treats as cache miss.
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
    /// AES-GCM tag verification failed, or the SE refused the key itself.
    /// Neither can succeed later, so callers treat this as a cache miss +
    /// cleanup.
    case authenticationFailed
    /// The key could not be used this time: the user did not complete the
    /// Touch ID / passcode check, or the SE or authentication service
    /// failed. The blob may still be good, so callers must keep it.
    case keyUseFailed
    /// The keychain could not say whether a version 0x02 handle exists, for
    /// example because the Mac is locked. Callers must keep the entry.
    case handleReadFailed(OSStatus)
    /// `SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation:)` rejected
    /// the handle (SL-5). Callers must keep the entry and the handle: only
    /// this handle can ever open the blob, and the failure may not last.
    case keyHandleDecodeFailed
}

// MARK: - SEWrapKeyStore

/// Reads and deletes the separate wrap-key handles of version 0x02 entries, written by release
/// 1.4.0. Nothing writes them any more: version 0x03 entries carry their own handle.
///
/// They are in the data-protection keychain under service `GnuPG-SEWrap`, account
/// `<fingerprint-lower>`. They have no `.userPresence` ACL, so reading one never prompts.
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

    /// The keychain read. Tests replace it to simulate failures that cannot be provoked.
    var copyMatching: @Sendable (CFDictionary) -> (OSStatus, CFTypeRef?) = { query in
        var item: CFTypeRef?
        // `&item` is a valid out-pointer for the duration of the call.
        let status = unsafe SecItemCopyMatching(query, &item)
        return (status, item)
    }

    public init(
        service: String = SEWrapKeyStore.defaultService,
        useDataProtectionKeychain: Bool = true
    ) {
        self.service = service
        self.useDataProtectionKeychain = useDataProtectionKeychain
    }

    /// The handle for `fingerprint`, or nil when there is none.
    ///
    /// Throws `handleReadFailed` for every other failure. The caller deletes the entry when the
    /// handle is missing, so "could not read" must never look like "missing".
    public func loadDataRepresentation(fingerprint: String) throws -> Data? {
        var query = baseQuery(fingerprint: fingerprint)
        query[kSecReturnData as String] = kCFBooleanTrue as Any
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        if !useDataProtectionKeychain {
            // Only the legacy keychain can prompt for an item without an ACL. Not set otherwise,
            // because a skipped item is reported as not found.
            query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUISkip
        }

        var status = OSStatus(errSecSuccess)
        var item: CFTypeRef?
        var attempts = 0
        // One retry: the keychain daemon can return errSecAuthFailed spuriously.
        repeat {
            (status, item) = copyMatching(query as CFDictionary)
            attempts += 1
        } while status == errSecAuthFailed && attempts < 2

        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else {
            throw SecureEnclaveWrapError.handleReadFailed(status)
        }
        guard let data = item as? Data else {
            throw SecureEnclaveWrapError.handleReadFailed(errSecInternalError)
        }
        return data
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
    public static let currentVersion: UInt8 = 0x03

    /// Release 1.4.0: the key handle is in `SEWrapKeyStore`, not in the blob.
    private static let separateHandleVersion: UInt8 = 0x02

    /// Every version byte there is or will be. All are control characters, which no typed
    /// passphrase starts with.
    private static let versions: ClosedRange<UInt8> = 0x01...0x1F

    /// Second byte of every blob. With the version byte it says "this is a
    /// wrapped blob, not a passphrase that happens to start with a control
    /// character." Every version has the same value here.
    private static let wrapMarker: UInt8 = 0x04

    /// version(1) || marker(1)
    private static let headerBytes = 2

    /// Size of the big-endian key-handle length field.
    private static let handleLengthBytes = 2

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

    /// Quick discriminator: does `blob` carry a version + marker byte?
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
        versions.contains(version) && marker == wrapMarker
    }

    // MARK: Wrap

    /// Wrap `passphrase` under a new SE key, whose handle is part of the
    /// returned blob. Nothing is saved. Generating the key does not prompt.
    ///
    /// The key is never reused: its access control is fixed at creation, so
    /// an old key would keep an old, possibly weaker, `policy`, or a
    /// biometric set that has since changed. `policy` maps to the same flags
    /// as the keychain entry, so a single LAContext can unlock both.
    ///
    /// Throws `enclaveUnavailable` on hardware without an SE — the
    /// caller falls back to non-wrapped storage.
    public static func wrap(
        passphrase: SecureBytes,
        fingerprint: String,
        policy: KeyPolicy
    ) throws -> Data {
        guard isAvailable else { throw SecureEnclaveWrapError.enclaveUnavailable }

        let seKey = try generateWrapKey(policy: policy)
        return try seal(
            passphrase: passphrase,
            fingerprint: fingerprint,
            to: seKey.publicKey,
            handle: seKey.dataRepresentation
        )
    }

    /// Encrypt `passphrase` to `sePublic` and assemble the blob. Software only.
    /// `handle` is the `dataRepresentation` of the private half.
    static func seal(
        passphrase: SecureBytes,
        fingerprint: String,
        to sePublic: MLKEM1024.PublicKey,
        handle: Data
    ) throws -> Data {
        guard !passphrase.isEmpty else {
            throw SecureEnclaveWrapError.sealedBoxFailed("empty passphrase")
        }
        guard let handleLength = UInt16(exactly: handle.count), handleLength > 0 else {
            throw SecureEnclaveWrapError.sealedBoxFailed("key handle is \(handle.count) bytes")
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
        //    row fails `open` (tag mismatch) instead of decrypting.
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

        // 4. Assemble the blob, see "Blob layout" above.
        var out = Data([currentVersion, wrapMarker])
        out.append(UInt8(handleLength >> 8))
        out.append(UInt8(handleLength & 0xFF))
        out.append(handle)
        out.append(encapsulation.encapsulated)
        out.append(combined)
        // Entries are read back into `SecureBytes`, which cannot hold more than this.
        guard out.count <= SecureBytes.maxLength else {
            throw SecureEnclaveWrapError.sealedBoxFailed("passphrase too long to save")
        }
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

        // Only a version 0x02 blob needs the separate handle. Without it the blob can never be
        // opened.
        guard let rep = try parts.handle
            ?? store.loadDataRepresentation(fingerprint: fingerprint)
        else {
            throw SecureEnclaveWrapError.missingWrapKey
        }

        let seKey: SecureEnclave.MLKEM1024.PrivateKey
        do {
            seKey = try SecureEnclave.MLKEM1024.PrivateKey(
                dataRepresentation: rep,
                authenticationContext: context
            )
        } catch {
            log.error("SE key handle decode failed: \(describe(error), privacy: .public)")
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
        /// nil in a version 0x02 blob, whose handle is in `SEWrapKeyStore`.
        let handle: Data?
        let encapsulated: Data
        let sealed: AES.GCM.SealedBox
    }

    /// Split `blob` into its fields, rejecting unknown versions and bad layouts.
    static func parse(_ blob: Data) throws -> BlobParts {
        guard let version = blob.first else { throw SecureEnclaveWrapError.malformedBlob }
        guard version == currentVersion || version == separateHandleVersion else {
            throw SecureEnclaveWrapError.unsupportedVersion(version)
        }
        guard isWrapped(blob) else { throw SecureEnclaveWrapError.malformedBlob }

        var body = blob.dropFirst(headerBytes)
        let handle = version == currentVersion ? try takeHandle(from: &body) : nil
        // AES-GCM overhead (12 nonce + 16 tag) + at least one byte of passphrase:
        // `SecureBytes(copying:)` traps on an empty plaintext.
        guard body.count >= encapsulatedBytes + 28 + 1 else {
            throw SecureEnclaveWrapError.malformedBlob
        }
        do {
            return BlobParts(
                handle: handle,
                encapsulated: Data(body.prefix(encapsulatedBytes)),
                sealed: try AES.GCM.SealedBox(combined: body.dropFirst(encapsulatedBytes))
            )
        } catch {
            throw SecureEnclaveWrapError.malformedBlob
        }
    }

    /// Remove the length-prefixed key handle from the front of `body` and return it.
    private static func takeHandle(from body: inout Data) throws -> Data {
        let length = body.prefix(handleLengthBytes).reduce(0) { $0 << 8 | Int($1) }
        let rest = body.dropFirst(handleLengthBytes)
        guard length > 0, rest.count >= length else {
            throw SecureEnclaveWrapError.malformedBlob
        }
        body = rest.dropFirst(length)
        return Data(rest.prefix(length))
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
        } catch where isKeyRefused(error) {
            log.error("SE refused the key; the entry can never be opened")
            throw SecureEnclaveWrapError.authenticationFailed
        } catch {
            log.error("SE decapsulation failed: \(describe(error), privacy: .public)")
            throw SecureEnclaveWrapError.keyUseFailed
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

    /// Delete the separate key handle of a version 0x02 entry. Idempotent.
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

    /// Whether `error` is the enclave refusing the key itself, which no retry can fix. The code
    /// has no public name. Every other error may be temporary, so it must not cost the user
    /// their saved passphrase.
    private static func isKeyRefused(_ error: any Error) -> Bool {
        let error = error as NSError
        return error.domain == LAError.errorDomain && error.code == -1009
    }

    /// Domain and code only: they carry nothing about the user or the key.
    private static func describe(_ error: any Error) -> String {
        let error = error as NSError
        return "\(error.domain) \(error.code)"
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
