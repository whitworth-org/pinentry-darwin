// SPDX-License-Identifier: MIT
// Copyright 2026 Ryan Whitworth.
//
// KeychainStore: a thin wrapper over the macOS Security framework that mirrors
// the layout used by pinentry-mac so existing Keychain entries keep working.
//
// Wire-compatible attributes (see /Users/rwhitworth/Development/pinentry/macosx/
// KeychainSupport.m:28–148):
//   kSecClass       = kSecClassGenericPassword
//   kSecAttrService = "GnuPG"           (configurable for tests only)
//   kSecAttrAccount = <fingerprint>
//   kSecAttrLabel   = <user-id>         (visible in Keychain Access)
//
// HARDENING (review H1 + KC-1 / KC-2 / SL-2 / SL-3 / FV-1):
// The legacy file-based keychain enforces a same-user-with-default-ACL
// policy: any process running as the same user can read after the user
// granted access once. For a passphrase-handling daemon that's a real
// problem — a malicious sibling app can read the cache without prompting,
// and (combined with no fingerprint validation prior to review M3) plant
// entries the user's gpg-agent will silently consume.
//
// New writes therefore go to the modern data-protection keychain
// (kSecUseDataProtectionKeychain=true) with TWO factors of protection:
//   1. Code-signature ACL — only an app with the same Team ID + Bundle ID
//      can read the entry (data-protection backend default).
//   2. .userPresence access-control flag — every read demands a fresh
//      Touch ID / device-passcode confirmation. Combined with (1) this is
//      the cardholder-presence guarantee the H1 review prescribed.
// Plus `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (no read while
// locked, no iCloud sync) and `kSecAttrSynchronizable=false`.
//
// Lookup tries the data-protection keychain first; if the entry is missing
// we probe the legacy keychain (where pinentry-mac and pre-H1 builds wrote)
// and serve it READ-ONLY on hit (KC-12). We do NOT promote it into the
// data-protection/SE store and do NOT delete it: the legacy file keychain
// is writable by any same-user process, so promoting would launder a
// planted entry into the trusted store. This matches the documented
// contract ("Reads existing pinentry-mac Keychain entries … no migration").
//
// Ad-hoc-signed binaries (swift run, locally re-signed copies, third-party
// rebuilds) cannot establish a stable application-identifier and so
// data-protection writes return `errSecMissingEntitlement`. We DO NOT
// silently fall back — the H1 attack model (legacy ACL = any-same-user)
// would be fully restored if we did. Instead we throw
// `KeychainStoreError.degradedNoEntitlement`; the UI is responsible for
// surfacing the condition to the user (warning badge + log) before any
// "Save in Keychain" tick takes effect. Legacy-keychain reads (for
// pre-H1 migration) are still attempted on lookup; that path is read-only,
// and we log the degraded posture exactly once per process via
// `KeychainStore.degradedPostureObserved`.
//
// The `useDataProtectionKeychain` flag exists so tests (which run as a
// `swift test` binary that may not have a stable signing identity) can
// stay on the legacy path without hitting errSecMissingEntitlement.

import Foundation
public import LocalAuthentication
import Security
public import SecureMemory
import os

// MARK: - Logger

/// One-shot guard so the missing-entitlement degraded-posture log fires
/// at most once per process. After the first occurrence the application
/// posture (`degradedPostureObserved`) is the authoritative signal and
/// the UI surfaces it; further log spam adds no value.
private let entitlementLogFlag = OSAllocatedUnfairLock<Bool>(initialState: false)

/// Sibling of `entitlementLogFlag` for the Secure-Enclave-unavailable
/// downgrade (FV-2). When the SE is unavailable at store time the
/// passphrase is filed under only the keychain ACL (no SE wrap); this is
/// a weaker posture than the SE-wrapped default and the UI / operator
/// must be able to observe it via `KeychainStore.secureEnclaveDowngradeObserved`.
/// Monotonic per process; the log fires at most once.
private let seDowngradeLogFlag = OSAllocatedUnfairLock<Bool>(initialState: false)

private let keychainLogger = Logger(
    subsystem: "org.whitworth.pinentry-darwin",
    category: "keychain"
)

// MARK: - Errors

public enum KeychainStoreError: Error, Equatable {
    /// An unexpected `OSStatus` was returned by the Security framework.
    /// `errSecItemNotFound` is NOT surfaced here — `lookup` returns nil and
    /// `clear` swallows it.
    case unexpectedStatus(OSStatus)

    /// The user denied keychain access (errSecUserCanceled).
    case userCanceled

    /// The data-protection keychain rejected the operation with
    /// `errSecMissingEntitlement` (-34018). This is the failure mode for
    /// ad-hoc-signed binaries that lack a stable application-identifier.
    /// We throw rather than silently fall back to the weaker legacy
    /// backend (KC-2): the UI MUST surface this so the user understands
    /// that "Save in Keychain" is not available with the current
    /// signing posture.
    case degradedNoEntitlement

    /// Building the in-process AccessControl for a `.userPresence`-gated
    /// write failed (KC-1). Wraps the underlying `CFError` description for
    /// diagnostic logging.
    case accessControlFailed(String)
}

// MARK: - KeychainStore

public struct KeychainStore: Sendable {

    /// Process-wide flag set the first time the data-protection keychain
    /// rejects an operation with `errSecMissingEntitlement` (FV-1). The UI
    /// reads this to render a "running in degraded posture" badge so the
    /// user knows the ad-hoc binary cannot use the hardened keychain
    /// backend. Production Developer-ID builds never trip this.
    public static var degradedPostureObserved: Bool {
        entitlementLogFlag.withLock { $0 }
    }

    /// Process-wide flag set the first time a `store` falls back to writing
    /// the passphrase unwrapped because the Secure Enclave was unavailable
    /// (FV-2). In this posture the keychain ACL is the only confidentiality
    /// boundary — there is no SE-wrap layer. Mirrors
    /// `degradedPostureObserved` so the UI can surface a downgrade badge.
    /// Pre-T2 Intel Macs (no SE) trip this on every save; Apple Silicon and
    /// T2 Macs never do.
    public static var secureEnclaveDowngradeObserved: Bool {
        seDowngradeLogFlag.withLock { $0 }
    }

    /// Service name. Production code uses the default "GnuPG" (the value
    /// pinentry-mac writes). Tests inject a unique service so they can run
    /// against the developer's keychain without colliding with real entries.
    private let service: String

    /// When true, new writes target the modern data-protection keychain
    /// with `.userPresence` AccessControl (KC-1). When false, all
    /// operations go to the legacy file-based keychain (matches
    /// pinentry-mac's wire-compatible layout exactly) and no AccessControl
    /// is applied.
    ///
    /// Tests pass `false` explicitly to pin themselves on the legacy
    /// backend regardless of the host's signing posture. Production code
    /// uses the default (true).
    private let useDataProtectionKeychain: Bool

    /// When true (the default for production), data-protection writes
    /// include `SecAccessControlCreateWithFlags(.userPresence)` so every
    /// read triggers a Touch ID / device-passcode prompt. Disable only for
    /// integration tests that need to round-trip without biometric
    /// hardware; the default is the secure choice.
    private let requireUserPresence: Bool

    /// When true (default in production), passphrase bytes are wrapped
    /// under a per-fingerprint Secure Enclave key before being written
    /// to `kSecValueData`. Lookup peeks the version byte and unwraps
    /// transparently. Pre-T2 Intel Macs lack an SE; `SecureEnclaveWrap.
    /// isAvailable` is the runtime gate that turns wrapping into a no-op
    /// in that case (the entry still gets the `.userPresence` ACL).
    ///
    /// Tests pass `false` to keep round-trips deterministic and avoid
    /// needing biometric hardware for unit tests.
    private let useSecureEnclaveWrap: Bool

    /// Backing store for the per-fingerprint SE key
    /// `dataRepresentation`. Injectable so tests can use an ephemeral
    /// UserDefaults suite.
    private let seWrapStore: SEWrapKeyStore

    public init(
        service: String = "GnuPG",
        useDataProtectionKeychain: Bool = true,
        requireUserPresence: Bool = true,
        useSecureEnclaveWrap: Bool = true,
        seWrapStore: SEWrapKeyStore = SEWrapKeyStore()
    ) {
        self.service = service
        self.useDataProtectionKeychain = useDataProtectionKeychain
        self.requireUserPresence = requireUserPresence
        self.useSecureEnclaveWrap = useSecureEnclaveWrap
        self.seWrapStore = seWrapStore
    }

    // MARK: Lookup

    /// Look up the passphrase for `fingerprint`.
    ///
    /// Returns nil on `errSecItemNotFound` from BOTH backends. Throws
    /// `KeychainStoreError.userCanceled` if the user denies an access prompt.
    /// Any other non-zero status throws `.unexpectedStatus`.
    ///
    /// When `useDataProtectionKeychain` is true and a hit comes from the
    /// legacy backend, the value is served READ-ONLY (KC-12): it is
    /// returned for use but NOT promoted into the data-protection/SE store
    /// and NOT deleted. Promoting would launder a same-user-writable legacy
    /// entry into the trusted store; the documented contract is read
    /// compatibility, not migration.
    ///
    /// `context`: optional pre-configured `LAContext` carrying a
    /// `SETDESC`-derived `localizedReason`. When non-nil it is passed as
    /// `kSecUseAuthenticationContext` so the Touch ID sheet displays the
    /// caller-supplied reason instead of the system default. The same
    /// context is then used for the SE unwrap, to avoid a second prompt.
    public func lookup(
        fingerprint: String,
        policy: KeyPolicy? = nil,
        context: LAContext? = nil
    ) throws -> SecureBytes? {
        let resolvedPolicy = policy ?? defaultPolicy
        // 1. Try the configured primary backend. If the data-protection
        //    keychain rejects with errSecMissingEntitlement (ad-hoc dev
        //    build), record the degraded posture (FV-1) and probe the
        //    legacy backend read-only — no fallback write.
        do {
            if let lookup = try rawLookupWithAttrs(
                fingerprint: fingerprint,
                dataProtection: useDataProtectionKeychain,
                context: context
            ) {
                if let expired = expireIfStale(
                    fingerprint: fingerprint,
                    creationDate: lookup.creationDate,
                    policy: resolvedPolicy
                ), expired {
                    return nil
                }
                return try unwrapIfNeeded(
                    bytes: lookup.bytes,
                    fingerprint: fingerprint,
                    context: context
                )
            }
        } catch KeychainStoreError.unexpectedStatus(let s)
            where s == errSecMissingEntitlement && useDataProtectionKeychain
        {
            recordDegradedPosture(operation: "lookup", status: s)
            // Read-only legacy probe. We do NOT migrate from the legacy
            // backend in this branch because migration would require a
            // data-protection write, which is exactly what we just learned
            // we cannot perform. Returning the legacy bytes lets the user
            // continue to use the cached passphrase even on an ad-hoc
            // build, while the UI's degraded-posture badge tells them
            // why "Save in Keychain" is unavailable for new entries.
            if let lookup = try rawLookupWithAttrs(
                fingerprint: fingerprint,
                dataProtection: false,
                context: nil
            ) {
                if let expired = expireIfStale(
                    fingerprint: fingerprint,
                    creationDate: lookup.creationDate,
                    policy: resolvedPolicy
                ), expired {
                    return nil
                }
                return try unwrapIfNeeded(
                    bytes: lookup.bytes,
                    fingerprint: fingerprint,
                    context: context
                )
            }
            return nil
        }
        // 2. Read-only legacy compatibility (KC-12). When primary is
        //    data-protection, also probe the legacy file-based keychain
        //    (where pinentry-mac writes and where pre-H1 pinentry-darwin
        //    builds wrote). On hit, RETURN the value for use but do NOT
        //    promote it into the data-protection/SE store and do NOT
        //    delete it.
        //
        // The previous behaviour re-`store`d the legacy bytes into the
        // hardened store and deleted the legacy entry. The legacy
        // file-based keychain is writable by any same-user process, so a
        // planted entry got laundered into the trusted store and returned
        // to gpg-agent as if it had passed the hardened-store ACL. This
        // contradicted the documented contract ("Reads existing
        // pinentry-mac Keychain entries … no migration", README:29). We
        // now honour that contract: legacy entries are read-only
        // compatibility, never promoted.
        //
        // The probe uses `try?` rather than `try` so any ACL prompt or
        // auth failure on the legacy backend is swallowed silently. The
        // legacy file-based keychain ignores `kSecUseAuthenticationUISkip`
        // and prompts whenever an ACL doesn't recognize the calling app's
        // code identity — exactly the scenario for ad-hoc dev binaries
        // and for entries written by pinentry-mac. A noisy prompt during
        // cache lookup defeats the "fast path" cache promise; silent
        // failure means "no usable legacy entry, fall through to the
        // GETPIN dialog."
        if useDataProtectionKeychain,
           let legacyBytes = try? rawLookup(
               fingerprint: fingerprint,
               dataProtection: false,
               context: nil
           )
        {
            keychainLogger.info("served read-only legacy keychain entry; not promoted to data-protection store")
            return legacyBytes
        }
        return nil
    }

    /// Inspect the version and marker bytes on a freshly-read keychain
    /// payload. Wrapped → unwrap via SE. Otherwise → return as-is
    /// (legacy pinentry-mac / pre-Tier-3 entry; left intact until the
    /// next store cycle re-wraps).
    ///
    /// Returns nil when a wrapped blob is unusable (auth failed, SE key
    /// missing, layout malformed, version unsupported). The caller
    /// treats nil as a cache miss so the next GETPIN re-prompts.
    private func unwrapIfNeeded(
        bytes: SecureBytes,
        fingerprint: String,
        context: LAContext?
    ) throws -> SecureBytes? {
        // Wrapping is only disabled by tests, which then read the raw row.
        guard useSecureEnclaveWrap else { return bytes }
        guard SecureEnclaveWrap.isWrapped(bytes) else { return bytes }

        // Build a context if the caller did not supply one. Bare default
        // reason; the AssuanLoop normally supplies a SETDESC-derived
        // string via the LAContext it threads in.
        let ctx = context ?? LAContext()

        do {
            // The blob is ciphertext (isWrapped), so this Data copy is not a secret.
            let blob = Data(bytes.withSpan { span in (0..<span.count).map { span[$0] } })
            return try SecureEnclaveWrap.unwrap(
                blob: blob,
                fingerprint: fingerprint,
                context: ctx,
                store: seWrapStore
            )
        } catch SecureEnclaveWrapError.enclaveUnavailable,
                SecureEnclaveWrapError.userNotAuthenticated {
            // The entry is intact but cannot be opened right now. Keep it, and never pass the
            // wrapped bytes to gpg-agent as if they were the passphrase.
            return nil
        } catch SecureEnclaveWrapError.keyHandleDecodeFailed {
            // SL-5: the wrap-key HANDLE was rejected by the SE
            // (corrupt bytes, foreign-SE handle, re-enrollment). The
            // user's real keychain row is intact and may still be
            // recoverable once a fresh wrap key is generated on the next
            // store. Drop ONLY the regenerable wrap key — do NOT delete
            // the keychain row (the prior code path deleted the row,
            // destroying a still-good cached entry on a handle-decode
            // miss). Return nil so the next GETPIN re-prompts; the
            // subsequent store re-wraps under a fresh handle.
            keychainLogger.error("SE wrap-key handle decode failed; dropping wrap key only, keychain row preserved")
            SecureEnclaveWrap.deleteWrapKey(fingerprint: fingerprint, store: seWrapStore)
            return nil
        } catch SecureEnclaveWrapError.authenticationFailed,
                SecureEnclaveWrapError.missingWrapKey,
                SecureEnclaveWrapError.malformedBlob,
                SecureEnclaveWrapError.unsupportedVersion {
            // Treat any "this cached blob is unusable" failure as a
            // cache miss and clean up so the next GETPIN re-prompts.
            // Best-effort cleanup: failures inside `clear` are
            // swallowed (idempotent).
            keychainLogger.error("SE unwrap failed; dropping stale entry")
            try? clear(fingerprint: fingerprint)
            return nil
        }
    }

    // MARK: Store

    /// Insert or update the passphrase entry for `fingerprint` in the
    /// configured primary backend (data-protection keychain by default).
    ///
    /// If `label` is nil the service name ("GnuPG") is used (matches
    /// KeychainSupport.m:46-47).
    ///
    /// `policy` chooses the ACL strictness applied via
    /// `SecAccessControlCreateWithFlags`. Pass nil to inherit
    /// `KeychainStore.defaultPolicy` (`.userPresence` +
    /// `whenUnlockedThisDeviceOnly`, matching legacy behaviour).
    ///
    /// Throws `KeychainStoreError.degradedNoEntitlement` when the
    /// data-protection backend rejects with `errSecMissingEntitlement`
    /// (ad-hoc-signed binary). The store DOES NOT silently fall back to
    /// the legacy backend (KC-2) — the caller MUST surface the condition.
    public func store(
        fingerprint: String,
        label: String?,
        passphrase: SecureBytes,
        policy: KeyPolicy? = nil
    ) throws {
        let resolvedPolicy = policy ?? defaultPolicy
        // SE wrap path: wrap the passphrase under the per-fingerprint
        // Secure Enclave key, then store the resulting blob in the
        // keychain. On hardware without an SE, fall through to the
        // legacy unwrapped path (the `.userPresence` ACL is the only
        // confidentiality boundary in that mode).
        if useSecureEnclaveWrap && SecureEnclaveWrap.isAvailable {
            do {
                try storeWrapped(
                    fingerprint: fingerprint,
                    label: label,
                    passphrase: passphrase,
                    policy: resolvedPolicy
                )
                return
            } catch SecureEnclaveWrapError.enclaveUnavailable {
                // Race: isAvailable returned true but generation failed.
                // Fall through to legacy storage and surface the downgrade.
                recordSecureEnclaveDowngrade(reason: "enclave unavailable at write")
            } catch SecureEnclaveWrapError.handleStoreFailed(let status) {
                // Same keychain, same failure modes as the entry itself: report a missing
                // entitlement as the degraded posture, and never save an unreadable blob.
                try translateWriteStatus(
                    status, dataProtection: useDataProtectionKeychain, op: "wrap-key"
                )
            }
        } else if useSecureEnclaveWrap {
            // SE wrap requested but the chip is absent (pre-T2 Intel).
            // FV-2: this is a silent confidentiality downgrade — record
            // it so the UI / operator can observe the weaker posture.
            recordSecureEnclaveDowngrade(reason: "Secure Enclave not present on this host")
        }
        try rawStore(
            fingerprint: fingerprint,
            label: label,
            passphrase: passphrase,
            dataProtection: useDataProtectionKeychain,
            policy: resolvedPolicy
        )
    }

    /// Wrap `passphrase` under a new Secure Enclave key and write the blob.
    ///
    /// The key is saved before the blob. If writing the blob fails, any earlier entry is still
    /// in the keychain, so its key is put back: without it that entry could never be opened.
    private func storeWrapped(
        fingerprint: String,
        label: String?,
        passphrase: SecureBytes,
        policy: KeyPolicy
    ) throws {
        let previousKey = seWrapStore.loadDataRepresentation(fingerprint: fingerprint)
        let wrapped = try SecureEnclaveWrap.wrap(
            passphrase: passphrase,
            fingerprint: fingerprint,
            policy: policy,
            store: seWrapStore
        )
        do {
            try rawStore(
                fingerprint: fingerprint,
                label: label,
                passphrase: SecureBytes(Array(wrapped)),
                dataProtection: useDataProtectionKeychain,
                policy: policy
            )
        } catch {
            restoreWrapKey(previousKey, fingerprint: fingerprint)
            throw error
        }
    }

    /// Undo a wrap-key replacement. Failure is only logged, so that the caller can report the
    /// write error that led here.
    private func restoreWrapKey(_ previousKey: Data?, fingerprint: String) {
        guard let previousKey else {
            seWrapStore.remove(fingerprint: fingerprint)
            return
        }
        do {
            try seWrapStore.store(dataRepresentation: previousKey, fingerprint: fingerprint)
        } catch {
            keychainLogger.error(
                "previous wrap key not restored: \(String(describing: error), privacy: .public)")
        }
    }

    /// Policy applied when the caller does not provide one. Always the
    /// legacy default so callers that have not adopted the policy API
    /// see byte-identical keychain entries to the pre-Tier-2 build.
    public var defaultPolicy: KeyPolicy { .legacyDefault }

    // MARK: Clear

    /// Delete the entry for `fingerprint`. Idempotent: missing entries are
    /// not an error. When the primary is the data-protection keychain we
    /// also best-effort delete from the legacy keychain so a stale
    /// pre-migration entry doesn't survive (KC-6: `try?` here means
    /// synchronizable / ACL-locked entries that decline the delete are
    /// tolerated; idempotent clear is the contract).
    public func clear(fingerprint: String) throws {
        // Drop the SE wrap key first: without it the blob cannot be decrypted, even if
        // deleting the row below fails. Safe to call when no SE key exists.
        SecureEnclaveWrap.deleteWrapKey(fingerprint: fingerprint, store: seWrapStore)
        try rawClear(fingerprint: fingerprint, dataProtection: useDataProtectionKeychain)
        if useDataProtectionKeychain {
            try? rawClear(fingerprint: fingerprint, dataProtection: false)
        }
    }

    // MARK: - Internal raw operations (one specific backend per call)

    /// Build the common subset of attributes used by every query against
    /// the chosen backend.
    private func baseQuery(
        fingerprint: String,
        dataProtection: Bool
    ) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String:              kSecClassGenericPassword,
            kSecAttrService as String:        service,
            kSecAttrAccount as String:        fingerprint,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        if dataProtection {
            query[kSecUseDataProtectionKeychain as String] = kCFBooleanTrue as Any
        }
        return query
    }

    /// Build the AccessControl object that gates data-protection reads on
    /// fresh user presence (KC-1). The access constant baked into the
    /// access-control object replaces the standalone kSecAttrAccessible —
    /// they cannot both be set. Returns nil if not requested.
    ///
    /// `policy` selects the biometry / accessibility combination. The
    /// store-wide `requireUserPresence` flag remains the master switch:
    /// false disables the ACL entirely (test path), true honours the
    /// per-call policy.
    private func makeAccessControl(policy: KeyPolicy) throws -> SecAccessControl? {
        guard requireUserPresence else { return nil }
        do {
            return try policy.makeSecAccessControl()
        } catch {
            throw KeychainStoreError.accessControlFailed(error.detail)
        }
    }

    /// Build the attributes used for an insert/update. Adds the data
    /// payload, the label, and either the AccessControl object (data
    /// protection + .userPresence) OR the standalone kSecAttrAccessible
    /// constant (legacy / non-presence-gated path).
    private func writeAttributes(
        label: String,
        data: CFData,
        dataProtection: Bool,
        accessControl: SecAccessControl?,
        policy: KeyPolicy
    ) -> [String: Any] {
        var attrs: [String: Any] = [
            kSecAttrLabel as String:          label,
            kSecValueData as String:          data,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        if dataProtection {
            attrs[kSecUseDataProtectionKeychain as String] = kCFBooleanTrue as Any
        }
        if let accessControl {
            // AccessControl bakes in the accessibility constant.
            attrs[kSecAttrAccessControl as String] = accessControl
        } else {
            attrs[kSecAttrAccessible as String] = policy.secAccessibility
        }
        return attrs
    }

    private func rawLookup(
        fingerprint: String,
        dataProtection: Bool,
        context: LAContext?
    ) throws -> SecureBytes? {
        var query = baseQuery(fingerprint: fingerprint, dataProtection: dataProtection)
        query[kSecReturnData as String] = kCFBooleanTrue as Any
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        // Critical: cache lookup MUST NOT silently block. With .userPresence
        // ACL on data-protection writes the system will present a Touch ID /
        // passcode sheet on read, which is the expected UX for a hardened
        // cache. We allow that prompt by not setting kSecUseAuthenticationUI
        // at all (the default is kSecUseAuthenticationUIAllow).
        //
        // When the caller supplies an `LAContext` we hand it in via
        // `kSecUseAuthenticationContext` so the Touch ID sheet displays
        // the SETDESC-derived `localizedReason` instead of the system
        // default. The system still owns the sheet; we only customize
        // its reason text.
        //
        // For the legacy migration probe, we DO request UISkip — the legacy
        // ACL prompt is the deadlock the original code path comment warned
        // about, and migration is opportunistic anyway.
        if !dataProtection {
            query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUISkip
        } else if let context {
            query[kSecUseAuthenticationContext as String] = context
        }

        var status = OSStatus(errSecSuccess)
        var item: CFTypeRef?

        // Mirrors KeychainSupport.m:110 (Apple radar://50789571): a single
        // retry on errSecAuthFailed sometimes succeeds — Apple's keychain
        // daemon returns that status spuriously on the first call.
        var attempts = 0
        repeat {
            item = nil
            status = unsafe SecItemCopyMatching(query as CFDictionary, &item)
            attempts += 1
        } while status == errSecAuthFailed && attempts < 2

        switch status {
        case errSecSuccess:
            break
        case errSecItemNotFound, errSecInteractionNotAllowed:
            // Both flow back as "cache miss" — InteractionNotAllowed is
            // the success path for the legacy UISkip suppression above.
            // For data-protection it would mean the .userPresence prompt
            // was declined or unavailable; treat as miss so the UI falls
            // through to GETPIN.
            return nil
        case errSecUserCanceled:
            throw KeychainStoreError.userCanceled
        default:
            throw KeychainStoreError.unexpectedStatus(status)
        }

        // SL-2: do NOT bridge through Swift `Data`. The Swift Data bridge
        // is copy-on-write over the CFData backing buffer; calling
        // `withUnsafeMutableBytes` triggers a COW allocation, so any
        // wipe through that view zeroes only the COW copy and never the
        // CFData backing the secret. Use the CFData APIs directly.
        guard let itemRef = item else {
            throw KeychainStoreError.unexpectedStatus(errSecInternalError)
        }
        guard CFGetTypeID(itemRef) == CFDataGetTypeID() else {
            throw KeychainStoreError.unexpectedStatus(errSecInternalError)
        }
        // SL-8: a zero-length entry would crash SecureBytes(copying:)'s
        // precondition. Treat zero-length stored payloads as "no useful
        // cache" rather than panic. The store path itself refuses
        // zero-length passphrases, but a hostile or corrupted pre-existing
        // keychain entry could carry one.
        //
        // CFData ref is owned by `item` / `itemRef`; releasing it returns
        // the bytes to the CF allocator pool unwiped (a known macOS
        // keychain reality outside our control). The fact that we never
        // bridged to Swift Data means at least no COW copy persists.
        return try Self.copySecureBytes(from: itemRef as! CFData)
    }

    /// Same as `rawLookup` but additionally returns the entry's
    /// `kSecAttrCreationDate` so the caller can enforce a cache TTL.
    /// Implemented as a separate function to avoid disturbing the
    /// well-tested rawLookup that the legacy migration probe relies on.
    struct LookupWithAttrs {
        let bytes: SecureBytes
        let creationDate: Date?
    }

    private func rawLookupWithAttrs(
        fingerprint: String,
        dataProtection: Bool,
        context: LAContext?
    ) throws -> LookupWithAttrs? {
        var query = baseQuery(fingerprint: fingerprint, dataProtection: dataProtection)
        query[kSecReturnData as String] = kCFBooleanTrue as Any
        query[kSecReturnAttributes as String] = kCFBooleanTrue as Any
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        if !dataProtection {
            query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUISkip
        } else if let context {
            query[kSecUseAuthenticationContext as String] = context
        }

        var status = OSStatus(errSecSuccess)
        var item: CFTypeRef?
        var attempts = 0
        repeat {
            item = nil
            status = unsafe SecItemCopyMatching(query as CFDictionary, &item)
            attempts += 1
        } while status == errSecAuthFailed && attempts < 2

        switch status {
        case errSecSuccess:
            break
        case errSecItemNotFound, errSecInteractionNotAllowed:
            return nil
        case errSecUserCanceled:
            throw KeychainStoreError.userCanceled
        default:
            throw KeychainStoreError.unexpectedStatus(status)
        }

        guard let itemRef = item,
              CFGetTypeID(itemRef) == CFDictionaryGetTypeID()
        else {
            throw KeychainStoreError.unexpectedStatus(errSecInternalError)
        }
        let dict = itemRef as! [String: Any]
        guard let cfData = dict[kSecValueData as String] as! CFData? else {
            throw KeychainStoreError.unexpectedStatus(errSecInternalError)
        }
        guard let secure = try Self.copySecureBytes(from: cfData) else { return nil }

        let creationDate = dict[kSecAttrCreationDate as String] as? Date
        return LookupWithAttrs(bytes: secure, creationDate: creationDate)
    }

    /// Copy the bytes of `cfData` into locked `SecureBytes`, or nil when empty.
    ///
    /// Empty and over-`SecureBytes.maxLength` payloads also yield nil: either can be planted
    /// in the same-user-writable legacy keychain, and `SecureBytes(copying:)` traps on both.
    static func copySecureBytes(from cfData: CFData) throws -> SecureBytes? {
        let length = CFDataGetLength(cfData)
        if length == 0 || length > SecureBytes.maxLength { return nil }
        guard let bytesPtr = unsafe CFDataGetBytePtr(cfData) else {
            throw KeychainStoreError.unexpectedStatus(errSecInternalError)
        }
        // `cfData` must outlive the copy: the optimizer may otherwise release it after
        // its last syntactic use, leaving `bytesPtr` dangling. `length` bytes are
        // readable at `bytesPtr` for as long as `cfData` is alive.
        return withExtendedLifetime(cfData) {
            unsafe SecureBytes(copying: UnsafeBufferPointer(start: bytesPtr, count: length))
        }
    }

    /// Return true if `creationDate + policy.cacheTTLSeconds < now`,
    /// after clearing the stale entry. Nil cacheTTLSeconds = no expiry
    /// (returns nil so the caller continues with the cached value).
    /// Nil creationDate = unknown age (treat as fresh).
    private func expireIfStale(
        fingerprint: String,
        creationDate: Date?,
        policy: KeyPolicy
    ) -> Bool? {
        guard let ttl = policy.cacheTTLSeconds, ttl > 0 else { return nil }
        guard let created = creationDate else { return false }
        let age = Date().timeIntervalSince(created)
        guard age >= TimeInterval(ttl) else { return false }
        keychainLogger.info("cache TTL expired (age=\(Int(age), privacy: .public)s ttl=\(ttl, privacy: .public)s); dropping entry")
        do {
            try clear(fingerprint: fingerprint)
        } catch {
            keychainLogger.error("TTL eviction delete failed: \(String(describing: error), privacy: .public)")
        }
        return true
    }

    /// Run `body` with a `CFData` that views `passphrase` in place, without copying.
    ///
    /// Throws `errSecParam` for an empty passphrase (SL-8: it would create a useless keychain
    /// entry and trap `SecureBytes(copying:)` on read-back). The `CFData` must not be retained
    /// past `body`: it does not own the bytes.
    private static func withCFData<R>(
        viewing passphrase: SecureBytes,
        _ body: (CFData) throws -> R
    ) throws -> R {
        // `kCFAllocatorNull` makes CF neither copy nor free the buffer, which stays valid
        // for the whole closure; `body` is the only code that can see the CFData.
        try unsafe passphrase.withUnsafeBytes { buf in
            guard buf.count > 0, let base = buf.baseAddress else {
                throw KeychainStoreError.unexpectedStatus(errSecParam)
            }
            guard let cfData = unsafe CFDataCreateWithBytesNoCopy(
                kCFAllocatorDefault, base, buf.count, kCFAllocatorNull
            ) else {
                throw KeychainStoreError.unexpectedStatus(errSecAllocate)
            }
            return try body(cfData)
        }
    }

    private func rawStore(
        fingerprint: String,
        label: String?,
        passphrase: SecureBytes,
        dataProtection: Bool,
        policy: KeyPolicy
    ) throws {
        let resolvedLabel = label ?? service

        // First check whether an entry already exists. We do not request
        // kSecReturnData here, only existence — that avoids the auth prompt
        // when we are about to overwrite.
        var probe = baseQuery(fingerprint: fingerprint, dataProtection: dataProtection)
            .merging([kSecMatchLimit as String: kSecMatchLimitOne]) { _, new in new }
        // Suppress the auth UI on the existence probe. With a
        // `.userPresence` ACL on the existing entry, SecItemCopyMatching
        // would otherwise prompt for Touch ID even though we are about
        // to overwrite the value — a redundant prompt on every store.
        // UISkip falls back to errSecInteractionNotAllowed which we
        // treat as "entry exists" via the existing switch below.
        if dataProtection {
            probe[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUISkip
        }

        var probeStatus = OSStatus(errSecSuccess)
        var attempts = 0
        repeat {
            probeStatus = SecItemCopyMatching(probe as CFDictionary, nil)
            attempts += 1
        } while probeStatus == errSecAuthFailed && attempts < 2

        // KC-2: probe itself can return errSecMissingEntitlement on an
        // ad-hoc binary. Translate to the typed degraded-posture error
        // before any write attempt.
        if probeStatus == errSecMissingEntitlement && dataProtection {
            recordDegradedPosture(operation: "store-probe", status: probeStatus)
            throw KeychainStoreError.degradedNoEntitlement
        }

        // KC-1: build the AccessControl up front so any failure reports
        // before we touch the keychain. nil for legacy / opt-out paths.
        let accessControl = dataProtection ? try makeAccessControl(policy: policy) : nil

        // SL-3: the CFData views the passphrase bytes in place (no copy), so
        // CFRelease on it does not leak unwiped cleartext into the CF
        // allocator pool. SecItem* APIs copy the bytes into their own
        // internal buffer (which is outside our control either way).
        try Self.withCFData(viewing: passphrase) { cfData in
            // Use the same probe (sans UISkip) as the identity query for
            // SecItemUpdate; the update key set must not include
            // kSecUseAuthenticationUI.
            let updateQuery = baseQuery(fingerprint: fingerprint, dataProtection: dataProtection)
                .merging([kSecMatchLimit as String: kSecMatchLimitOne]) { _, new in new }

            // errSecInteractionNotAllowed surfaces when the existence
            // probe was suppressed (UISkip + ACL-locked entry). The
            // entry exists from our perspective; route through the
            // update path. Same for errSecSuccess.
            let entryExists = probeStatus == errSecSuccess
                || probeStatus == errSecInteractionNotAllowed
            if entryExists {
                let attrs = writeAttributes(
                    label: resolvedLabel,
                    data: cfData,
                    dataProtection: dataProtection,
                    accessControl: accessControl,
                    policy: policy
                )
                var status = OSStatus(errSecSuccess)
                var tries = 0
                repeat {
                    status = SecItemUpdate(updateQuery as CFDictionary, attrs as CFDictionary)
                    tries += 1
                } while status == errSecAuthFailed && tries < 2
                try translateWriteStatus(status, dataProtection: dataProtection, op: "update")
            } else if probeStatus == errSecItemNotFound {
                // Add new. Merge identity attributes with write attrs.
                var add = baseQuery(fingerprint: fingerprint, dataProtection: dataProtection)
                for (k, v) in writeAttributes(
                    label: resolvedLabel,
                    data: cfData,
                    dataProtection: dataProtection,
                    accessControl: accessControl,
                    policy: policy
                ) {
                    add[k] = v
                }
                var status = OSStatus(errSecSuccess)
                var tries = 0
                repeat {
                    status = SecItemAdd(add as CFDictionary, nil)
                    tries += 1
                } while status == errSecAuthFailed && tries < 2
                try translateWriteStatus(status, dataProtection: dataProtection, op: "add")
            } else if probeStatus == errSecUserCanceled {
                throw KeychainStoreError.userCanceled
            } else {
                throw KeychainStoreError.unexpectedStatus(probeStatus)
            }
        }
    }

    private func rawClear(
        fingerprint: String,
        dataProtection: Bool
    ) throws {
        var query = baseQuery(fingerprint: fingerprint, dataProtection: dataProtection)
        // Clearing must not block on an ACL prompt: CLEARPASSPHRASE arrives
        // mid-Assuan-session and we must respond OK promptly. Only the legacy
        // keychain can prompt here. The data-protection keychain never does
        // (our access controls allow delete unconditionally), and it rejects
        // this key in SecItemDelete with errSecParam, deleting nothing.
        if !dataProtection {
            query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUISkip
        }

        var status = OSStatus(errSecSuccess)
        var attempts = 0
        repeat {
            status = SecItemDelete(query as CFDictionary)
            attempts += 1
        } while status == errSecAuthFailed && attempts < 2

        switch status {
        case errSecSuccess, errSecItemNotFound, errSecInteractionNotAllowed:
            return
        case errSecUserCanceled:
            throw KeychainStoreError.userCanceled
        case errSecMissingEntitlement where dataProtection:
            recordDegradedPosture(operation: "clear", status: status)
            // Idempotent contract: we can't delete what we can't see.
            return
        default:
            throw KeychainStoreError.unexpectedStatus(status)
        }
    }

    // MARK: Helpers

    private func translateWriteStatus(
        _ status: OSStatus,
        dataProtection: Bool,
        op: String
    ) throws {
        switch status {
        case errSecSuccess:
            return
        case errSecUserCanceled:
            throw KeychainStoreError.userCanceled
        case errSecMissingEntitlement where dataProtection:
            recordDegradedPosture(operation: "store-\(op)", status: status)
            throw KeychainStoreError.degradedNoEntitlement
        default:
            throw KeychainStoreError.unexpectedStatus(status)
        }
    }

    /// Set the process-wide degraded-posture flag and emit a single
    /// os_log line on first occurrence (FV-1). Subsequent calls are
    /// silent — the UI has already been told via
    /// `KeychainStore.degradedPostureObserved`.
    private func recordDegradedPosture(operation: String, status: OSStatus) {
        let firstTime = entitlementLogFlag.withLock { state -> Bool in
            let was = state
            state = true
            return !was
        }
        if firstTime {
            keychainLogger.error("""
                Data-protection keychain refused \(operation, privacy: .public): \
                OSStatus=\(status, privacy: .public). \
                Binary lacks application-identifier entitlement (typical for \
                ad-hoc-signed builds). Degraded posture: cached writes are \
                disabled, only legacy reads continue. UI should surface this \
                via KeychainStore.degradedPostureObserved.
                """)
        }
    }

    /// Set the process-wide SE-downgrade flag and emit a single os_log
    /// line on first occurrence (FV-2). Mirrors `recordDegradedPosture`.
    /// Subsequent calls are silent — the UI reads
    /// `KeychainStore.secureEnclaveDowngradeObserved`.
    private func recordSecureEnclaveDowngrade(reason: String) {
        let firstTime = seDowngradeLogFlag.withLock { state -> Bool in
            let was = state
            state = true
            return !was
        }
        if firstTime {
            keychainLogger.error("""
                Storing passphrase WITHOUT Secure-Enclave wrap: \(reason, privacy: .public). \
                The keychain ACL is now the only confidentiality boundary for \
                this entry. UI should surface this via \
                KeychainStore.secureEnclaveDowngradeObserved.
                """)
        }
    }
}
