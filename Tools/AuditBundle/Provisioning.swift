// SPDX-License-Identifier: MIT
// Copyright 2026 Ryan Whitworth.
//
// Provisioning.swift — checks that a release bundle can use the
// data-protection keychain and that macOS will agree to launch it.
//
// The keychain entitlements are restricted: macOS kills a process that
// claims them unless the bundle embeds a provisioning profile that
// authorises the same app, team and signing certificate. Notarization
// does not catch a mismatch, so the audit has to.

import Foundation

let applicationIdentifierKey = "com.apple.application-identifier"
let teamIdentifierKey = "com.apple.developer.team-identifier"
let keychainAccessGroupsKey = "keychain-access-groups"

/// The app and team a release must be signed as.
struct ReleaseIdentity {
    let team: String
    let bundleIdentifier: String

    var applicationIdentifier: String { "\(team).\(bundleIdentifier)" }
}

/// The parts of a provisioning profile the audit relies on.
struct ProvisioningProfile {
    let entitlements: [String: Any]
    let certificates: [Data]
    let expirationDate: Date
    let provisionsAllDevices: Bool

    /// Returns nil when `plist` lacks a field every profile carries.
    init?(plist: [String: Any]) {
        guard let entitlements = plist["Entitlements"] as? [String: Any],
              let certificates = plist["DeveloperCertificates"] as? [Data],
              let expirationDate = plist["ExpirationDate"] as? Date else {
            return nil
        }
        self.entitlements = entitlements
        self.certificates = certificates
        self.expirationDate = expirationDate
        self.provisionsAllDevices = plist["ProvisionsAllDevices"] as? Bool ?? false
    }
}

func checkProvisioning(
    _ paths: BundlePaths,
    identity: ReleaseIdentity,
    _ findings: inout Findings
) {
    // Only the signed copy counts here: the source file says nothing about
    // what this bundle was signed with.
    checkKeychainEntitlements(
        loadEmbeddedEntitlements(paths) ?? [:], identity: identity, &findings)

    guard FileManager.default.fileExists(atPath: paths.embeddedProfile) else {
        findings.fail("release requires a provisioning profile at \(paths.embeddedProfile)")
        return
    }
    guard let profile = loadProfile(atPath: paths.embeddedProfile) else {
        findings.fail("could not decode provisioning profile \(paths.embeddedProfile)")
        return
    }
    checkProfile(profile, identity: identity, now: Date(), &findings)

    guard let certificate = signingCertificate(ofBundle: paths.bundle) else {
        findings.fail("could not read the signing certificate from \(paths.bundle)")
        return
    }
    if !profile.certificates.contains(certificate) {
        findings.fail("provisioning profile does not include the signing certificate")
    }
}

/// The signed entitlements must name this app, and no keychain group but its own.
func checkKeychainEntitlements(
    _ entitlements: [String: Any],
    identity: ReleaseIdentity,
    _ findings: inout Findings
) {
    let appID = identity.applicationIdentifier
    expect(entitlements, applicationIdentifierKey, appID, in: "signed entitlement", &findings)
    expect(entitlements, teamIdentifierKey, identity.team, in: "signed entitlement", &findings)
    let groups = entitlements[keychainAccessGroupsKey] as? [String] ?? []
    if groups != [appID] {
        findings.fail(
            "signed entitlement \(keychainAccessGroupsKey) must be ['\(appID)'], got \(groups)")
    }
}

/// The profile must authorise this app on every Mac, and must not have expired.
func checkProfile(
    _ profile: ProvisioningProfile,
    identity: ReleaseIdentity,
    now: Date,
    _ findings: inout Findings
) {
    let appID = identity.applicationIdentifier
    let granted = profile.entitlements
    expect(granted, applicationIdentifierKey, appID, in: "provisioning profile", &findings)
    expect(granted, teamIdentifierKey, identity.team, in: "provisioning profile", &findings)
    let groups = granted[keychainAccessGroupsKey] as? [String] ?? []
    if !groups.contains(appID) && !groups.contains("\(identity.team).*") {
        findings.fail(
            "provisioning profile does not allow keychain group '\(appID)', got \(groups)")
    }
    if !profile.provisionsAllDevices {
        findings.fail(
            "provisioning profile is limited to listed devices; use a Developer ID profile")
    }
    if profile.expirationDate <= now {
        findings.fail("provisioning profile expired on \(profile.expirationDate)")
    }
}

private func expect(
    _ plist: [String: Any],
    _ key: String,
    _ expected: String,
    in source: String,
    _ findings: inout Findings
) {
    let actual = plist[key] as? String ?? "absent"
    if actual != expected {
        findings.fail("\(source) \(key) must be '\(expected)', got '\(actual)'")
    }
}

/// Decode a profile, which is a property list inside a CMS signature.
func loadProfile(atPath path: String) -> ProvisioningProfile? {
    guard let decoded = try? runProcess("/usr/bin/security", ["cms", "-D", "-i", path]),
          decoded.didSucceed,
          let raw = try? parsePropertyList(Data(decoded.stdout.utf8)),
          let plist = raw as? [String: Any] else {
        return nil
    }
    return ProvisioningProfile(plist: plist)
}

/// The DER certificate that signed the bundle, or nil if it has none (ad hoc or unsigned).
private func signingCertificate(ofBundle bundle: String) -> Data? {
    let fm = FileManager.default
    let directory = fm.temporaryDirectory.appendingPathComponent("audit-certs-\(UUID().uuidString)")
    defer { try? fm.removeItem(at: directory) }
    // codesign writes the chain as <prefix>0, <prefix>1, …; the signer comes first.
    let prefix = directory.appendingPathComponent("cert").path
    do {
        try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        _ = try runProcess("/usr/bin/codesign", ["-d", "--extract-certificates=\(prefix)", bundle])
        return try Data(contentsOf: URL(fileURLWithPath: prefix + "0"))
    } catch {
        return nil
    }
}
