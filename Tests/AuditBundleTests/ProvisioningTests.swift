// SPDX-License-Identifier: MIT
// Copyright 2026 Ryan Whitworth.
//
// ProvisioningTests — the audit must reject any release whose signature,
// entitlements and provisioning profile disagree, because macOS kills
// such an app at launch. Runs against the profile and entitlements that
// `make sign` uses, so a bad edit to either fails here, before a release.

import Foundation
import XCTest

@testable import audit_bundle

final class ProvisioningTests: XCTestCase {

    private static let repoRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    private static let profileURL = repoRoot
        .appendingPathComponent("App/pinentry-darwin.provisionprofile")

    private let identity = ReleaseIdentity(
        team: "KHJA84J3YW", bundleIdentifier: "org.whitworth.pinentry-darwin")
    private let appID = "KHJA84J3YW.org.whitworth.pinentry-darwin"

    private func committedEntitlements() throws -> [String: Any] {
        let url = Self.repoRoot.appendingPathComponent("App/pinentry-darwin.entitlements")
        return try XCTUnwrap(parsePropertyList(Data(contentsOf: url)) as? [String: Any])
    }

    private func profile(
        entitlements: [String: Any] = [:],
        allDevices: Bool = true,
        expires: Date = .distantFuture
    ) throws -> ProvisioningProfile {
        let granted: [String: Any] = [
            applicationIdentifierKey: appID,
            teamIdentifierKey: "KHJA84J3YW",
            keychainAccessGroupsKey: ["KHJA84J3YW.*"],
        ]
        return try XCTUnwrap(ProvisioningProfile(plist: [
            "Entitlements": granted.merging(entitlements) { $1 },
            "DeveloperCertificates": [Data()],
            "ExpirationDate": expires,
            "ProvisionsAllDevices": allDevices,
        ]))
    }

    private func profileFindings(_ profile: ProvisioningProfile, now: Date = Date()) -> [String] {
        var findings = Findings()
        checkProfile(profile, identity: identity, now: now, &findings)
        return findings.reasons
    }

    private func entitlementFindings(_ changes: [String: Any]) throws -> [String] {
        var findings = Findings()
        let entitlements = try committedEntitlements().merging(changes) { $1 }
        checkKeychainEntitlements(entitlements, identity: identity, &findings)
        return findings.reasons
    }

    private func assertOne(
        _ reasons: [String], contains text: String, line: UInt = #line
    ) {
        XCTAssertEqual(reasons.count, 1, "\(reasons)", line: line)
        XCTAssertTrue(reasons.first?.contains(text) ?? false, "\(reasons)", line: line)
    }

    // MARK: - Committed files

    func testCommittedProfileAuthorisesTheApp() throws {
        let committed = try XCTUnwrap(loadProfile(atPath: Self.profileURL.path))
        XCTAssertEqual(profileFindings(committed), [])
        XCTAssertFalse(committed.certificates.isEmpty)
    }

    func testCommittedEntitlementsNameTheApp() throws {
        XCTAssertEqual(try entitlementFindings([:]), [])
    }

    // MARK: - Entitlements

    func testWrongEntitlementsFail() throws {
        assertOne(
            try entitlementFindings([applicationIdentifierKey: "KHJA84J3YW.org.example.other"]),
            contains: "signed entitlement \(applicationIdentifierKey)")
        assertOne(
            try entitlementFindings([teamIdentifierKey: "ABCDE12345"]),
            contains: "signed entitlement \(teamIdentifierKey)")
        assertOne(
            try entitlementFindings([keychainAccessGroupsKey: [appID, "KHJA84J3YW.shared"]]),
            contains: "signed entitlement \(keychainAccessGroupsKey)")
    }

    func testMissingEntitlementsFail() {
        var findings = Findings()
        checkKeychainEntitlements([:], identity: identity, &findings)
        XCTAssertEqual(findings.count, 3, "\(findings.reasons)")
    }

    // MARK: - Profile

    func testProfileForAnotherAppOrTeamFails() throws {
        assertOne(
            profileFindings(try profile(entitlements: [applicationIdentifierKey: "KHJA84J3YW.*"])),
            contains: "provisioning profile \(applicationIdentifierKey)")
        assertOne(
            profileFindings(try profile(entitlements: [teamIdentifierKey: "ABCDE12345"])),
            contains: "provisioning profile \(teamIdentifierKey)")
    }

    func testProfileKeychainGroups() throws {
        XCTAssertEqual(
            profileFindings(try profile(entitlements: [keychainAccessGroupsKey: [appID]])), [])
        assertOne(
            profileFindings(try profile(entitlements: [keychainAccessGroupsKey: ["ABCDE12345.*"]])),
            contains: "does not allow keychain group")
    }

    func testDevelopmentProfileFails() throws {
        assertOne(
            profileFindings(try profile(allDevices: false)), contains: "limited to listed devices")
    }

    func testExpiredProfileFails() throws {
        let now = Date(timeIntervalSince1970: 2_000_000_000)
        assertOne(profileFindings(try profile(expires: now), now: now), contains: "expired")
        XCTAssertEqual(
            profileFindings(try profile(expires: now.addingTimeInterval(1)), now: now), [])
    }

    func testProfileWithMissingFieldsIsRejected() {
        XCTAssertNil(ProvisioningProfile(plist: ["Entitlements": [String: Any]()]))
    }

    // MARK: - Whole bundle

    /// Audit a bundle in release mode after `prepare` has set it up.
    private func releaseAudit(_ prepare: (AuditBundleTests, URL) throws -> Void) throws -> String {
        let fixtures = AuditBundleTests()
        let binary = try fixtures.locateAuditBinary()
        let bundle = try fixtures.makeSkeleton(entitlements: committedEntitlements())
        defer { try? FileManager.default.removeItem(at: bundle.deletingLastPathComponent()) }
        try prepare(fixtures, bundle)
        let result = try fixtures.runAuditCD(
            binary, arguments: ["--release", bundle.path], cwd: fixtures.repoRoot(for: bundle))
        XCTAssertEqual(result.exitCode, 1)
        return result.stderr
    }

    private func embed(_ profile: Data, in bundle: URL) throws {
        try profile.write(to: bundle.appendingPathComponent("Contents/embedded.provisionprofile"))
    }

    /// Entitlements that exist only in the source file must not count as signed.
    func testUnsignedEntitlementsAndMissingProfileFail() throws {
        let stderr = try releaseAudit { _, _ in }
        XCTAssertTrue(stderr.contains("got 'absent'"), stderr)
        XCTAssertTrue(stderr.contains("release requires a provisioning profile"), stderr)
    }

    func testUnreadableProfileFails() throws {
        let stderr = try releaseAudit { _, bundle in
            try embed(Data("not a profile".utf8), in: bundle)
        }
        XCTAssertTrue(stderr.contains("could not decode provisioning profile"), stderr)
    }

    func testBundleWithoutSigningCertificateFails() throws {
        let stderr = try releaseAudit { fixtures, bundle in
            try fixtures.installMachOExecutable(in: bundle, addRpath: nil, rewriteToRpath: false)
            try embed(Data(contentsOf: Self.profileURL), in: bundle)
        }
        XCTAssertTrue(stderr.contains("could not read the signing certificate"), stderr)
        XCTAssertFalse(stderr.contains("provisioning profile com.apple"), stderr)
    }

    /// An Apple system binary is signed, but not with a certificate in our profile.
    func testSigningCertificateMissingFromProfileFails() throws {
        let stderr = try releaseAudit { _, bundle in
            let executable = bundle.appendingPathComponent("Contents/MacOS/pinentry-darwin")
            try FileManager.default.removeItem(at: executable)
            try FileManager.default.copyItem(
                at: URL(fileURLWithPath: "/usr/bin/true"), to: executable)
            try embed(Data(contentsOf: Self.profileURL), in: bundle)
        }
        XCTAssertTrue(stderr.contains("does not include the signing certificate"), stderr)
    }
}
