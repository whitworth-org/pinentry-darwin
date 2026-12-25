// SPDX-License-Identifier: MIT
// Copyright 2026 Ryan Whitworth.
//
// TouchIDCheckTests: scripts/check-touch-id.sh needs a person and a
// fingerprint, so these tests run it against a stand-in app that
// misbehaves in one way at a time. The script must report each fault.

import Foundation
import XCTest

final class TouchIDCheckTests: XCTestCase {

    private static let script = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("scripts/check-touch-id.sh")

    /// Speaks enough Assuan for the script. `FAULT` picks what goes wrong; the saved
    /// passphrase lives in the file `ENTRY`. `ENTRY.prompts` gets a line for each Touch ID
    /// request, and the question is answered from it, as a person would.
    private static let standIn = """
        #!/bin/bash
        [ "$FAULT" = crash ] && exit 137
        echo "OK Pleased to meet you"
        while read -r command argument; do
          case "$command" in
          GETPIN)
            [ -f "$ENTRY" ] && [ "$FAULT" != unprompted ] && echo >>"$ENTRY.prompts"
            if [ "$FAULT" = hidden ] && [[ "$description" == Checking* ]]; then
              echo "ERR 83886142 Timeout"
              continue
            elif [ -f "$ENTRY" ]; then
              echo "S PASSWORD_FROM_CACHE"
              if [ "$FAULT" = altered ]; then echo "D other"; else echo "D $(cat "$ENTRY")"; fi
            elif [[ "$description" == TEST* ]] && [ "$FAULT" != cancelled ]; then
              [ "$FAULT" = unsaved ] || echo made-up >"$ENTRY"
              echo "D made-up"
            else
              echo "ERR 83886179 Operation cancelled"
              continue
            fi
            ;;
          SETDESC) description="$argument" ;;
          CLEARPASSPHRASE)
            [[ "$argument" == n/* && "$FAULT" != undeleted && "$FAULT" != hidden ]] &&
              rm -f "$ENTRY"
            ;;
          CONFIRM)
            if [ "$(cat "$ENTRY.prompts" 2>/dev/null | wc -l)" -ne 2 ]; then
              echo "ERR 83886179 Operation cancelled"
              continue
            fi
            ;;
          esac
          echo OK
          [ "$command" = BYE ] && exit 0
        done
        """

    private var directory = URL(fileURLWithPath: "/")
    private var entry: URL { directory.appendingPathComponent("entry") }

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("touch-id-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: directory)
    }

    /// Run the script. `codesign` is replaced too: it cannot give entitlements to a shell
    /// script, and macOS kills a stand-in binary that claims them.
    private func run(_ arguments: [String], fault: String = "") throws
        -> (status: Int32, output: String)
    {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = Self.script
        process.arguments = arguments
        process.environment = [
            "PATH": "\(directory.path):/usr/bin:/bin", "FAULT": fault, "ENTRY": entry.path,
        ]
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let data = try pipe.fileHandleForReading.readToEnd() ?? Data()
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    private func check(fault: String = "", entitlement: String = "keychain-access-groups") throws
        -> (status: Int32, output: String)
    {
        let app = directory.appendingPathComponent("standin.app")
        let macOS = app.appendingPathComponent("Contents/MacOS")
        try FileManager.default.createDirectory(at: macOS, withIntermediateDirectories: true)
        try install(Self.standIn, at: macOS.appendingPathComponent("pinentry-darwin"))
        try install(
            "#!/bin/bash\necho '<key>\(entitlement)</key>'\n",
            at: directory.appendingPathComponent("codesign"))
        return try run([app.path], fault: fault)
    }

    private func install(_ script: String, at url: URL) throws {
        try script.write(to: url, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
    }

    func testWorkingAppPassesAndLeavesNoEntry() throws {
        let result = try check()
        XCTAssertEqual(result.status, 0, result.output)
        XCTAssertTrue(result.output.contains("touch-id: PASS"), result.output)
        XCTAssertFalse(result.output.contains("made-up\n"), "must not print the passphrase")
        XCTAssertFalse(FileManager.default.fileExists(atPath: entry.path))
    }

    func testEachFaultIsReported() throws {
        let faults = [
            "crash": "the app does not start",
            "cancelled": "no passphrase was entered",
            "unsaved": "read 1 did not use the keychain",
            "altered": "read 1 returned a different passphrase",
            "unprompted": "Touch ID was not requested exactly twice",
            "undeleted": "the entry was still there after it was deleted",
            // The delete fails, and the user cancels the Touch ID request that follows.
            "hidden": "Touch ID was not requested exactly twice",
        ]
        for (fault, message) in faults {
            let result = try check(fault: fault)
            XCTAssertEqual(result.status, 1, "\(fault): \(result.output)")
            XCTAssertTrue(result.output.contains("FAIL: \(message)"), "\(fault): \(result.output)")
            if !["undeleted", "hidden"].contains(fault) {
                XCTAssertFalse(FileManager.default.fileExists(atPath: entry.path), fault)
            }
            try? FileManager.default.removeItem(at: entry)
            try? FileManager.default.removeItem(at: entry.appendingPathExtension("prompts"))
        }
    }

    func testEntryThatSurvivesAnEarlierRunIsReported() throws {
        try Data("made-up".utf8).write(to: entry)
        let result = try check(fault: "undeleted")
        XCTAssertEqual(result.status, 1)
        XCTAssertTrue(result.output.contains("earlier test entry could not be deleted"))
    }

    func testUnsignedOrMissingAppIsRejected() throws {
        let unsigned = try check(entitlement: "com.apple.security.get-task-allow")
        XCTAssertEqual(unsigned.status, 1)
        XCTAssertTrue(unsigned.output.contains("not signed for the keychain"), unsigned.output)

        let missing = try run([directory.appendingPathComponent("no.app").path])
        XCTAssertEqual(missing.status, 1)
        XCTAssertTrue(missing.output.contains("no app at"), missing.output)

        XCTAssertEqual(try run([]).status, 2)
    }
}
