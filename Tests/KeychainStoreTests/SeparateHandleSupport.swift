// SPDX-License-Identifier: MIT
// Copyright 2026 Ryan Whitworth.
//
// Release 1.4.0 saved each wrap-key handle as its own keychain item. The app only reads and deletes
// those now, so tests write them here.

import Foundation
import KeychainStore
import Security
import XCTest

/// A handle store on a unique service, so that it cannot observe or disturb real handles.
func makeHandleStore() -> (store: SEWrapKeyStore, service: String) {
    let service = "GnuPG-SEWrap-test-\(UUID().uuidString)"
    return (SEWrapKeyStore(service: service, useDataProtectionKeychain: false), service)
}

/// Save `handle` to the legacy keychain with the attributes release 1.4.0 used.
func saveSeparateHandle(_ handle: Data, service: String, fingerprint: String) throws {
    let item: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: fingerprint.lowercased(),
        kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        kSecValueData as String: handle as CFData,
    ]
    let status = SecItemAdd(item as CFDictionary, nil)
    XCTAssertEqual(status, errSecSuccess)
}
