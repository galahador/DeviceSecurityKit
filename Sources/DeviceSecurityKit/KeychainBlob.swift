//
//  KeychainBlob.swift
//  DeviceSecurityKit
//
//  Created by tBug on 30/12/2026.
//

import Foundation
import Security

internal struct KeychainBlob {

    let service: String
    let account: String

    private var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true
        ]
    }

    @discardableResult
    func save(_ data: Data) -> Bool {
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        if SecItemCopyMatching(baseQuery as CFDictionary, nil) == errSecSuccess {
            return SecItemUpdate(baseQuery as CFDictionary, attributes as CFDictionary) == errSecSuccess
        }
        return SecItemAdd(baseQuery.merging(attributes) { $1 } as CFDictionary, nil) == errSecSuccess
    }

    func load() -> Data? {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }

    func clear() {
        SecItemDelete(baseQuery as CFDictionary)
    }

    func isAvailable() -> Bool {
        let probe = KeychainBlob(service: service, account: account + ".probe")
        var query = probe.baseQuery
        query[kSecValueData as String] = Data()
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecSuccess {
            probe.clear()
            return true
        }
        return status != errSecMissingEntitlement
    }
}
