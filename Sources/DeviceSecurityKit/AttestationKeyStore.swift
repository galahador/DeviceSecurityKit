//
//  AttestationKeyStore.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 16/12/2026.
//

import Foundation
import Security

internal struct AttestationKeyStore {

    internal static let shared = AttestationKeyStore()

    internal struct State: Codable, Equatable {
        internal let keyId: String
        internal let attested: Bool
    }

    private let service = "com.devicesecuritykit.attestation.key"
    private let account = "app-attest-key"

    private init() {}

    private func baseQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true
        ]
    }

    @discardableResult
    internal func save(_ state: State) -> Bool {
        guard let data = try? JSONEncoder().encode(state) else { return false }
        let query = baseQuery()

        let status = SecItemCopyMatching(query as CFDictionary, nil)
        if status == errSecSuccess {
            let attributes: [String: Any] = [kSecValueData as String: data]
            return SecItemUpdate(query as CFDictionary, attributes as CFDictionary) == errSecSuccess
        }
        var addQuery = query
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess
    }

    internal func load() -> State? {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { return nil }
        return try? JSONDecoder().decode(State.self, from: data)
    }

    internal func clear() {
        SecItemDelete(baseQuery() as CFDictionary)
    }

    internal func isKeychainAvailable() -> Bool {
        let probeQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account + ".probe",
            kSecUseDataProtectionKeychain as String: true,
            kSecValueData as String: Data(),
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let status = SecItemAdd(probeQuery as CFDictionary, nil)
        if status == errSecSuccess {
            SecItemDelete(probeQuery as CFDictionary)
            return true
        }
        return status != errSecMissingEntitlement
    }
}
