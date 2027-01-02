//
//  DSKU12.swift
//  DeviceSecurityKit
//

import CryptoKit
import Foundation
import Security

public final class DSKU12: DSKReportSigning, @unchecked Sendable {
    
    public static let shared = DSKU12()
    
    private let keyQueue = DispatchQueue(label: "com.dsk.report-signer.key")
    private let keychainService = "com.dsk.signing"
    private let keychainAccount = "report-key"
    private var accessibilityMigrated = false
    
    private init() {}
    
    // MARK: - Public API
    
    public func sign(_ result: SecurityResult) throws -> SignedSecurityReport {
        try sign(result, nonce: UUID().uuidString)
    }

    public func sign(_ result: SecurityResult, nonce: String) throws -> SignedSecurityReport {
        try sign(result, nonce: nonce, identity: nil)
    }

    internal func sign(_ result: SecurityResult, nonce: String, identity: DeviceIdentityBinding?) throws -> SignedSecurityReport {
        let now = Date()
        let inner = DSKReportPayload(nonce: nonce, generatedAt: now, result: result, identity: identity)
        let payloadData = try JSONEncoder.dskReport.encode(inner)
        let (sig, pubKey) = try signAndExportPublicKey(payloadData)
        return SignedSecurityReport(payload: payloadData, signature: sig, publicKey: pubKey, generatedAt: now)
    }
    
    public func publicKeyData() throws -> Data {
#if targetEnvironment(simulator)
        return try softwareKey().publicKey.x963Representation
#else
        return try secureEnclaveKey().publicKey.x963Representation
#endif
    }
    
    public func deleteKey() throws {
        try keyQueue.sync {
            let status = SecItemDelete(identityQuery as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw DSKSigningError.keychainError(status)
            }
        }
    }

    // MARK: - Private

    private var identityQuery: [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: keychainService, kSecAttrAccount: keychainAccount]
    }

    private func migrateAccessibility() {
        guard !accessibilityMigrated else { return }
        let status = SecItemUpdate(
            identityQuery as CFDictionary,
            [kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly] as CFDictionary
        )
        guard status == errSecSuccess || status == errSecItemNotFound else { return }
        accessibilityMigrated = true
    }

    private func readStoredKey() throws -> Data? {
        var query = identityQuery
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else { throw DSKSigningError.keychainError(status) }
        return data
    }

    private func storeKey(_ data: Data) throws {
        var attributes = identityQuery
        attributes[kSecValueData] = data
        attributes[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess || status == errSecDuplicateItem else { throw DSKSigningError.keychainError(status) }
    }

    private func signAndExportPublicKey(_ data: Data) throws -> (signature: Data, publicKey: Data) {
#if targetEnvironment(simulator)
        let key = try softwareKey()
#else
        let key = try secureEnclaveKey()
#endif
        return (try key.signature(for: data).derRepresentation, key.publicKey.x963Representation)
    }

    // MARK: - Secure Enclave (on-device)
#if !targetEnvironment(simulator)
    private func secureEnclaveKey() throws -> SecureEnclave.P256.Signing.PrivateKey {
        try keyQueue.sync {
            if let data = try readStoredKey() {
                if let key = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data) {
                    migrateAccessibility()
                    return key
                }
                SecItemDelete(identityQuery as CFDictionary)
            }
            let key = try SecureEnclave.P256.Signing.PrivateKey()
            try storeKey(key.dataRepresentation)
            return key
        }
    }
#endif

    // MARK: - Software key (simulator)
#if targetEnvironment(simulator)
    private func softwareKey() throws -> P256.Signing.PrivateKey {
        try keyQueue.sync {
            if let data = try readStoredKey() {
                let key = try P256.Signing.PrivateKey(rawRepresentation: data)
                migrateAccessibility()
                return key
            }
            let key = P256.Signing.PrivateKey()
            try storeKey(key.rawRepresentation)
            return key
        }
    }
#endif
}

// MARK: - Error
public enum DSKSigningError: Error, CustomStringConvertible {
    case keychainError(OSStatus)
    
    public var description: String {
        switch self {
        case .keychainError(let status):
            let msg = SecCopyErrorMessageString(status, nil) as String? ?? "unknown"
            return "Keychain error (\(status)): \(msg)"
        }
    }
}
