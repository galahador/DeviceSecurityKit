//
//  DeviceIdentity.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 29/12/2026.
//

import Foundation
import CryptoKit
import Security

// MARK: - Binding

public struct DeviceIdentityBinding: Codable, Equatable, Sendable {
    public let installID: String
    public let secureEnclavePublicKey: Data
    public let isHardwareBacked: Bool
    public let digest: Data

    public init(installID: String, secureEnclavePublicKey: Data, isHardwareBacked: Bool) {
        self.installID = installID
        self.secureEnclavePublicKey = secureEnclavePublicKey
        self.isHardwareBacked = isHardwareBacked
        self.digest = Self.digest(installID: installID, publicKey: secureEnclavePublicKey)
    }

    public static func digest(installID: String, publicKey: Data) -> Data {
        var input = Data("DSK.identity.v1".utf8)
        input.append(Data(installID.utf8))
        input.append(0)
        input.append(publicKey)
        return Data(SHA256.hash(data: input))
    }

    public var isDigestValid: Bool {
        digest == Self.digest(installID: installID, publicKey: secureEnclavePublicKey)
    }

    public func attestationChallenge(serverNonce: Data) -> Data {
        Data(SHA256.hash(data: serverNonce + digest))
    }
}

public struct BoundAttestation: Sendable, Equatable {
    public let binding: DeviceIdentityBinding
    public let attestation: AttestationResult
}

public enum DeviceIdentityError: Error, Equatable {
    case storageUnavailable
    case bindingChanged
}

internal enum InstallChange: String, Sendable, Equatable {
    case none
    case firstLaunch
    case reinstalled
    case movedToNewDevice
    case inconsistent
}

// MARK: - Install Store

internal enum KeychainLookup: Equatable {
    case found(String)
    case missing
    case unavailable
}

internal struct InstallIdentityStore {

    internal static let shared = InstallIdentityStore.keychain(
        service: "ce021c6283a7",
        markerKey: "3a28062c0165",
        defaults: .standard
    )

    internal let keychainID: () -> KeychainLookup
    internal let saveKeychainID: (String) -> Bool
    internal let clearKeychain: () -> Void
    internal let marker: () -> String?
    internal let setMarker: (String) -> Void
    internal let clearMarker: () -> Void

    internal func clear() {
        clearKeychain()
        clearMarker()
    }

    internal static func keychain(service: String, markerKey: String, defaults: UserDefaults) -> InstallIdentityStore {
        let account = "install-id"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true
        ]
        return InstallIdentityStore(
            keychainID: {
                var request = query
                request[kSecReturnData as String] = true
                request[kSecMatchLimit as String] = kSecMatchLimitOne
                var result: AnyObject?
                let status = SecItemCopyMatching(request as CFDictionary, &result)
                if status == errSecItemNotFound { return .missing }
                guard status == errSecSuccess else { return .unavailable }
                guard let data = result as? Data, let id = String(data: data, encoding: .utf8) else { return .missing }
                return .found(id)
            },
            saveKeychainID: { id in
                SecItemDelete(query as CFDictionary)
                var add = query
                add[kSecValueData as String] = Data(id.utf8)
                add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
            },
            clearKeychain: { SecItemDelete(query as CFDictionary) },
            marker: { defaults.string(forKey: markerKey) },
            setMarker: { defaults.set($0, forKey: markerKey) },
            clearMarker: { defaults.removeObject(forKey: markerKey) }
        )
    }
}

// MARK: - Device Identity

public final class DeviceIdentity: @unchecked Sendable {

    public static let shared = DeviceIdentity()

    private let lock = NSLock()
    private let store: InstallIdentityStore
    private let publicKey: () throws -> Data
    private let onRotate: () -> Void
    private var launchChange: InstallChange?
    private var cachedBinding: DeviceIdentityBinding?
    private var cachedKeyGeneration: Int?
    private var bindingGeneration = 0

    private convenience init() {
        self.init(
            store: .shared,
            publicKey: { try DSKU12.shared.publicKeyData() },
            onRotate: {
                AttestationKeyStore.shared.clear()
                try? DSKU12.shared.deleteKey()
            }
        )
    }

    internal init(store: InstallIdentityStore,
                  publicKey: @escaping () throws -> Data,
                  onRotate: @escaping () -> Void) {
        self.store = store
        self.publicKey = publicKey
        self.onRotate = onRotate
    }

    // MARK: - Public

    public func binding() throws -> DeviceIdentityBinding {
        lock.lock()
        if let cached = cachedBinding, cachedKeyGeneration == DSKU12.shared.keyGeneration {
            lock.unlock()
            return cached
        }
        lock.unlock()

        let id = try currentInstallID()
        lock.lock()
        let generation = bindingGeneration
        lock.unlock()
        let key = try publicKey()
#if targetEnvironment(simulator)
        let hardwareBacked = false
#else
        let hardwareBacked = true
#endif
        let binding = DeviceIdentityBinding(installID: id, secureEnclavePublicKey: key, isHardwareBacked: hardwareBacked)
        let keyGeneration = DSKU12.shared.keyGeneration
        lock.lock()
        if bindingGeneration == generation {
            cachedBinding = binding
            cachedKeyGeneration = keyGeneration
        }
        lock.unlock()
        return binding
    }

    public func sign(_ result: SecurityResult, nonce: String = UUID().uuidString, privacy: PrivacyPolicy = .standard) throws -> SignedSecurityReport {
        let result = result.applying(privacy)
        guard privacy.includeDeviceIdentity else {
            return try DSKU12.shared.sign(result, nonce: nonce)
        }
        let binding = try binding()
        let report = try DSKU12.shared.sign(result, nonce: nonce, identity: binding)
        guard report.publicKey == binding.secureEnclavePublicKey else { throw DeviceIdentityError.bindingChanged }
        return report
    }

    public func attest(serverNonce: Data) async throws -> BoundAttestation {
        let binding = try binding()
        let result = try await AttestationDetector.attestKey(challengeHash: binding.attestationChallenge(serverNonce: serverNonce))
        return BoundAttestation(binding: binding, attestation: result)
    }

    public func reset() {
        lock.lock()
        defer { lock.unlock() }
        store.clear()
        invalidateCachedBinding()
        onRotate()
    }

    internal func installChange() throws -> InstallChange {
        _ = try currentInstallID()
        lock.lock()
        defer { lock.unlock() }
        return launchChange ?? InstallChange.none
    }

    // MARK: - Private

    private func currentInstallID() throws -> String {
        lock.lock()
        defer { lock.unlock() }

        let marker = store.marker()
        let stored: String?
        switch store.keychainID() {
        case .found(let id): stored = id
        case .missing: stored = nil
        case .unavailable: throw DeviceIdentityError.storageUnavailable
        }
        if let marker, marker == stored {
            if launchChange == nil { launchChange = InstallChange.none }
            return marker
        }

        if launchChange == nil {
            switch (marker, stored) {
            case (nil, nil): launchChange = .firstLaunch
            case (nil, _): launchChange = .reinstalled
            case (_, nil): launchChange = .movedToNewDevice
            default: launchChange = .inconsistent
            }
        }

        if marker != nil || stored != nil { onRotate() }

        let fresh = UUID().uuidString
        guard store.saveKeychainID(fresh) else { throw DeviceIdentityError.storageUnavailable }
        store.setMarker(fresh)
        invalidateCachedBinding()
        return fresh
    }

    private func invalidateCachedBinding() {
        cachedBinding = nil
        cachedKeyGeneration = nil
        bindingGeneration += 1
    }
}

extension SignedSecurityReport {
    public func identity() throws -> DeviceIdentityBinding? {
        try JSONDecoder.dskReport.decode(DSKReportPayload.self, from: payload).identity
    }

    public func isIdentityConsistent() -> Bool {
        guard let binding = try? identity() else { return false }
        return binding.isDigestValid && binding.secureEnclavePublicKey == publicKey && isSignatureValid()
    }
}
