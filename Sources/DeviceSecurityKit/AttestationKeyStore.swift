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

    private let blob = KeychainBlob(service: "com.devicesecuritykit.attestation.key", account: "app-attest-key")

    private init() {}

    @discardableResult
    internal func save(_ state: State) -> Bool {
        guard let data = try? JSONEncoder().encode(state) else { return false }
        return blob.save(data)
    }

    internal func load() -> State? {
        blob.load().flatMap { try? JSONDecoder().decode(State.self, from: $0) }
    }

    internal func clear() { blob.clear() }

    internal func isKeychainAvailable() -> Bool { blob.isAvailable() }
}
