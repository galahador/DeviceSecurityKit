//
//  AttestationStateStore.swift
//  DeviceSecurityKit
//

import Foundation
import Security

internal struct AttestationStateStore {

    internal static let shared = AttestationStateStore()

    internal struct State: Codable, Equatable {
        internal let hasAttempted: Bool
        internal let hasFailed: Bool
    }

    private let blob: KeychainBlob

    private init() {
        let o = StringObfuscator.shared
        blob = KeychainBlob(service: o.reveal([0xC5, 0x0D, 0xA5, 0xF1, 0x07, 0xDD, 0xCF, 0x54, 0x42, 0xC5, 0xBF, 0xB9, 0x05, 0x30, 0x2B, 0x07, 0x55, 0xD8, 0x66, 0xB5, 0x50, 0x70, 0x8E, 0xA8, 0xE8, 0xED, 0x01, 0x87, 0x2E, 0x05, 0x08, 0x28, 0x8A, 0x20, 0xA0, 0x4C, 0x59]), account: o.reveal([0x4A, 0x5E, 0x53, 0xDA, 0xB1, 0xF7, 0x18, 0xDA, 0xE5, 0x71, 0x22, 0x25, 0x8F, 0x45, 0xD2, 0x87, 0x21, 0x03, 0x24, 0x91]))
    }

    internal func save(_ state: State) {
        guard let data = try? JSONEncoder().encode(state) else { return }
        blob.save(data)
    }

    internal func load() -> State? {
        blob.load().flatMap { try? JSONDecoder().decode(State.self, from: $0) }
    }

    internal func clear() { blob.clear() }

    internal func isKeychainAvailable() -> Bool { blob.isAvailable() }
}
