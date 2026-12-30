//
//  ThreatHistoryStore.swift
//  DeviceSecurityKit
//

import Foundation
import Security

internal struct ThreatHistoryStore {

    internal static let shared = ThreatHistoryStore(namespace: nil)

    private let blob: KeychainBlob

    internal init(namespace: String?) {
        let o = StringObfuscator.shared
        blob = KeychainBlob(service: o.reveal([0x6A, 0xF1, 0x82, 0x2B, 0x91, 0xAF, 0x83, 0xC6, 0x74, 0x2B, 0x69, 0xEB, 0x99, 0x4F, 0x0A, 0x5E, 0x9A, 0xC3, 0x5B, 0x4E, 0x10, 0xD2, 0x61, 0x1B, 0x2B, 0x7C, 0xB7, 0xD4, 0x4B, 0xF2, 0x5F, 0x2A, 0x1F, 0x61, 0x16, 0x81, 0x6F, 0xB7, 0xFA]), account: o.reveal([0x53, 0xD9, 0xC2, 0x85, 0xF0, 0xB3, 0xEE, 0x66, 0x1F, 0x25, 0x05, 0xDC, 0x65, 0xB0, 0x4D, 0x1C, 0x74]) + (namespace.map { "." + $0 } ?? ""))
    }

    internal func save(_ events: [ThreatEvent]) {
        guard let data = try? JSONEncoder().encode(events) else { return }
        blob.save(data)
    }

    internal func load() -> [ThreatEvent] {
        guard let data = blob.load() else { return [] }
        return (try? JSONDecoder().decode([ThreatEvent].self, from: data)) ?? []
    }

    internal func clear() { blob.clear() }

    internal func isKeychainAvailable() -> Bool { blob.isAvailable() }
}
