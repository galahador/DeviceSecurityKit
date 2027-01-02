//
//  ObserverRegistry.swift
//  DeviceSecurityKit
//
//  Created by tBug on 30/12/2026.
//

import Foundation

internal enum ObserverRegistry {

    private static let counts = LockedState<[String: Int]>([:])

    static func acquire(_ name: String, start: () -> Void) {
        counts.withLock { counts in
            counts[name, default: 0] += 1
            if counts[name] == 1 { start() }
        }
    }

    static func release(_ name: String, stop: () -> Void) {
        counts.withLock { counts in
            guard let count = counts[name], count > 0 else { return }
            counts[name] = count - 1
            if count == 1 { stop() }
        }
    }
}
