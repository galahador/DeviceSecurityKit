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
        let first = counts.withLock { counts -> Bool in
            counts[name, default: 0] += 1
            return counts[name] == 1
        }
        if first { start() }
    }

    static func release(_ name: String, stop: () -> Void) {
        let last = counts.withLock { counts -> Bool in
            guard let count = counts[name], count > 0 else { return false }
            counts[name] = count - 1
            return count == 1
        }
        if last { stop() }
    }
}
