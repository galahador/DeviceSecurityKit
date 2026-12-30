//
//  MainThread.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation

internal func onMainThread<T>(timeout: TimeInterval = 1.0, fallback: T, _ body: @escaping () -> T) -> T {
    if Thread.isMainThread { return body() }
    let semaphore = DispatchSemaphore(value: 0)
    let result = LockedState(fallback)
    DispatchQueue.main.async(qos: .userInitiated, flags: .enforceQoS) {
        let value = body()
        result.withLock { $0 = value }
        semaphore.signal()
    }
    guard semaphore.wait(timeout: .now() + timeout) == .success else { return fallback }
    return result.withLock { $0 }
}
