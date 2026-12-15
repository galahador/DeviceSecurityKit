//
//  ScreenshotDetector.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 30/05/2026.
//

import Foundation
import UIKit

internal final class ScreenshotDetector {

    // MARK: - Private Properties
    private struct State {
        var isObserving = false
        var detected = false
        var lastDate: Date?
        var windowSeconds: TimeInterval = 10
    }

    private static let logger = SecurityLogger.security(subsystem: "ScreenshotDetector")
    private static let state = LockedState(State())

    // MARK: - Public
    static func wasScreenshotTaken() -> Bool {
        return state.withLock { s in
            guard s.detected, let lastDate = s.lastDate else { return false }
            return Date().timeIntervalSince(lastDate) <= s.windowSeconds
        }
    }

    static var detectionWindowSeconds: TimeInterval {
        get { state.withLock { $0.windowSeconds } }
        set { state.withLock { $0.windowSeconds = newValue } }
    }

    static func startObserving() {
        let alreadyObserving = state.withLock { s -> Bool in
            if s.isObserving { return true }
            s.isObserving = true
            return false
        }
        guard !alreadyObserving else { return }

        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleScreenshot),
            name: UIApplication.userDidTakeScreenshotNotification,
            object: nil
        )
    }

    static func stopObserving() {
        state.withLock { s in
            s.isObserving = false
            s.detected = false
            s.lastDate = nil
        }

        NotificationCenter.default.removeObserver(
            self,
            name: UIApplication.userDidTakeScreenshotNotification,
            object: nil
        )
    }

    // MARK: - Private
    @objc private static func handleScreenshot() {
        logger.warning("Screenshot detected")
        state.withLock { s in
            s.detected = true
            s.lastDate = Date()
        }
    }
}
