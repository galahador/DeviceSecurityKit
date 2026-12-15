//
//  ExternalDisplayDetector.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 13/06/2026.
//

import Foundation
import UIKit

internal final class ExternalDisplayDetector {

    private static let logger = SecurityLogger.security(subsystem: "ExternalDisplayDetector")
    private static let isObserving = LockedState(false)

    // MARK: - Public
    static func isExternalDisplayConnected() -> Bool {
#if os(iOS)
        return UIScreen.screens.count > 1
#else
        return false
#endif
    }

    static func collectEvidence() -> [String] {
        return isExternalDisplayConnected() ? ["externalDisplayConnected"] : []
    }

    static func startObserving() {
#if os(iOS)
        let alreadyObserving = isObserving.withLock { observing -> Bool in
            if observing { return true }
            observing = true
            return false
        }
        guard !alreadyObserving else { return }

        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleScreenChange),
            name: UIScreen.didConnectNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleScreenChange),
            name: UIScreen.didDisconnectNotification,
            object: nil
        )
#endif
    }

    /// Stops observing.
    static func stopObserving() {
#if os(iOS)
        isObserving.withLock { $0 = false }

        NotificationCenter.default.removeObserver(self, name: UIScreen.didConnectNotification, object: nil)
        NotificationCenter.default.removeObserver(self, name: UIScreen.didDisconnectNotification, object: nil)
#endif
    }

    // MARK: - Private

#if os(iOS)
    @objc private static func handleScreenChange() {
        if isExternalDisplayConnected() {
            logger.warning("External display connected — possible AirPlay/screen mirroring")
        }
    }
#endif
}
