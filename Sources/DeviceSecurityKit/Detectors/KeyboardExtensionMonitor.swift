//
//  KeyboardExtensionMonitor.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 13/06/2026.
//

import Foundation
import UIKit

public final class KeyboardExtensionMonitor {

    // MARK: - Private Properties
    private struct State {
        var isObserving = false
        var sensitiveFieldActive = false
        var thirdPartyKeyboardDetected = false
        var lastDetectionDate: Date?
        var detectionWindowSeconds: TimeInterval = 10
        weak var activeResponder: UIResponder?
    }

    private static let logger = SecurityLogger.security(subsystem: "KeyboardExtensionMonitor")
    private static let state = LockedState(State())
    private static let o = StringObfuscator.shared
    private static let appleInputModePrefix = o.reveal([0x96, 0x9B, 0x2E, 0x5C, 0x6C, 0x67, 0xE4, 0xE2, 0x98, 0x0A, 0xCA, 0x42, 0x70, 0x25])
    private static let identifierKey = o.reveal([0xD6, 0xC8, 0x03, 0x36, 0x8F, 0x1B, 0x87, 0x85, 0xB0, 0x9C, 0x6B, 0xF4, 0x09, 0x04])

    // MARK: - Public
    public static var detectionWindowSeconds: TimeInterval {
        get { state.withLock { $0.detectionWindowSeconds } }
        set { state.withLock { $0.detectionWindowSeconds = newValue } }
    }

    public static func markSensitiveFieldActive(_ responder: UIResponder) {
        state.withLock { s in
            s.sensitiveFieldActive = true
            s.activeResponder = responder
        }
        checkActiveKeyboard()
    }

    public static func markSensitiveFieldInactive() {
        state.withLock { s in
            s.sensitiveFieldActive = false
            s.activeResponder = nil
        }
    }

    static func isThirdPartyKeyboardActive() -> Bool {
        return state.withLock { s in
            guard s.thirdPartyKeyboardDetected, let lastDate = s.lastDetectionDate else { return false }
            return Date().timeIntervalSince(lastDate) <= s.detectionWindowSeconds
        }
    }

    static func collectEvidence() -> [String] {
        return isThirdPartyKeyboardActive() ? ["thirdPartyKeyboardActiveOnSensitiveField"] : []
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
            selector: #selector(handleInputModeChange),
            name: UITextInputMode.currentInputModeDidChangeNotification,
            object: nil
        )
    }

    static func stopObserving() {
        state.withLock { s in
            s.isObserving = false
            s.sensitiveFieldActive = false
            s.thirdPartyKeyboardDetected = false
            s.lastDetectionDate = nil
            s.activeResponder = nil
        }

        NotificationCenter.default.removeObserver(self, name: UITextInputMode.currentInputModeDidChangeNotification, object: nil)
    }

    // MARK: - Private
    @objc private static func handleInputModeChange() {
        checkActiveKeyboard()
    }

    private static func checkActiveKeyboard() {
        let (isActive, responder) = state.withLock { ($0.sensitiveFieldActive, $0.activeResponder) }
        guard isActive, let responder = responder, let inputMode = responder.textInputMode else { return }

        guard let identifier = inputMode.value(forKey: identifierKey) as? String else { return }
        if !identifier.hasPrefix(appleInputModePrefix) {
            logger.warning("Third-party keyboard active on a sensitive field")
            state.withLock { s in
                s.thirdPartyKeyboardDetected = true
                s.lastDetectionDate = Date()
            }
        }
    }
}
