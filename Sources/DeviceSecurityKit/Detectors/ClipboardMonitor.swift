//
//  ClipboardMonitor.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 13/06/2026.
//

import Foundation
import UIKit

public final class ClipboardMonitor {

    private struct State {
        var isObserving = false
        var lastKnownChangeCount: Int?
        var sensitiveCopyChangeCount: Int?
        var externalChangeDetected = false
        var lastExternalChangeDate: Date?
        var detectionWindowSeconds: TimeInterval = 10
    }

    private static let logger = SecurityLogger.security(subsystem: "ClipboardMonitor")
    private static let state = LockedState(State())

    // MARK: - Public

    /// Call immediately after copying sensitive data
    public static func markSensitiveCopy() {
        let count = UIPasteboard.general.changeCount
        state.withLock { s in
            s.sensitiveCopyChangeCount = count
            s.lastKnownChangeCount = count
            s.externalChangeDetected = false
            s.lastExternalChangeDate = nil
        }
    }

    public static var detectionWindowSeconds: TimeInterval {
        get { state.withLock { $0.detectionWindowSeconds } }
        set { state.withLock { $0.detectionWindowSeconds = newValue } }
    }

    static func wasClipboardModifiedExternally() -> Bool {
        return state.withLock { s in
            guard s.externalChangeDetected, let lastDate = s.lastExternalChangeDate else { return false }
            return Date().timeIntervalSince(lastDate) <= s.detectionWindowSeconds
        }
    }

    static func collectEvidence() -> [String] {
        return wasClipboardModifiedExternally() ? ["clipboardChangedAfterSensitiveCopy"] : []
    }

    static func startObserving() {
        let changeCount = UIPasteboard.general.changeCount
        let alreadyObserving = state.withLock { s -> Bool in
            if s.isObserving { return true }
            s.isObserving = true
            s.lastKnownChangeCount = changeCount
            return false
        }
        guard !alreadyObserving else { return }

        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handlePasteboardChange),
            name: UIPasteboard.changedNotification,
            object: nil
        )
    }

    static func stopObserving() {
        state.withLock { s in
            s.isObserving = false
            s.lastKnownChangeCount = nil
            s.sensitiveCopyChangeCount = nil
            s.externalChangeDetected = false
            s.lastExternalChangeDate = nil
        }

        NotificationCenter.default.removeObserver(
            self,
            name: UIPasteboard.changedNotification,
            object: nil
        )
    }

    // MARK: - Private
    @objc private static func handlePasteboardChange() {
        let currentCount = UIPasteboard.general.changeCount
        state.withLock { s in
            defer { s.lastKnownChangeCount = currentCount }
            guard let last = s.lastKnownChangeCount, currentCount != last else { return }
            guard let sensitiveCount = s.sensitiveCopyChangeCount, currentCount != sensitiveCount else { return }
            logger.warning("Clipboard contents changed unexpectedly after a sensitive copy")
            s.externalChangeDetected = true
            s.lastExternalChangeDate = Date()
        }
    }
}
