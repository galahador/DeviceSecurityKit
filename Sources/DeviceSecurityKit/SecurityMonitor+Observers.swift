//
//  SecurityMonitor+Observers.swift
//  DeviceSecurityKit
//
//  Created by tBug on 30/12/2026.
//

import Foundation

extension SecurityMonitor {

    private struct ObserverSpec {
        let name: String
        let isWanted: (DeviceSecurityConfiguration) -> Bool
        let start: () -> Void
        let stop: () -> Void
    }

    private static let observerSpecs = [
        ObserverSpec(name: "screenshot", isWanted: { $0.screenshotDetectionEnabled },
                     start: ScreenshotDetector.startObserving, stop: ScreenshotDetector.stopObserving),
        ObserverSpec(name: "clipboard", isWanted: { $0.clipboardMonitoringEnabled },
                     start: ClipboardMonitor.startObserving, stop: ClipboardMonitor.stopObserving),
        ObserverSpec(name: "externalDisplay", isWanted: { $0.externalDisplayDetectionEnabled },
                     start: ExternalDisplayDetector.startObserving, stop: ExternalDisplayDetector.stopObserving),
        ObserverSpec(name: "keyboard", isWanted: { $0.keyboardExtensionDetectionEnabled },
                     start: KeyboardExtensionMonitor.startObserving, stop: KeyboardExtensionMonitor.stopObserving)
    ]

    func syncObservers(to cfg: DeviceSecurityConfiguration?) {
        for spec in Self.observerSpecs {
            let wanted = cfg.map(spec.isWanted) ?? false
            let changed = state.withLock { s -> Bool in
                wanted ? s.heldObservers.insert(spec.name).inserted : s.heldObservers.remove(spec.name) != nil
            }
            guard changed else { continue }
            if wanted {
                ObserverRegistry.acquire(spec.name, start: spec.start)
            } else {
                ObserverRegistry.release(spec.name, stop: spec.stop)
            }
        }
    }
}
