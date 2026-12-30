//
//  ObserverSharingTests.swift
//  DeviceSecurityKitTests
//
//  Created by tBug on 30/12/2026.
//

import XCTest
import UIKit
@testable import DeviceSecurityKit

final class ObserverSharingTests: XCTestCase {

    func testRegistry_startsOnFirstAcquireAndStopsOnLastRelease() {
        var starts = 0
        var stops = 0
        ObserverRegistry.acquire("test.shared") { starts += 1 }
        ObserverRegistry.acquire("test.shared") { starts += 1 }
        ObserverRegistry.release("test.shared") { stops += 1 }
        XCTAssertEqual(stops, 0)
        ObserverRegistry.release("test.shared") { stops += 1 }
        ObserverRegistry.release("test.shared") { stops += 1 }
        XCTAssertEqual(starts, 1)
        XCTAssertEqual(stops, 1)
    }

    func testStoppingOneMonitorKeepsTheOtherObserving() {
        let cfg = DeviceSecurityConfiguration.disabled.withScreenshotDetection(true)
        let first = SecurityMonitor(configuration: cfg, detectors: [])
        let second = SecurityMonitor(configuration: cfg, detectors: [])
        first.syncObservers(to: cfg)
        second.syncObservers(to: cfg)
        first.syncObservers(to: nil)

        NotificationCenter.default.post(name: UIApplication.userDidTakeScreenshotNotification, object: nil)
        XCTAssertTrue(ScreenshotDetector.wasScreenshotTaken())

        second.syncObservers(to: nil)
        NotificationCenter.default.post(name: UIApplication.userDidTakeScreenshotNotification, object: nil)
        XCTAssertFalse(ScreenshotDetector.wasScreenshotTaken())
    }

    func testMonitorThatNeverObservedDoesNotStopAnotherMonitorsObserver() {
        let cfg = DeviceSecurityConfiguration.disabled.withScreenshotDetection(true)
        let active = SecurityMonitor(configuration: cfg, detectors: [])
        active.syncObservers(to: cfg)
        SecurityMonitor(detectors: []).stopMonitoring()

        NotificationCenter.default.post(name: UIApplication.userDidTakeScreenshotNotification, object: nil)
        XCTAssertTrue(ScreenshotDetector.wasScreenshotTaken())
        active.syncObservers(to: nil)
    }

    func testStorageNamespace_separatesTheHistoryAccount() throws {
        try XCTSkipUnless(ThreatHistoryStore.shared.isKeychainAvailable(), "Keychain not available")
        let namespaced = ThreatHistoryStore(namespace: "tests.namespace")
        namespaced.clear()
        namespaced.save([ThreatEvent(threat: .jailbreak, severity: .critical, detectedAt: Date(), evidence: [])])
        XCTAssertEqual(namespaced.load().count, 1)
        XCTAssertTrue(ThreatHistoryStore.shared.load().isEmpty || ThreatHistoryStore.shared.load() != namespaced.load())
        namespaced.clear()
    }
}
