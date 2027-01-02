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

    func testRegistry_serializesStartAndStopUnderConcurrentAcquireRelease() {
        let name = "test.race"
        let state = LockedState<(running: Bool, violation: Bool, starts: Int, stops: Int)>((false, false, 0, 0))
        let start: () -> Void = {
            state.withLock { s in
                if s.running || s.starts != s.stops { s.violation = true }
                s.running = true
                s.starts += 1
            }
        }
        let stop: () -> Void = {
            state.withLock { s in
                if !s.running || s.starts != s.stops + 1 { s.violation = true }
                s.running = false
                s.stops += 1
            }
        }

        let group = DispatchGroup()
        for _ in 0..<8 {
            DispatchQueue.global().async(group: group) {
                for _ in 0..<2_000 {
                    ObserverRegistry.acquire(name, start: start)
                    ObserverRegistry.release(name, stop: stop)
                }
            }
        }
        group.wait()

        state.withLock { s in
            XCTAssertFalse(s.violation, "start/stop interleaved: starts=\(s.starts) stops=\(s.stops)")
            XCTAssertEqual(s.starts, s.stops)
            XCTAssertFalse(s.running)
        }

        ObserverRegistry.acquire(name, start: start)
        state.withLock { XCTAssertTrue($0.running) }
        ObserverRegistry.release(name, stop: stop)
        state.withLock { XCTAssertFalse($0.running) }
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
