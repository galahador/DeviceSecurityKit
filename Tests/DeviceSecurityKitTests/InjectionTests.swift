//
//  InjectionTests.swift
//  DeviceSecurityKitTests
//
//  Created by tBug on 29/12/2026.
//

import XCTest
@testable import DeviceSecurityKit

final class InjectionTests: XCTestCase {

    private struct StubDetector: Detector {
        let threat: SecurityThreat
        let evidence: [String]?
        func run() -> [String]? { evidence }
    }

    func testMonitorRunsOnlyInjectedDetectors() {
        let monitor = SecurityMonitor(configuration: .all, detectors: [
            StubDetector(threat: .mdmDetected, evidence: ["stub"]),
            StubDetector(threat: .proxyDetected, evidence: nil)
        ])
        let result = monitor.performCheck()
        XCTAssertEqual(Set(result.threats), [.mdmDetected])
    }

    func testDSKInstancesKeepSeparateLaunchState() {
        let first = DSK(monitor: SecurityMonitor(detectors: []))
        let second = DSK(monitor: SecurityMonitor(detectors: []))
        first.launch { $0.autoStart = false }
        first.launch { $0.autoStart = false }
        second.riskContext(RiskContext(sensitivity: .elevated))
        XCTAssertNotEqual(first.currentRiskContext.sensitivity, second.currentRiskContext.sensitivity)
    }

    private final class SlowAfterFirstDetector: Detector, @unchecked Sendable {
        let threat = SecurityThreat.mdmDetected
        private let calls = LockedState(0)
        func run() -> [String]? {
            let call = calls.withLock { value -> Int in value += 1; return value }
            if call > 1 { Thread.sleep(forTimeInterval: 1.0) }
            return ["stub"]
        }
    }

    func testTimedOutDetectorDoesNotDuplicateThreatEvent() {
        let config = DeviceSecurityConfiguration.disabled.withDetectorTimeout(0.2)
        let monitor = SecurityMonitor(configuration: config, detectors: [SlowAfterFirstDetector()])
        monitor.checkCoalescingWindow = 0
        _ = monitor.performCheck()
        _ = monitor.performCheck()
        _ = monitor.performCheck()
        XCTAssertEqual(monitor.threatHistory.filter { $0.threat == .mdmDetected }.count, 1)
        XCTAssertTrue(monitor.currentThreats.contains(.mdmDetected))
    }

    func testIgnoredCheckRemovesOnlyThatEvidence() {
        let detector = StubDetector(threat: .jailbreak, evidence: ["suspiciousPath(\"/x\")", "urlSchemeResponds(\"a://\")"])
        let config = DeviceSecurityConfiguration.disabled.withIgnoredChecks(["suspiciousPath"])
        let result = SecurityMonitor(configuration: config, detectors: [detector]).performCheck()
        XCTAssertEqual(result.evidence[.jailbreak], ["urlSchemeResponds(\"a://\")"])
    }

    func testIgnoringEveryCheckClearsTheThreat() {
        let detector = StubDetector(threat: .jailbreak, evidence: ["suspiciousPath(\"/x\")"])
        let config = DeviceSecurityConfiguration.disabled.withIgnoredChecks(["suspiciousPath"])
        XCTAssertTrue(SecurityMonitor(configuration: config, detectors: [detector]).performCheck().threats.isEmpty)
    }
}
