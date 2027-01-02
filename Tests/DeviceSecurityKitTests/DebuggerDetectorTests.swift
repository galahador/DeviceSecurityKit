//
//  DebuggerDetectorTests.swift
//  DeviceSecurityKit
//
//  Created by tBug on 07/06/2026.
//

import XCTest
@testable import DeviceSecurityKit

final class DebuggerDetectorTests: XCTestCase {

    // MARK: - Simulator Baseline

    func testIsDebuggerAttached_debugBuild() {
        #if DEBUG
        // In DEBUG builds, isDebuggerAttached() returns false to avoid
        // interfering with development workflows
        XCTAssertFalse(DSKU03.isDebuggerAttached())
        #endif
    }

    func testGetDetectionResults_returnsExpectedKeys() {
        let results = DSKU03.getDetectionResults()
        // Should return a dictionary with known check keys
        XCTAssertFalse(results.isEmpty, "Detection results should have entries")
    }

    func testTimingThreshold_accessorRoundTrip() {
        let original = DSKU03.timingThreshold
        DSKU03.timingThreshold = original + 1
        XCTAssertEqual(DSKU03.timingThreshold, original + 1)
        DSKU03.timingThreshold = original
    }

    func testTriggeredMethods_matchesIsDebuggerAttached() {
        XCTAssertEqual(DSKU03.triggeredMethods().isEmpty, !DSKU03.isDebuggerAttached())
    }

    // MARK: - SecurityResult Integration

    func testSecurityResult_isDebuggerAttached() {
        let result = SecurityResult(threats: [.debugger])
        XCTAssertTrue(result.isDebuggerAttached)
        XCTAssertFalse(result.isSecure)
    }

    func testThreatSeverity_debugger_isHigh() {
        XCTAssertEqual(SecurityThreat.debugger.severity, .high)
    }

    // MARK: - Monitor Integration

    func testMonitor_debuggerCheck_disabled() {
        let monitor = SecurityMonitor(
            configuration: .disabled.withDebuggerCheck(false)
        )
        let result = monitor.performCheck()
        XCTAssertFalse(result.isDebuggerAttached)
    }

    func testMonitor_debuggerCheck_enabled_debugBuild() {
        #if DEBUG
        let monitor = SecurityMonitor(
            configuration: .disabled.withDebuggerCheck(true)
        )
        let result = monitor.performCheck()
        XCTAssertFalse(result.isDebuggerAttached, "DEBUG build should not flag debugger")
        #endif
    }
}

extension DebuggerDetectorTests {
    func testEnabledDebugRegisters_countsOnlyEnableBit() {
        XCTAssertEqual(DSKU03.enabledDebugRegisters(control: [0, 1, 0x1E5, 0x1E4, 3]), 3)
        XCTAssertEqual(DSKU03.enabledDebugRegisters(control: []), 0)
    }

    func testTriggeredMethods_withEnforcementHasNoPtraceUnlessDenyAttachIsOn() {
        let without = DSKU03.triggeredMethods(enforceInDebug: true, denyAttach: false)
        XCTAssertFalse(without.contains("ptrace"))
    }

    func testDenyAttachIsOffByDefault() {
        XCTAssertFalse(DeviceSecurityConfiguration.default.debuggerDenyAttachEnabled)
        XCTAssertTrue(DeviceSecurityConfiguration.default.withDebuggerDenyAttach(true).debuggerDenyAttachEnabled)
    }
}
