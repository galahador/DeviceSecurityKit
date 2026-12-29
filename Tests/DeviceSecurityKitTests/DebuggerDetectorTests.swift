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
        XCTAssertFalse(DebuggerDetector.isDebuggerAttached())
        #endif
    }

    func testGetDetectionResults_returnsExpectedKeys() {
        let results = DebuggerDetector.getDetectionResults()
        // Should return a dictionary with known check keys
        XCTAssertFalse(results.isEmpty, "Detection results should have entries")
    }

    func testTriggeredMethods_matchesIsDebuggerAttached() {
        XCTAssertEqual(DebuggerDetector.triggeredMethods().isEmpty, !DebuggerDetector.isDebuggerAttached())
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
        XCTAssertEqual(DebuggerDetector.enabledDebugRegisters(control: [0, 1, 0x1E5, 0x1E4, 3]), 3)
        XCTAssertEqual(DebuggerDetector.enabledDebugRegisters(control: []), 0)
    }

    func testTriggeredMethods_withEnforcementHasNoPtraceUnlessDenyAttachIsOn() {
        let without = DebuggerDetector.triggeredMethods(enforceInDebug: true, denyAttach: false)
        XCTAssertFalse(without.contains("ptrace"))
    }

    func testDenyAttachIsOffByDefault() {
        XCTAssertFalse(DeviceSecurityConfiguration.default.debuggerDenyAttachEnabled)
        XCTAssertTrue(DeviceSecurityConfiguration.default.withDebuggerDenyAttach(true).debuggerDenyAttachEnabled)
    }
}
