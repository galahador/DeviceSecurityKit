//
//  DSKLaunchTests.swift
//  DeviceSecurityKitTests
//
//  Created by Petar Lemajic on 29/12/2026.
//

import XCTest
@testable import DeviceSecurityKit

private final class RecordingProvider: ScreenRecordingProvider, @unchecked Sendable {
    func isScreenBeingRecorded() -> Bool { true }
}

private final class InlineSink: SecurityEventSink, @unchecked Sendable {
    func threatDetected(_ event: ThreatEvent) {}
}

final class DSKLaunchTests: XCTestCase {

    override func tearDown() {
        DSK.shared.stop()
        DSK.shared.configure(.default)
        DSK.shared.monitor.monitoringInterval = 60
        DSK.shared.monitor.minMonitoringInterval = 5
        DSK.shared.monitor.maxMonitoringInterval = 300
        DSK.shared.monitor.threatCallbackThrottleInterval = 300
        DSK.shared.monitor.checkCoalescingWindow = 0.5
        DSK.shared.riskContext(.standard)
        DSK.shared.clearThreatHistory()
        super.tearDown()
    }

    func testApply_appliesConfigurationAndIntervals() {
        var setup = DSKSetup()
        setup.configuration = .disabled.withJailbreakCheck(true)
        setup.monitoringInterval = 42
        setup.autoStart = false
        DSK.shared.apply(setup)

        XCTAssertEqual(DSK.shared.currentConfiguration(), .disabled.withJailbreakCheck(true))
        XCTAssertEqual(DSK.shared.currentMonitoringInterval, 42)
    }

    func testApply_appliesDetectionWindows() {
        var setup = DSKSetup()
        setup.configuration = .disabled
        setup.screenshotDetectionWindow = 7
        setup.clipboardDetectionWindow = 8
        setup.keyboardDetectionWindow = 9
        setup.autoStart = false
        DSK.shared.apply(setup)
        XCTAssertEqual(ScreenshotDetector.detectionWindowSeconds, 7)
        XCTAssertEqual(ClipboardMonitor.detectionWindowSeconds, 8)
        XCTAssertEqual(KeyboardExtensionMonitor.detectionWindowSeconds, 9)
        ScreenshotDetector.detectionWindowSeconds = 10
        ClipboardMonitor.detectionWindowSeconds = 10
        KeyboardExtensionMonitor.detectionWindowSeconds = 10
    }

    func testApply_unsetOptionalsLeaveDefaults() {
        var setup = DSKSetup()
        setup.configuration = .disabled
        setup.autoStart = false
        DSK.shared.apply(setup)
        XCTAssertEqual(DSK.shared.currentMonitoringInterval, 60)
    }

    func testApply_riskContextAndProviderFlowIntoAssessment() {
        var setup = DSKSetup()
        setup.configuration = .disabled.withScreenRecordingCheck(true)
        setup.screenRecordingProvider = RecordingProvider()
        setup.checkCoalescingWindow = 0
        setup.riskContext = RiskContext(sensitivity: .strict, ignoredThreats: [])
        setup.autoStart = false
        DSK.shared.apply(setup)

        XCTAssertEqual(DSK.shared.currentRiskContext.sensitivity, .strict)
        let assessment = DSK.shared.riskAssessment()
        XCTAssertGreaterThan(assessment.score, 0)
        XCTAssertEqual(DSK.shared.threatConfidences().map(\.threat), [.screenRecording])
    }

    func testApply_installsHandlers() {
        let detected = expectation(description: "threat handler")
        var setup = DSKSetup()
        setup.configuration = .disabled.withScreenRecordingCheck(true)
        setup.screenRecordingProvider = RecordingProvider()
        setup.checkCoalescingWindow = 0
        setup.threatCallbackThrottleInterval = 0
        setup.onThreatDetected = { if $0 == .screenRecording { detected.fulfill() } }
        setup.autoStart = false
        DSK.shared.apply(setup)

        DSK.shared.performCheck()
        wait(for: [detected], timeout: 2)
    }

    func testApply_retainsEventSinksUntilRemoved() {
        weak var weakSink: InlineSink?
        autoreleasepool {
            var setup = DSKSetup()
            setup.configuration = .disabled
            setup.eventSinks = [InlineSink()]
            setup.autoStart = false
            weakSink = setup.eventSinks.first as? InlineSink
            DSK.shared.apply(setup)
        }
        XCTAssertNotNil(weakSink)
        DSK.shared.removeAllEventSinks()
        XCTAssertNil(weakSink)
    }

    func testRiskAssessment_forGivenResult_doesNotRunCheck() {
        let result = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["forkSucceeded"]])
        XCTAssertGreaterThan(DSK.shared.riskAssessment(for: result).score, 0)
        XCTAssertEqual(DSK.shared.threatConfidences(for: result).first?.verdict, .confirmed)
    }
}
