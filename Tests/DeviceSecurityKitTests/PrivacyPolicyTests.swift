//
//  PrivacyPolicyTests.swift
//  DeviceSecurityKitTests
//
//  Created by Petar Lemajic on 29/12/2026.
//

import XCTest
@testable import DeviceSecurityKit

private final class RecordingProvider: ScreenRecordingProvider, @unchecked Sendable {
    func isScreenBeingRecorded() -> Bool { true }
}

private final class ResultSink: SecurityEventSink, @unchecked Sendable {
    let completed: XCTestExpectation
    var results: [SecurityResult] = []
    init(_ completed: XCTestExpectation) { self.completed = completed }
    func threatDetected(_ event: ThreatEvent) {}
    func checkCompleted(_ result: SecurityResult) { results.append(result); completed.fulfill() }
}

final class PrivacyPolicyTests: XCTestCase {

    private let sample = [
        "suspiciousPath(\"/Applications/Cydia.app\")",
        "envVar(\"DYLD_INSERT_LIBRARIES\")",
        "Found critical emulator-specific path: /opt/simulator",
        "DYLD_INSERT_LIBRARIES=/tmp/evil.dylib",
        "forkSucceeded"
    ]

    func testFull_isUnchanged() {
        XCTAssertEqual(PrivacyPolicy(evidence: .full).apply(to: sample), sample)
    }

    func testOmitted_dropsAllEvidence() {
        XCTAssertTrue(PrivacyPolicy(evidence: .omitted).apply(to: sample).isEmpty)
    }

    func testRedacted_hidesValuesButKeepsKind() {
        let redacted = PrivacyPolicy(evidence: .redacted).apply(to: sample)
        XCTAssertEqual(redacted.count, sample.count)
        XCTAssertTrue(redacted[0].hasPrefix("suspiciousPath(<h:"))
        XCTAssertTrue(redacted[1].hasPrefix("envVar(<h:"))
        XCTAssertTrue(redacted[2].hasPrefix("Found critical emulator-specific path: <h:"))
        XCTAssertTrue(redacted[3].hasPrefix("DYLD_INSERT_LIBRARIES=<h:"))
        XCTAssertEqual(redacted[4], "forkSucceeded")
        XCTAssertFalse(redacted.joined().contains("Cydia"))
        XCTAssertFalse(redacted.joined().contains("evil.dylib"))
    }

    func testRedaction_isDeterministicForCorrelation() {
        let policy = PrivacyPolicy(evidence: .redacted)
        XCTAssertEqual(policy.apply(to: sample), policy.apply(to: sample))
        XCTAssertNotEqual(policy.apply(to: ["a(\"x\")"]), policy.apply(to: ["a(\"y\")"]))
    }

    func testRedacted_keepsConfidencePrefixes() {
        let result = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["forkSucceeded"]])
        let redacted = result.applying(PrivacyPolicy(evidence: .redacted))
        XCTAssertEqual(redacted.confirmedThreats(), [.jailbreak])
        let path = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["envVar(\"X\")"]]).applying(PrivacyPolicy(evidence: .redacted))
        XCTAssertEqual(path.confidence(for: .jailbreak)?.verdict, .suspicious)
    }

    func testApplyingToResult_keepsThreats() {
        let result = SecurityResult(threats: [.jailbreak, .debugger], evidence: [.jailbreak: sample])
        let omitted = result.applying(PrivacyPolicy(evidence: .omitted))
        XCTAssertEqual(omitted.threats, result.threats)
        XCTAssertTrue(omitted.evidence(for: .jailbreak).isEmpty)
        XCTAssertEqual(omitted.riskScore, result.riskScore)
    }

    func testGenerateReport_honorsPolicy() {
        let result = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["suspiciousPath(\"/Applications/Cydia.app\")"]])
        XCTAssertTrue(result.generateReport(privacy: PrivacyPolicy(evidence: .full)).contains("Cydia"))
        XCTAssertFalse(result.generateReport().contains("Cydia"))
        XCTAssertFalse(result.generateReport(privacy: PrivacyPolicy(evidence: .redacted)).contains("Cydia"))
        XCTAssertFalse(result.generateReport(privacy: PrivacyPolicy(evidence: .omitted)).contains("suspiciousPath"))
    }

    func testStrictPreset() {
        XCTAssertEqual(PrivacyPolicy.strict.evidence, .redacted)
        XCTAssertFalse(PrivacyPolicy.strict.includeDeviceIdentity)
        XCTAssertEqual(PrivacyPolicy.strict.historyRetention, 86_400)
    }

    func testConfiguration_carriesPolicy() {
        XCTAssertEqual(DeviceSecurityConfiguration.default.privacy, .standard)
        XCTAssertEqual(DeviceSecurityConfiguration.default.withPrivacy(.strict).privacy, .strict)
    }

    func testConfiguration_codableRoundTripKeepsPolicy() throws {
        let config = DeviceSecurityConfiguration.default.withPrivacy(.strict)
        let decoded = try JSONDecoder().decode(DeviceSecurityConfiguration.self, from: JSONEncoder().encode(config))
        XCTAssertEqual(decoded, config)
    }

    func testMonitor_historyEventsAreRedacted() {
        let config = DeviceSecurityConfiguration.disabled.withScreenRecordingCheck(true).withPrivacy(PrivacyPolicy(evidence: .omitted))
        let monitor = SecurityMonitor(configuration: config)
        monitor.screenRecordingProvider = RecordingProvider()
        monitor.performCheck()
        XCTAssertEqual(monitor.threatHistory.count, 1)
        XCTAssertTrue(monitor.threatHistory[0].evidence.isEmpty)
    }

    func testMonitor_performCheckResultStaysRaw() {
        let config = DeviceSecurityConfiguration.disabled.withScreenRecordingCheck(true).withPrivacy(PrivacyPolicy(evidence: .omitted))
        let monitor = SecurityMonitor(configuration: config)
        monitor.screenRecordingProvider = RecordingProvider()
        XCTAssertFalse(monitor.performCheck().evidence(for: .screenRecording).isEmpty)
    }

    func testMonitor_sinkReceivesPolicyAppliedResult() {
        let config = DeviceSecurityConfiguration.disabled.withScreenRecordingCheck(true).withPrivacy(PrivacyPolicy(evidence: .omitted))
        let monitor = SecurityMonitor(configuration: config)
        monitor.screenRecordingProvider = RecordingProvider()
        let done = expectation(description: "sink")
        let sink = ResultSink(done)
        monitor.addEventSink(sink)
        monitor.performCheck()
        wait(for: [done], timeout: 2)
        XCTAssertTrue(sink.results[0].threats.contains(.screenRecording))
        XCTAssertTrue(sink.results[0].evidence(for: .screenRecording).isEmpty)
    }

    func testRetention_expiredEventsDisappear() {
        let config = DeviceSecurityConfiguration.disabled.withScreenRecordingCheck(true)
            .withPrivacy(PrivacyPolicy(historyRetention: 0.2))
        let monitor = SecurityMonitor(configuration: config)
        monitor.screenRecordingProvider = RecordingProvider()
        monitor.performCheck()
        XCTAssertEqual(monitor.threatHistory.count, 1)
        Thread.sleep(forTimeInterval: 0.4)
        XCTAssertTrue(monitor.threatHistory.isEmpty)
    }

    func testRetention_nilKeepsHistory() {
        let monitor = SecurityMonitor(configuration: .disabled.withScreenRecordingCheck(true))
        monitor.screenRecordingProvider = RecordingProvider()
        monitor.performCheck()
        Thread.sleep(forTimeInterval: 0.3)
        XCTAssertEqual(monitor.threatHistory.count, 1)
    }

    func testRetention_configureShorterPrunesImmediatelyOnNextCycle() {
        let monitor = SecurityMonitor(configuration: .disabled.withScreenRecordingCheck(true))
        monitor.screenRecordingProvider = RecordingProvider()
        monitor.checkCoalescingWindow = 0
        monitor.performCheck()
        Thread.sleep(forTimeInterval: 0.3)
        monitor.configure(.disabled.withScreenRecordingCheck(true).withPrivacy(PrivacyPolicy(historyRetention: 0.1)))
        XCTAssertTrue(monitor.threatHistory.isEmpty)
    }

    func testRedaction_isIdempotent() {
        let policy = PrivacyPolicy(evidence: .redacted)
        let once = policy.apply(to: sample)
        XCTAssertEqual(policy.apply(to: once), once)
    }

    func testRedaction_earliestDelimiterWins() {
        let policy = PrivacyPolicy(evidence: .redacted)
        let result = policy.apply(to: ["Found path: /Applications/Foo (1).app"])
        XCTAssertTrue(result[0].hasPrefix("Found path: <h:"))
        XCTAssertFalse(result[0].contains("Applications"))
    }

    func testRedaction_edgeShapesDoNotCrash() {
        let policy = PrivacyPolicy(evidence: .redacted)
        for item in ["", "(", ")", ")(", "()", "a=", "=", ": ", "x: ", "(((", "a)b(c", "name=(v)"] {
            _ = policy.apply(to: [item])
        }
    }

    func testConfigure_reRedactsExistingHistory() {
        let monitor = SecurityMonitor(configuration: .disabled.withScreenRecordingCheck(true))
        monitor.screenRecordingProvider = RecordingProvider()
        monitor.performCheck()
        XCTAssertFalse(monitor.threatHistory[0].evidence.isEmpty)
        monitor.configure(.disabled.withScreenRecordingCheck(true).withPrivacy(PrivacyPolicy(evidence: .omitted)))
        XCTAssertTrue(monitor.threatHistory[0].evidence.isEmpty)
    }

    func testLaunchSetup_privacyOverridesConfiguration() {
        var setup = DSKSetup()
        setup.configuration = .disabled
        setup.privacy = .strict
        setup.autoStart = false
        DSK.shared.apply(setup)
        XCTAssertEqual(DSK.shared.currentConfiguration().privacy, .strict)
        DSK.shared.configure(.default)
    }
}
