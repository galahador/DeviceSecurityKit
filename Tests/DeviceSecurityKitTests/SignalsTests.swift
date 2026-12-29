//
//  SignalsTests.swift
//  DeviceSecurityKitTests
//
//  Created by tBug on 29/12/2026.
//

import XCTest
@testable import DeviceSecurityKit

final class SignalsTests: XCTestCase {

    func testInstallSource_appStoreHasReceiptAndNoProfile() {
        let source = InstallSourceDetector.classify(profile: nil, receiptName: "receipt", receiptExists: true, trollStoreMarker: false)
        XCTAssertEqual(source, .appStore)
    }

    func testInstallSource_testFlightUsesSandboxReceipt() {
        let source = InstallSourceDetector.classify(profile: nil, receiptName: "sandboxReceipt", receiptExists: true, trollStoreMarker: false)
        XCTAssertEqual(source, .testFlight)
    }

    func testInstallSource_profileWithGetTaskAllowIsDevelopment() {
        let profile: [String: Any] = ["Entitlements": ["get-task-allow": true]]
        XCTAssertEqual(InstallSourceDetector.classify(profile: profile, receiptName: nil, receiptExists: false, trollStoreMarker: false), .development)
    }

    func testInstallSource_profileForAllDevicesIsEnterprise() {
        let profile: [String: Any] = ["ProvisionsAllDevices": true]
        XCTAssertEqual(InstallSourceDetector.classify(profile: profile, receiptName: nil, receiptExists: false, trollStoreMarker: false), .adHocOrEnterprise)
    }

    func testInstallSource_noProfileNoReceiptWithMarkerIsTrollStore() {
        XCTAssertEqual(InstallSourceDetector.classify(profile: nil, receiptName: "sandboxReceipt", receiptExists: false, trollStoreMarker: true), .trollStore)
        XCTAssertEqual(InstallSourceDetector.classify(profile: nil, receiptName: nil, receiptExists: false, trollStoreMarker: false), .sideloaded)
    }

    func testInstallSource_trustedOnlyForStoreAndTestFlight() {
        XCTAssertTrue(InstallSource.appStore.isTrusted)
        XCTAssertTrue(InstallSource.testFlight.isTrusted)
        XCTAssertFalse(InstallSource.trollStore.isTrusted)
        XCTAssertFalse(InstallSource.development.isTrusted)
    }

    func testLockdownMode_readsDefaultsFlag() {
        let defaults = UserDefaults(suiteName: "dsk.tests.lockdown")!
        defaults.removePersistentDomain(forName: "dsk.tests.lockdown")
        XCTAssertFalse(LockdownModeDetector.isEnabled(defaults: defaults))
        defaults.set(true, forKey: "LDMGlobalEnabled")
        XCTAssertTrue(LockdownModeDetector.isEnabled(defaults: defaults))
    }

    func testClockRollback_noBaselineReportsNothing() {
        XCTAssertTrue(ClockRollbackDetector.evaluate(now: 1000, monotonic: 10, baseline: nil).isEmpty)
    }

    func testClockRollback_wallClockMovedBackwardIsReported() {
        let baseline = ClockRollbackDetector.Baseline(wall: 10_000, monotonic: 100)
        let evidence = ClockRollbackDetector.evaluate(now: 5_000, monotonic: 160, baseline: baseline)
        XCTAssertEqual(evidence.count, 1)
        XCTAssertTrue(evidence[0].hasPrefix("wallClockWentBackward"))
    }

    func testClockRollback_forwardJumpWithinSameBootIsReported() {
        let baseline = ClockRollbackDetector.Baseline(wall: 10_000, monotonic: 100)
        let evidence = ClockRollbackDetector.evaluate(now: 20_000, monotonic: 160, baseline: baseline)
        XCTAssertTrue(evidence.first?.hasPrefix("wallClockJump") == true)
    }

    func testClockRollback_normalProgressAndRebootAreQuiet() {
        let baseline = ClockRollbackDetector.Baseline(wall: 10_000, monotonic: 100)
        XCTAssertTrue(ClockRollbackDetector.evaluate(now: 10_060, monotonic: 160, baseline: baseline).isEmpty)
        XCTAssertTrue(ClockRollbackDetector.evaluate(now: 12_000, monotonic: 5, baseline: baseline).isEmpty)
    }

    func testClockRollback_collectEvidenceStoresBaselineBetweenCalls() {
        let defaults = UserDefaults(suiteName: "dsk.tests.clock")!
        defaults.removePersistentDomain(forName: "dsk.tests.clock")
        XCTAssertNil(ClockRollbackDetector.collectEvidence(defaults: defaults, now: 10_000, monotonic: 100))
        XCTAssertNotNil(ClockRollbackDetector.collectEvidence(defaults: defaults, now: 1_000, monotonic: 160))
        XCTAssertNil(ClockRollbackDetector.collectEvidence(defaults: defaults, now: 1_060, monotonic: 220))
    }

    func testMissingSchemesWarning_whenNothingDeclared() {
        XCTAssertNotNil(JailbreakDetector.missingQueriedSchemesWarning(declared: nil))
        XCTAssertNotNil(JailbreakDetector.missingQueriedSchemesWarning(declared: ["other"]))
        XCTAssertNil(JailbreakDetector.missingQueriedSchemesWarning(declared: ["cydia"]))
    }

    func testIntegrityAnchors_teamIDComesFromAccessGroupPrefix() {
        XCTAssertEqual(IntegrityAnchors.teamID(fromAccessGroup: "ABCDE12345.com.example.app"), "ABCDE12345")
        XCTAssertNil(IntegrityAnchors.teamID(fromAccessGroup: "test.com.example.app"))
    }

    func testIntegrityAnchors_snippetListsOnlyKnownValues() {
        let anchors = IntegrityAnchors(bundleID: "a.b", teamID: "ABCDE12345", certificateHash: nil)
        XCTAssertTrue(anchors.configSnippet.contains("withExpectedTeamID(\"ABCDE12345\")"))
        XCTAssertFalse(anchors.configSnippet.contains("withAntiRepackagingCheck"))
    }

    private struct Stub: Detector {
        let threat: SecurityThreat
        func run() -> [String]? { ["stub"] }
    }

    func testDecision_cleanResultIsAllowed() {
        let decision = SecurityResult().decision()
        XCTAssertEqual(decision.action, .allow)
        XCTAssertEqual(decision.score, 0)
        XCTAssertTrue(decision.reasons.isEmpty)
    }

    func testDecision_criticalThreatIsBlocked() {
        let result = SecurityResult(threats: [.jailbreak, .fridaDetected], evidence: [.jailbreak: ["forkSucceeded"], .fridaDetected: ["fridaGadget"]])
        let decision = result.decision()
        XCTAssertEqual(decision.action, .block)
        XCTAssertGreaterThanOrEqual(decision.score, 75)
        XCTAssertEqual(Set(decision.reasons), [.jailbreak, .fridaDetected])
    }

    func testDecision_lowSignalIsReviewOrAllowAndPolicyCanForceBlock() {
        let result = SecurityResult(threats: [.mdmDetected], evidence: [.mdmDetected: ["managedAppConfigurationPresent"]])
        XCTAssertNotEqual(result.decision().action, .block)
        let forced = result.decision(policy: DecisionPolicy(blockingThreats: [.mdmDetected]))
        XCTAssertEqual(forced.action, .block)
    }

    func testMonitorReportsNewInformationalThreats() {
        let monitor = SecurityMonitor(detectors: [Stub(threat: .lockdownMode), Stub(threat: .untrustedInstall), Stub(threat: .clockRollback)])
        XCTAssertEqual(Set(monitor.performCheck().threats), [.lockdownMode, .untrustedInstall, .clockRollback])
        XCTAssertTrue([.low].contains(SecurityThreat.lockdownMode.severity))
    }

    func testAllPresetEnablesNewSignals() {
        XCTAssertTrue(DeviceSecurityConfiguration.all.installSourceCheckEnabled)
        XCTAssertTrue(DeviceSecurityConfiguration.all.lockdownModeDetectionEnabled)
        XCTAssertTrue(DeviceSecurityConfiguration.all.clockRollbackDetectionEnabled)
        XCTAssertFalse(DeviceSecurityConfiguration.default.installSourceCheckEnabled)
    }
}

final class SymlinkTests: XCTestCase {
    func testIsSymbolicLink_distinguishesLinksFilesAndMissingPaths() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("file")
        let link = dir.appendingPathComponent("link")
        try Data().write(to: file)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        XCTAssertTrue(JailbreakDetector.isSymbolicLink(link.path))
        XCTAssertFalse(JailbreakDetector.isSymbolicLink(file.path))
        XCTAssertFalse(JailbreakDetector.isSymbolicLink(dir.appendingPathComponent("missing").path))
    }
}
