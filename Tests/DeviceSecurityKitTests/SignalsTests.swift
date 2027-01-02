//
//  SignalsTests.swift
//  DeviceSecurityKitTests
//
//  Created by tBug on 29/12/2026.
//

import XCTest
import CryptoKit
import Darwin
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

    func testInstallSource_allowListControlsWhatIsReported() {
        XCTAssertNotNil(InstallSourceDetector.evidence(for: .adHocOrEnterprise, allowed: [.appStore, .testFlight]))
        XCTAssertNil(InstallSourceDetector.evidence(for: .adHocOrEnterprise, allowed: [.appStore, .testFlight, .adHocOrEnterprise]))
        XCTAssertNil(InstallSourceDetector.evidence(for: .appStore, allowed: [.appStore]))
        XCTAssertNotNil(InstallSourceDetector.evidence(for: .appStore, allowed: [.testFlight]))
        XCTAssertNil(InstallSourceDetector.evidence(for: .simulator, allowed: []))
    }

    func testBundleIdentifierMismatch() {
        XCTAssertFalse(DSKU09.bundleIdentifierMismatch(expected: nil, actual: "a.b"))
        XCTAssertFalse(DSKU09.bundleIdentifierMismatch(expected: "a.b", actual: "a.b"))
        XCTAssertTrue(DSKU09.bundleIdentifierMismatch(expected: "a.b", actual: "a.c"))
        XCTAssertTrue(DSKU09.bundleIdentifierMismatch(expected: "a.b", actual: nil))
    }

    func testMonitorReportsBundleIdentifierMismatchUnderAppIntegrity() {
        let config = DeviceSecurityConfiguration.disabled.withAppIntegrityCheck(true).withExpectedBundleID("not.this.app")
        let result = SecurityMonitor(configuration: config).performCheck()
        XCTAssertTrue(result.evidence(for: .appIntegrity).contains("bundleIdentifierMismatch"))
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

    func testClockRollback_collectEvidenceThrottlesBaselineWrites() {
        let defaults = UserDefaults(suiteName: "dsk.tests.clock.throttle")!
        defaults.removePersistentDomain(forName: "dsk.tests.clock.throttle")
        XCTAssertNil(ClockRollbackDetector.collectEvidence(defaults: defaults, now: 10_000, monotonic: 100))
        XCTAssertNil(ClockRollbackDetector.collectEvidence(defaults: defaults, now: 10_010, monotonic: 110))
        XCTAssertEqual(defaults.array(forKey: "500827d8e22f") as? [Double], [10_000, 100])
        XCTAssertNil(ClockRollbackDetector.collectEvidence(defaults: defaults, now: 10_060, monotonic: 160))
        XCTAssertEqual(defaults.array(forKey: "500827d8e22f") as? [Double], [10_060, 160])
    }

    func testClockRollback_collectEvidenceRebaselinesAfterReboot() {
        let defaults = UserDefaults(suiteName: "dsk.tests.clock.reboot")!
        defaults.removePersistentDomain(forName: "dsk.tests.clock.reboot")
        XCTAssertNil(ClockRollbackDetector.collectEvidence(defaults: defaults, now: 10_000, monotonic: 1_000))
        XCTAssertNil(ClockRollbackDetector.collectEvidence(defaults: defaults, now: 10_010, monotonic: 10))
        XCTAssertEqual(defaults.array(forKey: "500827d8e22f") as? [Double], [10_010, 10])
    }

    func testMissingSchemesWarning_whenNothingDeclared() {
        XCTAssertNotNil(DSKU01.missingQueriedSchemesWarning(declared: nil))
        XCTAssertNotNil(DSKU01.missingQueriedSchemesWarning(declared: ["other"]))
        XCTAssertNil(DSKU01.missingQueriedSchemesWarning(declared: ["cydia"]))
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
        XCTAssertTrue(DeviceSecurityConfiguration.all.isEnabled(.untrustedInstall))
        XCTAssertTrue(DeviceSecurityConfiguration.all.isEnabled(.lockdownMode))
        XCTAssertTrue(DeviceSecurityConfiguration.all.isEnabled(.clockRollback))
        XCTAssertFalse(DeviceSecurityConfiguration.default.isEnabled(.untrustedInstall))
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
        XCTAssertTrue(DSKU01.isSymbolicLink(link.path))
        XCTAssertFalse(DSKU01.isSymbolicLink(file.path))
        XCTAssertFalse(DSKU01.isSymbolicLink(dir.appendingPathComponent("missing").path))
    }
}

final class ConfirmedTriggerTests: XCTestCase {

    func testConfirmedTrigger_needsConfirmationAndSeverity() {
        let countermeasure = Countermeasure(trigger: .confirmed(minimumSeverity: .critical)) { _ in }
        XCTAssertTrue(countermeasure.matches(.jailbreak, confirmed: [.jailbreak]))
        XCTAssertFalse(countermeasure.matches(.jailbreak, confirmed: []))
        XCTAssertFalse(countermeasure.matches(.vpnDetected, confirmed: [.vpnDetected]))
        XCTAssertFalse(countermeasure.matches(.jailbreak))
    }

    func testOtherTriggersIgnoreConfirmation() {
        let countermeasure = Countermeasure(trigger: .anyThreat) { _ in }
        XCTAssertTrue(countermeasure.matches(.vpnDetected, confirmed: []))
    }

    func testMonitorFiresConfirmedCountermeasureOnlyForStrongEvidence() {
        struct Weak: Detector { let threat = SecurityThreat.jailbreak; func run() -> [String]? { ["urlSchemeResponds(\"cydia://\")"] } }
        struct Strong: Detector { let threat = SecurityThreat.jailbreak; func run() -> [String]? { ["forkSucceeded"] } }
        let fired = LockedState<[SecurityThreat]>([])
        func run(_ detector: any Detector) -> [SecurityThreat] {
            fired.withLock { $0.removeAll() }
            let monitor = SecurityMonitor(configuration: .disabled, detectors: [detector])
            monitor.addCountermeasure(Countermeasure(trigger: .confirmed(minimumSeverity: .critical), throttled: false) { threat in
                fired.withLock { $0.append(threat) }
            })
            _ = monitor.performCheck()
            let done = expectation(description: "main")
            DispatchQueue.main.async { done.fulfill() }
            wait(for: [done], timeout: 2)
            return fired.withLock { $0 }
        }
        XCTAssertTrue(run(Weak()).isEmpty)
        XCTAssertEqual(run(Strong()), [.jailbreak])
    }

    func testMonitorUsesConfiguredConfidencePolicyForConfirmedCountermeasure() {
        struct Weak: Detector { let threat = SecurityThreat.jailbreak; func run() -> [String]? { ["urlSchemeResponds(\"cydia://\")"] } }
        let fired = LockedState<[SecurityThreat]>([])
        let monitor = SecurityMonitor(configuration: .disabled, detectors: [Weak()])
        monitor.checkCoalescingWindow = 0
        monitor.addCountermeasure(Countermeasure(trigger: .confirmed(minimumSeverity: .critical), throttled: false) { threat in
            fired.withLock { $0.append(threat) }
        })
        let dsk = DSK(monitor: monitor)

        _ = dsk.performCheck()
        let standardFlush = expectation(description: "standard")
        DispatchQueue.main.async { standardFlush.fulfill() }
        wait(for: [standardFlush], timeout: 2)
        XCTAssertTrue(fired.withLock { $0 }.isEmpty)

        let policy = ConfidencePolicy(confirmedThreshold: 0.4)
        dsk.riskContext(RiskContext(confidencePolicy: policy))
        XCTAssertEqual(monitor.confidencePolicy, policy)

        _ = dsk.performCheck()
        let policyFlush = expectation(description: "policy")
        DispatchQueue.main.async { policyFlush.fulfill() }
        wait(for: [policyFlush], timeout: 2)
        XCTAssertEqual(fired.withLock { $0 }, [.jailbreak])
    }

    func testMonitorAppliesMinimumConfidenceFromConfiguredPolicyToConfirmedCountermeasure() {
        struct Strong: Detector { let threat = SecurityThreat.jailbreak; func run() -> [String]? { ["forkSucceeded"] } }
        let fired = LockedState<[SecurityThreat]>([])
        let monitor = SecurityMonitor(configuration: .disabled, detectors: [Strong()])
        monitor.checkCoalescingWindow = 0
        monitor.addCountermeasure(Countermeasure(trigger: .confirmed(minimumSeverity: .critical), throttled: false) { threat in
            fired.withLock { $0.append(threat) }
        })
        let dsk = DSK(monitor: monitor)
        dsk.riskContext(RiskContext(confidencePolicy: ConfidencePolicy(minimumConfidence: 0.99)))

        _ = dsk.performCheck()
        let done = expectation(description: "main")
        DispatchQueue.main.async { done.fulfill() }
        wait(for: [done], timeout: 2)
        XCTAssertTrue(fired.withLock { $0 }.isEmpty)
    }
}

final class FridaThreadTests: XCTestCase {
    func testFridaThreadNames() {
        XCTAssertTrue(DSKU02.isFridaThreadName("gum-js-loop"))
        XCTAssertTrue(DSKU02.isFridaThreadName("pool-frida"))
        XCTAssertFalse(DSKU02.isFridaThreadName("com.apple.main-thread"))
        XCTAssertFalse(DSKU02.isFridaThreadName("gmain"))
        XCTAssertFalse(DSKU02.isFridaThreadName(""))
    }

    func testThreadEvidence_cleanProcessHasNone() {
        XCTAssertTrue(DSKU02.fridaThreadEvidence().isEmpty)
    }

    func testForceFlatNamespace_notSetInTests() {
        XCTAssertFalse(DSKU04.forceFlatNamespaceSet())
    }
}

final class EncryptionTests: XCTestCase {
    func testEvidence_onlyForStoreBuildsWithCryptIDZero() {
        XCTAssertEqual(ExecutableEncryptionDetector.evidence(cryptID: 0, source: .appStore), ["executableNotEncrypted"])
        XCTAssertEqual(ExecutableEncryptionDetector.evidence(cryptID: 0, source: .testFlight), ["executableNotEncrypted"])
        XCTAssertNil(ExecutableEncryptionDetector.evidence(cryptID: 1, source: .appStore))
        XCTAssertNil(ExecutableEncryptionDetector.evidence(cryptID: nil, source: .appStore))
        XCTAssertNil(ExecutableEncryptionDetector.evidence(cryptID: 0, source: .development))
        XCTAssertNil(ExecutableEncryptionDetector.evidence(cryptID: 0, source: .trollStore))
        XCTAssertNil(ExecutableEncryptionDetector.evidence(cryptID: 0, source: .simulator))
    }

    func testMainExecutableParsing_doesNotCrashAndIsUnencryptedOffDevice() {
        let cryptID = ExecutableEncryptionDetector.mainExecutableCryptID()
        XCTAssertTrue(cryptID == nil || cryptID == 0 || cryptID == 1)
    }

    func testSourceNotAStoreBuildReportsNothing() {
        XCTAssertNil(ExecutableEncryptionDetector.collectEvidence())
    }

    func testCheckIsOffByDefaultAndOnInAll() {
        XCTAssertFalse(DeviceSecurityConfiguration.default.decryptedAppCheckEnabled)
        XCTAssertTrue(DeviceSecurityConfiguration.all.decryptedAppCheckEnabled)
    }
}

final class ValidationReportTests: XCTestCase {

    private struct Fixed: Detector {
        let threat: SecurityThreat
        let evidence: [String]?
        func run() -> [String]? { evidence }
    }

    func testReport_listsFiredCleanAndFlagsBaselineViolations() {
        let monitor = SecurityMonitor(detectors: [
            Fixed(threat: .jailbreak, evidence: ["suspiciousPath(\"/var/jb\")", "urlSchemeResponds(\"sileo://\")"]),
            Fixed(threat: .vpnDetected, evidence: ["vpnConnectionActive"]),
            Fixed(threat: .fridaDetected, evidence: nil)
        ])
        let report = monitor.validationReport()
        XCTAssertEqual(Set(report.firedThreats), [.jailbreak, .vpnDetected])
        XCTAssertEqual(report.cleanDeviceViolations, [.jailbreak])
        XCTAssertTrue(report.firedChecks.contains("jailbreak.suspiciousPath"))
        XCTAssertTrue(report.firedChecks.contains("jailbreak.urlSchemeResponds"))
        XCTAssertTrue(report.text.contains("jailbreak: FIRED"))
        XCTAssertTrue(report.text.contains("fridaDetected: clean"))
    }

    func testReport_marksDisabledBuiltInDetectorsAsOff() {
        let report = SecurityMonitor(configuration: .jailbreakOnly).validationReport()
        XCTAssertFalse(report.detectors.first { $0.threat == .debugger }!.enabled)
        XCTAssertTrue(report.detectors.first { $0.threat == .jailbreak }!.enabled)
        XCTAssertTrue(report.text.contains("debugger: off"))
    }

    func testReport_stockSimulatorProcessHasNoBaselineViolations() {
        let report = SecurityMonitor(configuration: .production).validationReport()
        XCTAssertTrue(report.cleanDeviceViolations.isEmpty, "unexpected: \(report.cleanDeviceViolations) \(report.text)")
    }
}

final class ScoringTableTests: XCTestCase {

    func testSingleSignalScoresAreLocked() {
        let table: [(SecurityThreat, String, Double, ThreatVerdict)] = [
            (.jailbreak, "forkSucceeded", 0.95, .confirmed),
            (.jailbreak, "dopamineDyldMarker", 0.95, .confirmed),
            (.jailbreak, "sandboxEscapeWritable(\"/private/x\")", 0.9, .confirmed),
            (.jailbreak, "antiDetectionTool(\"x\")", 0.8, .confirmed),
            (.jailbreak, "prebootPath(\"/x\")", 0.7, .suspicious),
            (.jailbreak, "suspiciousPath(\"/x\")", 0.6, .suspicious),
            (.jailbreak, "symbolicLink(\"/x\")", 0.6, .suspicious),
            (.jailbreak, "urlSchemeResponds(\"cydia://\")", 0.5, .suspicious),
            (.jailbreak, "envVar(\"X\")", 0.4, .suspicious),
            (.fridaDetected, "fridaGadget", 0.95, .confirmed),
            (.fridaDetected, "fridaServerFilesystemArtifact(\"/x\")", 0.9, .confirmed),
            (.fridaDetected, "fridaThread(\"gum-js-loop\")", 0.9, .confirmed),
            (.fridaDetected, "fridaSymbol(\"x\")", 0.85, .confirmed),
            (.fridaDetected, "loadedLibrary(\"x\")", 0.8, .confirmed),
            (.fridaDetected, "openPort(27042)", 0.4, .suspicious),
            (.dylibInjection, "unexpectedLoadCommand(\"x\")", 0.9, .confirmed),
            (.dylibInjection, "injectedImage(\"x\")", 0.8, .confirmed),
            (.dylibInjection, "envVar(\"x\")", 0.5, .suspicious)
        ]
        for (threat, evidence, score, verdict) in table {
            let result = SecurityResult(threats: [threat], evidence: [threat: [evidence]])
            let confidence = result.confidence(for: threat)
            XCTAssertEqual(confidence?.score ?? -1, score, accuracy: 0.0001, "\(threat) \(evidence)")
            XCTAssertEqual(confidence?.verdict, verdict, "\(threat) \(evidence)")
        }
    }

    func testPolicyCanOverrideThreatAndEvidenceWeights() {
        let result = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["urlSchemeResponds(\"cydia://\")"]])
        let stricter = ConfidencePolicy(evidenceWeights: ["urlSchemeResponds(": 0.9])
        XCTAssertEqual(result.confidence(for: .jailbreak, policy: stricter)?.verdict, .confirmed)
        XCTAssertEqual(result.confidence(for: .jailbreak)?.verdict, .suspicious)
        let reweighted = ConfidencePolicy(threatWeights: [.vpnDetected: 0.1])
        let vpn = SecurityResult(threats: [.vpnDetected], evidence: [.vpnDetected: ["vpnConnectionActive"]])
        XCTAssertEqual(vpn.confidence(for: .vpnDetected, policy: reweighted)?.score ?? -1, 0.1, accuracy: 0.0001)
    }

    func testMoreSpecificEvidenceOverrideWins() {
        let policy = ConfidencePolicy(evidenceWeights: ["suspicious": 0.1, "suspiciousPath(": 0.99])
        XCTAssertEqual(ConfidenceEngine.score(for: .jailbreak, evidence: ["suspiciousPath(\"/x\")"], policy: policy), 0.99, accuracy: 0.0001)
    }

    func testOverridesAreClampedToUnitRange() {
        let policy = ConfidencePolicy(threatWeights: [.emulator: 7], evidenceWeights: ["x": -3])
        XCTAssertEqual(ConfidenceEngine.score(for: .emulator, evidence: [], policy: policy), 1)
        XCTAssertEqual(ConfidenceEngine.score(for: .emulator, evidence: ["x"], policy: policy), 0)
    }

    func testRiskThresholdsMoveTheLevels() {
        XCTAssertEqual(RiskLevel(score: 0.3), .medium)
        XCTAssertEqual(RiskLevel(score: 0.3, thresholds: RiskThresholds(low: 0.4, medium: 0.6, high: 0.8)), .low)
        XCTAssertEqual(RiskLevel(score: 0, thresholds: .standard), .none)
        XCTAssertEqual(RiskLevel(score: 0.9), .critical)
    }

    func testRiskAssessmentUsesContextWeightsAndThresholds() {
        let result = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["suspiciousPath(\"/x\")"]])
        let standard = result.assessRisk()
        let quiet = result.assessRisk(context: RiskContext(confidencePolicy: ConfidencePolicy(evidenceWeights: ["suspiciousPath(": 0.1])))
        XCTAssertLessThan(quiet.score, standard.score)
        let coarse = result.assessRisk(context: RiskContext(thresholds: RiskThresholds(low: 0.9, medium: 0.95, high: 0.99)))
        XCTAssertEqual(coarse.level, .low)
    }
}

final class AttestedReportTests: XCTestCase {

    private func softwareSignedReport(nonce: String) throws -> SignedSecurityReport {
        let key = P256.Signing.PrivateKey()
        let payload = try JSONEncoder.dskReport.encode(DSKReportPayload(nonce: nonce, generatedAt: Date(), result: SecurityResult(), identity: nil))
        return SignedSecurityReport(payload: payload,
                                    signature: try key.signature(for: payload).derRepresentation,
                                    publicKey: key.publicKey.x963Representation,
                                    generatedAt: Date())
    }

    func testBuild_bindsChallengeIntoReportAndAssertsOverItsHash() async throws {
        let challenge = Data(repeating: 7, count: 32)
        let captured = LockedState<Data?>(nil)
        let attested = try await AttestedReportBuilder.build(
            serverNonce: challenge,
            sign: { nonce in try softwareSignedReport(nonce: nonce) },
            assert: { hash in
                captured.withLock { $0 = hash }
                return AssertionResult(keyId: "key-1", assertion: Data([1, 2, 3]))
            }
        )
        XCTAssertEqual(try attested.report.nonce(), challenge.base64EncodedString())
        XCTAssertEqual(captured.withLock { $0 }, attested.clientDataHash())
        XCTAssertEqual(attested.clientDataHash(), Data(SHA256.hash(data: attested.report.payload)))
        XCTAssertEqual(attested.keyId, "key-1")
        XCTAssertEqual(attested.assertion, Data([1, 2, 3]))
        XCTAssertTrue(attested.report.isSignatureValid())
    }

    func testBuild_rejectsShortChallengesBeforeSigningOrAsserting() async {
        let touched = LockedState(false)
        do {
            _ = try await AttestedReportBuilder.build(
                serverNonce: Data(repeating: 1, count: 15),
                sign: { _ in touched.withLock { $0 = true }; throw URLError(.badURL) },
                assert: { _ in touched.withLock { $0 = true }; throw URLError(.badURL) }
            )
            XCTFail("expected an error")
        } catch {
            XCTAssertEqual(error as? AttestedReportError, .challengeTooShort)
        }
        XCTAssertFalse(touched.withLock { $0 })
    }

    func testBuild_propagatesAssertionFailure() async {
        do {
            _ = try await AttestedReportBuilder.build(
                serverNonce: Data(repeating: 1, count: 16),
                sign: { nonce in try softwareSignedReport(nonce: nonce) },
                assert: { _ in throw AttestationError.noAttestedKey }
            )
            XCTFail("expected an error")
        } catch {
            XCTAssertEqual((error as? AttestationError).map { "\($0)" }, "noAttestedKey")
        }
    }
}

final class AutomationAndRWXTests: XCTestCase {

    func testAutomationEvidence_reportsImagesEnvironmentAndClasses() {
        let markers = AutomationDetector.markersForTesting
        XCTAssertEqual(markers.images.count, 3)
        XCTAssertEqual(markers.environment, "XCInjectBundleInto")
        let found = AutomationDetector.evidence(
            imagePaths: ["/usr/lib/libobjc.A.dylib", "/private/var/x/WebDriverAgentRunner.xctest/WebDriverAgentLib"],
            injectEnvironmentSet: true,
            loadedClasses: ["XCUIApplication"]
        )
        XCTAssertEqual(found, ["automationImage(\"WebDriverAgent\")", "automationEnv(\"XCInjectBundleInto\")", "automationClass(\"XCUIApplication\")"])
    }

    func testAutomationEvidence_cleanProcessReportsNothing() {
        XCTAssertTrue(AutomationDetector.evidence(imagePaths: ["/usr/lib/libobjc.A.dylib"], injectEnvironmentSet: false, loadedClasses: []).isEmpty)
    }

    func testAutomationDetector_seesTheXCTestHostThatRunsTheseTests() {
        XCTAssertNotNil(AutomationDetector.collectEvidence())
    }

    func testReadWriteExecuteProtection() {
        XCTAssertTrue(RWXRegionDetector.isReadWriteExecute(VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE))
        XCTAssertFalse(RWXRegionDetector.isReadWriteExecute(VM_PROT_READ | VM_PROT_EXECUTE))
        XCTAssertFalse(RWXRegionDetector.isReadWriteExecute(VM_PROT_READ | VM_PROT_WRITE))
        XCTAssertFalse(RWXRegionDetector.isReadWriteExecute(0))
    }

    func testRWXCollect_respectsLimitAndDoesNotCrash() {
        XCTAssertLessThanOrEqual(RWXRegionDetector.collectEvidence(limit: 2).count, 2)
    }

    func testNewChecksAreOptInAndOnInAll() {
        XCTAssertFalse(DeviceSecurityConfiguration.default.isEnabled(.automationDetected))
        XCTAssertFalse(DeviceSecurityConfiguration.default.rwxMemoryCheckEnabled)
        XCTAssertTrue(DeviceSecurityConfiguration.all.isEnabled(.automationDetected))
        XCTAssertTrue(DeviceSecurityConfiguration.all.rwxMemoryCheckEnabled)
        XCTAssertEqual(SecurityThreat.automationDetected.severity, .medium)
    }
}

final class HardeningTests: XCTestCase {

    func testClockRollback_tamperedBaselineValuesNeverCrash() {
        let nan = ClockRollbackDetector.Baseline(wall: .nan, monotonic: 1)
        let infinite = ClockRollbackDetector.Baseline(wall: .infinity, monotonic: .infinity)
        XCTAssertTrue(ClockRollbackDetector.evaluate(now: 100, monotonic: 1, baseline: nan).isEmpty)
        XCTAssertTrue(ClockRollbackDetector.evaluate(now: 100, monotonic: 1, baseline: infinite).isEmpty)
        XCTAssertTrue(ClockRollbackDetector.evaluate(now: .nan, monotonic: 1, baseline: .init(wall: 1, monotonic: 1)).isEmpty)
        let huge = ClockRollbackDetector.Baseline(wall: 1e300, monotonic: 0)
        XCTAssertEqual(ClockRollbackDetector.evaluate(now: 1, monotonic: 5, baseline: huge).count, 1)
    }

    func testClockRollback_hugeButFiniteJumpIsReportedWithoutOverflow() {
        let baseline = ClockRollbackDetector.Baseline(wall: 0, monotonic: 0)
        let evidence = ClockRollbackDetector.evaluate(now: 1e300, monotonic: 1, baseline: baseline)
        XCTAssertEqual(evidence.count, 1)
    }

    func testRWXWalk_terminatesOnRepeatedRuns() {
        for _ in 0..<5 { _ = RWXRegionDetector.collectEvidence(limit: 4) }
    }

    func testAttestedReport_refusesShortChallengeWithoutRunningAChecks() async {
        do {
            _ = try await DSK(monitor: SecurityMonitor(detectors: [])).attestedReport(serverNonce: Data(repeating: 0, count: 8))
            XCTFail("expected an error")
        } catch {
            XCTAssertEqual(error as? AttestedReportError, .challengeTooShort)
        }
    }
}

final class MemoryGrowthTests: XCTestCase {

    private func footprint() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? info.phys_footprint : 0
    }

    func testRepeatedFullChecksDoNotGrowMemory() {
        let monitor = SecurityMonitor(configuration: .all.withDetectorTimeout(10))
        monitor.checkCoalescingWindow = 0
        let done = expectation(description: "loop")
        var before: UInt64 = 0
        var after: UInt64 = 0
        DispatchQueue.global().async {
            for _ in 0..<5 { _ = monitor.performCheck() }
            before = self.footprint()
            for _ in 0..<40 { _ = monitor.performCheck() }
            after = self.footprint()
            done.fulfill()
        }
        wait(for: [done], timeout: 110)
        let growth = after > before ? after - before : 0
        XCTAssertLessThan(growth, 15 * 1024 * 1024, "grew by \(growth / 1024) KB over 40 checks")
    }
}

final class ReverseEngineeringScanTests: XCTestCase {
    func testLibraryScanMatchesCaseInsensitiveSubstringsOfLowercasedNames() {
        XCTAssertTrue(DSKU08.isAnyLibraryLoaded(["cycript"], in: ["/usr/lib/libcycript.dylib"]))
        XCTAssertFalse(DSKU08.isAnyLibraryLoaded(["cycript"], in: ["/usr/lib/libobjc.a.dylib"]))
        XCTAssertFalse(DSKU08.isAnyLibraryLoaded([], in: ["x"]))
        XCTAssertFalse(DSKU08.isAnyLibraryLoaded(["x"], in: []))
    }
}
