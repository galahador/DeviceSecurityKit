//
//  InjectionTests.swift
//  DeviceSecurityKitTests
//
//  Created by tBug on 29/12/2026.
//

import XCTest
import MachO
@testable import DeviceSecurityKit

extension XCTestCase {
    func checkOffMain(_ monitor: SecurityMonitor) -> SecurityResult {
        let done = expectation(description: "check")
        var result = SecurityResult()
        DispatchQueue.global().async {
            result = monitor.performCheck()
            done.fulfill()
        }
        wait(for: [done], timeout: 10)
        return result
    }
}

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
        _ = checkOffMain(monitor)
        _ = checkOffMain(monitor)
        _ = checkOffMain(monitor)
        XCTAssertEqual(monitor.threatHistory.filter { $0.threat == .mdmDetected }.count, 1)
        XCTAssertTrue(monitor.currentThreats.contains(.mdmDetected))
    }

    private final class BlockingOnceDetector: Detector, @unchecked Sendable {
        let threat = SecurityThreat.jailbreak
        private let started = DispatchSemaphore(value: 0)
        private let release = DispatchSemaphore(value: 0)
        private let finished = DispatchSemaphore(value: 0)
        private let calls = LockedState(0)

        var callCount: Int { calls.withLock { $0 } }

        func run() -> [String]? {
            let call = calls.withLock { value -> Int in value += 1; return value }
            if call == 1 {
                started.signal()
                _ = release.wait(timeout: .now() + 5)
                finished.signal()
            }
            return ["suspiciousPath(\"/x\")"]
        }

        func waitUntilStarted() -> Bool {
            started.wait(timeout: .now() + 5) == .success
        }

        func waitUntilFinished() -> Bool {
            finished.wait(timeout: .now() + 5) == .success
        }

        func allowToFinish() {
            release.signal()
        }
    }

    private final class SleepingDetector: Detector, @unchecked Sendable {
        let threat: SecurityThreat
        private let delay: TimeInterval
        private let evidence: [String]?

        init(threat: SecurityThreat, delay: TimeInterval, evidence: [String]? = ["stub"]) {
            self.threat = threat
            self.delay = delay
            self.evidence = evidence
        }

        func run() -> [String]? {
            if delay > 0 { Thread.sleep(forTimeInterval: delay) }
            return evidence
        }
    }

    func testOffMainCheck_runsDetectorsConcurrently() {
        let monitor = SecurityMonitor(
            configuration: .disabled.withDetectorTimeout(2.0),
            detectors: [
                SleepingDetector(threat: .mdmDetected, delay: 0.4),
                SleepingDetector(threat: .proxyDetected, delay: 0.4)
            ]
        )

        let start = Date()
        let result = checkOffMain(monitor)
        let elapsed = Date().timeIntervalSince(start)

        XCTAssertEqual(Set(result.threats), [.mdmDetected, .proxyDetected])
        XCTAssertLessThan(elapsed, 0.65)
    }

    func testOffMainCheck_reportsFinishedDetectorWhenAnotherTimesOut() {
        let monitor = SecurityMonitor(
            configuration: .disabled.withDetectorTimeout(0.1),
            detectors: [
                SleepingDetector(threat: .mdmDetected, delay: 0.4),
                SleepingDetector(threat: .proxyDetected, delay: 0)
            ]
        )

        let result = checkOffMain(monitor)

        XCTAssertEqual(result.threats, [.proxyDetected])
        XCTAssertEqual(monitor.lastDetectorDiagnostics[SecurityThreat.mdmDetected.rawValue]?.timedOut, true)
        XCTAssertEqual(monitor.lastDetectorDiagnostics[SecurityThreat.proxyDetected.rawValue]?.timedOut, false)
    }

    private func onMain<T>(_ body: () -> T) -> T {
        if Thread.isMainThread { return body() }
        return DispatchQueue.main.sync(execute: body)
    }

    func testWaiterAfterConfigureDuringInFlightCheck_doesNotReturnEmptyResult() {
        let detector = BlockingOnceDetector()
        let monitor = SecurityMonitor(configuration: .disabled, detectors: [detector])
        monitor.checkCoalescingWindow = 0

        let firstDone = expectation(description: "first check")
        DispatchQueue.global().async {
            _ = monitor.performCheck()
            firstDone.fulfill()
        }
        XCTAssertTrue(detector.waitUntilStarted())

        monitor.configure(.disabled)

        let secondDone = expectation(description: "second check")
        let secondResult = LockedState<SecurityResult?>(nil)
        DispatchQueue.global().async {
            secondResult.withLock { $0 = monitor.performCheck() }
            secondDone.fulfill()
        }
        Thread.sleep(forTimeInterval: 0.3)

        detector.allowToFinish()
        wait(for: [firstDone, secondDone], timeout: 10)

        XCTAssertEqual(secondResult.withLock { $0 }?.threats, [.jailbreak])
    }

    func testMainThreadCheck_joinsInFlightCheckInsteadOfRunningDetectorsAgain() {
        let detector = BlockingOnceDetector()
        let monitor = SecurityMonitor(configuration: .disabled, detectors: [detector])
        monitor.checkCoalescingWindow = 0

        let firstDone = expectation(description: "first check")
        DispatchQueue.global().async {
            _ = monitor.performCheck()
            firstDone.fulfill()
        }
        XCTAssertTrue(detector.waitUntilStarted())
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) {
            detector.allowToFinish()
        }

        let result = onMain { monitor.performCheck() }

        wait(for: [firstDone], timeout: 10)
        XCTAssertEqual(result.threats, [.jailbreak])
        XCTAssertEqual(detector.callCount, 1)
    }

    func testMainThreadCheck_skipsDetectorStillRunningFromTimedOutCycle() {
        let detector = BlockingOnceDetector()
        let config = DeviceSecurityConfiguration.disabled.withDetectorTimeout(0.05)
        let monitor = SecurityMonitor(configuration: config, detectors: [detector])
        monitor.checkCoalescingWindow = 0

        XCTAssertTrue(checkOffMain(monitor).threats.isEmpty)

        let result = onMain { monitor.performCheck() }

        XCTAssertTrue(result.threats.isEmpty)
        XCTAssertEqual(detector.callCount, 1)
        XCTAssertEqual(monitor.lastDetectorDiagnostics[SecurityThreat.jailbreak.rawValue]?.timedOut, true)

        detector.allowToFinish()
        XCTAssertTrue(detector.waitUntilFinished())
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

final class SelfProtectionTests: XCTestCase {

    func testTrampolineSignature_detectsLoadThenBranchOnX16AndX17() {
        XCTAssertTrue(DSKIntegrityChecker.hasTrampolineSignature([0x5800_0050, 0xD61F_0200, 0, 0]))
        XCTAssertTrue(DSKIntegrityChecker.hasTrampolineSignature([0xD503_201F, 0x5800_0051, 0xD61F_0220, 0]))
    }

    func testTrampolineSignature_ignoresOrdinaryPrologue() {
        XCTAssertFalse(DSKIntegrityChecker.hasTrampolineSignature([0xA9BF_7BFD, 0x9100_03FD, 0xD503_201F, 0xD65F_03C0]))
        XCTAssertFalse(DSKIntegrityChecker.hasTrampolineSignature([0x5800_0050, 0xD61F_0220, 0, 0]))
        XCTAssertFalse(DSKIntegrityChecker.hasTrampolineSignature([]))
    }

    func testCriticalFunctions_allResolveAndNoneStartWithTrampoline() {
        let pointers = DSKIntegrityChecker.allCriticalFunctionPointers()
        XCTAssertGreaterThan(pointers.count, 25)
        for pointer in pointers {
            var info = Dl_info()
            XCTAssertNotEqual(dladdr(pointer, &info), 0)
            let words = (0..<4).map { pointer.load(fromByteOffset: $0 * 4, as: UInt32.self) }
            XCTAssertFalse(DSKIntegrityChecker.hasTrampolineSignature(words))
        }
    }
}

final class SensitiveMethodTests: XCTestCase {

    @objc(DSKSensitiveProbe) private class Probe: NSObject {
        @objc func secret() -> Bool { true }
        @objc class func classSecret() -> Bool { true }
    }

    override func setUp() {
        super.setUp()
        SensitiveMethodDetector.resetBaseline()
    }

    func testBaseline_firstSightRecordsAndLaterChangeIsReported() {
        XCTAssertFalse(SensitiveMethodDetector.hasChangedSinceBaseline(label: "-A.b", address: 100))
        XCTAssertFalse(SensitiveMethodDetector.hasChangedSinceBaseline(label: "-A.b", address: 100))
        XCTAssertTrue(SensitiveMethodDetector.hasChangedSinceBaseline(label: "-A.b", address: 200))
        XCTAssertFalse(SensitiveMethodDetector.hasChangedSinceBaseline(label: "-A.other", address: 200))
    }

    func testCollectEvidence_replacedImplementationIsReportedEvenInTrustedImage() {
        let image = Bundle(for: Self.self).executablePath.map { ($0 as NSString).lastPathComponent } ?? "xctest"
        let method = SensitiveMethod(className: "DSKSensitiveProbe", selector: "secret", allowedImages: [image])
        XCTAssertTrue(SensitiveMethodDetector.collectEvidence([method]).isEmpty)
        guard let cls = NSClassFromString("DSKSensitiveProbe"),
              let original = class_getInstanceMethod(cls, NSSelectorFromString("secret")) else {
            return XCTFail("Could not locate DSKSensitiveProbe.secret")
        }
        let originalIMP = method_getImplementation(original)
        let replacement: @convention(block) (AnyObject) -> Bool = { _ in false }
        method_setImplementation(original, imp_implementationWithBlock(replacement))
        defer { method_setImplementation(original, originalIMP) }
        XCTAssertTrue(SensitiveMethodDetector.collectEvidence([method]).contains { $0.hasPrefix("sensitiveMethodChanged") })
    }

    func testIsHooked_unresolvedImageIsHooked() {
        XCTAssertTrue(SensitiveMethodDetector.isHooked(imagePath: nil, appExecutable: "/app", allowedImages: []))
    }

    func testIsHooked_systemAndAppImagesAreTrusted() {
        XCTAssertFalse(SensitiveMethodDetector.isHooked(imagePath: "/usr/lib/libobjc.A.dylib", appExecutable: "/app", allowedImages: []))
        XCTAssertFalse(SensitiveMethodDetector.isHooked(imagePath: "/app", appExecutable: "/app", allowedImages: []))
    }

    func testIsHooked_foreignImageNeedsAllowlist() {
        XCTAssertTrue(SensitiveMethodDetector.isHooked(imagePath: "/var/jb/tweak.dylib", appExecutable: "/app", allowedImages: []))
        XCTAssertFalse(SensitiveMethodDetector.isHooked(imagePath: "/var/jb/tweak.dylib", appExecutable: "/app", allowedImages: ["tweak.dylib"]))
    }

    func testCollectEvidence_systemMethodIsClean() {
        let methods = [SensitiveMethod(className: "NSString", selector: "uppercaseString")]
        XCTAssertTrue(SensitiveMethodDetector.collectEvidence(methods).isEmpty)
    }

    func testCollectEvidence_methodFromUnlistedImageIsReportedUntilAllowed() {
        let strict = [SensitiveMethod(className: "DSKSensitiveProbe", selector: "secret"),
                      SensitiveMethod(className: "DSKSensitiveProbe", selector: "classSecret", isClassMethod: true)]
        XCTAssertEqual(SensitiveMethodDetector.collectEvidence(strict).count, 2)
        let image = Bundle(for: Self.self).executablePath.map { ($0 as NSString).lastPathComponent } ?? "xctest"
        let allowed = strict.map { SensitiveMethod(className: $0.className, selector: $0.selector, isClassMethod: $0.isClassMethod, allowedImages: [image]) }
        XCTAssertTrue(SensitiveMethodDetector.collectEvidence(allowed).isEmpty)
    }

    func testCollectEvidence_unknownClassOrSelectorIsIgnored() {
        let methods = [SensitiveMethod(className: "NoSuchClassAnywhere", selector: "x"),
                       SensitiveMethod(className: "NSString", selector: "noSuchSelector")]
        XCTAssertTrue(SensitiveMethodDetector.collectEvidence(methods).isEmpty)
    }

    func testMonitorReportsSensitiveMethodAsSwizzling() {
        let config = DeviceSecurityConfiguration.disabled
            .withSwizzlingDetection(true)
            .withSensitiveMethods([SensitiveMethod(className: "DSKSensitiveProbe", selector: "secret")])
        let result = SecurityMonitor(configuration: config).performCheck()
        XCTAssertTrue(result.evidence(for: .methodSwizzling).contains { $0.hasPrefix("sensitiveMethodHooked") })
    }
}

final class TimeoutAndDopamineTests: XCTestCase {

    private struct Sleeper: Detector {
        let threat = SecurityThreat.fridaDetected
        func run() -> [String]? { Thread.sleep(forTimeInterval: 0.6); return nil }
    }

    func testStalledDetectorIsInvisibleByDefault() {
        let config = DeviceSecurityConfiguration.disabled.withDetectorTimeout(0.1)
        let result = checkOffMain(SecurityMonitor(configuration: config, detectors: [Sleeper()]))
        XCTAssertTrue(result.threats.isEmpty)
    }

    func testStalledDetectorIsFlaggedWhenEnabled() {
        let config = DeviceSecurityConfiguration.disabled.withDetectorTimeout(0.1).withFlagDetectorTimeouts(true)
        let result = checkOffMain(SecurityMonitor(configuration: config, detectors: [Sleeper()]))
        XCTAssertEqual(result.threats, [.fridaDetected])
        XCTAssertEqual(result.evidence(for: .fridaDetected), ["detectorTimedOut"])
    }

    func testStalledDetectorCanBeIgnored() {
        let config = DeviceSecurityConfiguration.disabled.withDetectorTimeout(0.1)
            .withFlagDetectorTimeouts(true).withIgnoredChecks(["detectorTimedOut"])
        XCTAssertTrue(checkOffMain(SecurityMonitor(configuration: config, detectors: [Sleeper()])).threats.isEmpty)
    }

    func testDopamineMarker_matchesOnlyDOPAPrefixOfSixteenBytes() {
        let marker = Data("DOPA".utf8) + Data(repeating: 7, count: 12)
        XCTAssertTrue(DopamineDetector.isDopamineUUID(marker))
        XCTAssertFalse(DopamineDetector.isDopamineUUID(Data(repeating: 7, count: 16)))
        XCTAssertFalse(DopamineDetector.isDopamineUUID(Data("DOPA".utf8)))
        XCTAssertFalse(DopamineDetector.isDopamineUUID(nil))
    }

    func testDopamineEvidence_isEmptyOnAStockProcess() {
        XCTAssertTrue(DopamineDetector.collectEvidence().isEmpty)
    }

    func testDopamineUUIDParser_readsUUIDFromSelfImageHeader() {
        var info = Dl_info()
        XCTAssertNotEqual(dladdr(FunctionAddress.of(DopamineDetector.collectEvidence as () -> [String]), &info), 0)
        guard let base = info.dli_fbase else {
            return XCTFail("Could not resolve dladdr base address for DopamineDetector")
        }
        let header = base.assumingMemoryBound(to: mach_header_64.self).pointee
        let uuid = DopamineDetector.uuid(inHeaderOfSize: MemoryLayout<mach_header_64>.size + Int(header.sizeofcmds), header: base)
        XCTAssertEqual(uuid?.count, 16)
    }
}
