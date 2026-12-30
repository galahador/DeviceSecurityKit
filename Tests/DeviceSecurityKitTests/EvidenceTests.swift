//
//  EvidenceTests.swift
//  DeviceSecurityKitTests
//
//  Created by tBug on 30/12/2026.
//

import XCTest
@testable import DeviceSecurityKit

final class EvidenceTests: XCTestCase {

    func testParsesTheThreeShapes() {
        XCTAssertEqual(Evidence("suspiciousPath(\"/x\")").check, "suspiciousPath")
        XCTAssertEqual(Evidence("suspiciousPath(\"/x\")").detail, "\"/x\"")
        XCTAssertEqual(Evidence("key: value").check, "key")
        XCTAssertEqual(Evidence("key: value").detail, "value")
        XCTAssertEqual(Evidence("DYLD=1").check, "DYLD")
        XCTAssertEqual(Evidence("DYLD=1").detail, "1")
        XCTAssertEqual(Evidence("forkSucceeded").check, "forkSucceeded")
        XCTAssertNil(Evidence("forkSucceeded").detail)
    }

    func testBuilderRoundTrips() {
        let evidence = Evidence(check: "envVar", detail: "DYLD_INSERT_LIBRARIES")
        XCTAssertEqual(evidence.raw, "envVar(DYLD_INSERT_LIBRARIES)")
        XCTAssertEqual(Evidence(evidence.raw), evidence)
    }

    func testDetailMayContainParentheses() {
        let evidence = Evidence("loadedLibrary(a(b).dylib)")
        XCTAssertEqual(evidence.check, "loadedLibrary")
        XCTAssertEqual(evidence.detail, "a(b).dylib")
    }

    func testRedaction_keepsTheCheckAndHashesTheDetail() {
        let redacted = Evidence("suspiciousPath(\"/Applications/Cydia.app\")").redacted()
        XCTAssertEqual(redacted.check, "suspiciousPath")
        XCTAssertFalse(redacted.raw.contains("Cydia"))
        XCTAssertEqual(redacted.redacted(), redacted)
        XCTAssertEqual(Evidence("forkSucceeded").redacted().raw, "forkSucceeded")
    }

    func testConfidence_matchesTheCheckExactlyNotByPrefix() {
        let exact = ConfidenceEngine.score(for: .jailbreak, evidence: ["forkSucceeded"])
        let lookalike = ConfidenceEngine.score(for: .jailbreak, evidence: ["forkSucceededSomethingElse"])
        XCTAssertGreaterThan(exact, lookalike)
    }

    func testEvidenceItems_exposeTypedValues() {
        let result = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["suspiciousPath(\"/x\")"]])
        XCTAssertEqual(result.evidenceItems(for: .jailbreak).map(\.check), ["suspiciousPath"])
        let event = ThreatEvent(threat: .jailbreak, severity: .critical, detectedAt: Date(), evidence: ["envVar(X)"])
        XCTAssertEqual(event.evidenceItems.first?.detail, "X")
    }
}
