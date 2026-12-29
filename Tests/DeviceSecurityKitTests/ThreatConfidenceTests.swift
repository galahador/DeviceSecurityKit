//
//  ThreatConfidenceTests.swift
//  DeviceSecurityKitTests
//
//  Created by Petar Lemajic on 29/12/2026.
//

import XCTest
@testable import DeviceSecurityKit

final class ThreatConfidenceTests: XCTestCase {

    func testSingleWeakEvidence_isSuspicious() {
        let result = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["envVar(\"DYLD\")"]])
        XCTAssertEqual(result.confidence(for: .jailbreak)?.verdict, .suspicious)
        XCTAssertEqual(result.suspiciousThreats(), [.jailbreak])
        XCTAssertTrue(result.confirmedThreats().isEmpty)
    }

    func testStrongEvidence_isConfirmed() {
        let result = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["forkSucceeded"]])
        XCTAssertEqual(result.confirmedThreats(), [.jailbreak])
    }

    func testCorroboratingEvidence_promotesToConfirmed() {
        let one = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["suspiciousPath(\"/a\")"]])
        let many = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["suspiciousPath(\"/a\")", "suspiciousPath(\"/b\")", "symbolicLink(\"/c\")"]])
        XCTAssertEqual(one.confidence(for: .jailbreak)?.verdict, .suspicious)
        XCTAssertEqual(many.confidence(for: .jailbreak)?.verdict, .confirmed)
        XCTAssertGreaterThan(many.confidence(for: .jailbreak)!.score, one.confidence(for: .jailbreak)!.score)
    }

    func testDeterministicDetector_confirmedWithoutEvidence() {
        XCTAssertEqual(SecurityResult(threats: [.vpnDetected]).confirmedThreats(), [.vpnDetected])
    }

    func testMinimumConfidence_suppressesLowConfidence() {
        let result = SecurityResult(threats: [.emulator])
        XCTAssertTrue(result.confidences(policy: ConfidencePolicy(minimumConfidence: 0.6)).isEmpty)
        XCTAssertEqual(result.confidences().count, 1)
    }

    func testCustomThreshold_changesVerdict() {
        let result = SecurityResult(threats: [.debugger])
        XCTAssertEqual(result.confidence(for: .debugger, policy: ConfidencePolicy(confirmedThreshold: 0.6))?.verdict, .confirmed)
        XCTAssertEqual(result.confidence(for: .debugger)?.verdict, .suspicious)
    }

    func testRiskEngine_lowConfidenceThreatContributesLess() {
        let weak = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["envVar(\"X\")"]]).assessRisk().score
        let strong = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["forkSucceeded"]]).assessRisk().score
        XCTAssertLessThan(weak, strong)
    }

    func testRiskEngine_minimumConfidenceDropsThreat() {
        let result = SecurityResult(threats: [.emulator])
        let assessment = result.assessRisk(context: RiskContext(confidencePolicy: ConfidencePolicy(minimumConfidence: 0.9)))
        XCTAssertEqual(assessment.score, 0)
        XCTAssertEqual(assessment.level, .none)
    }
}
