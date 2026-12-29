//
//  RiskEngineTests.swift
//  DeviceSecurityKitTests
//
//  Created by Petar Lemajic on 29/12/2026.
//

import XCTest
@testable import DeviceSecurityKit

final class RiskEngineTests: XCTestCase {

    func testSecureResult_zeroScore() {
        let assessment = SecurityResult.secure.assessRisk()
        XCTAssertEqual(assessment.score, 0)
        XCTAssertEqual(assessment.level, .none)
    }

    func testCorrelation_raisesScoreAboveSumOfParts() {
        let separate = SecurityResult(threats: [.jailbreak]).assessRisk().score
        let correlated = SecurityResult(threats: [.jailbreak, .fridaDetected])
        let assessment = correlated.assessRisk()
        XCTAssertEqual(assessment.correlations.map(\.name), ["instrumentation"])
        XCTAssertGreaterThan(assessment.score, separate)
    }

    func testUncorrelatedThreats_haveNoCorrelation() {
        let assessment = SecurityResult(threats: [.vpnDetected, .mdmDetected]).assessRisk()
        XCTAssertTrue(assessment.correlations.isEmpty)
    }

    func testMoreEvidence_raisesContribution() {
        let thin = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["a"]]).assessRisk()
        let rich = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["a", "b", "c"]]).assessRisk()
        XCTAssertGreaterThan(rich.score, thin.score)
    }

    func testSensitivity_scalesScore() {
        let result = SecurityResult(threats: [.emulator])
        let relaxed = result.assessRisk(context: RiskContext(sensitivity: .relaxed)).score
        let strict = result.assessRisk(context: RiskContext(sensitivity: .strict)).score
        XCTAssertLessThan(relaxed, strict)
    }

    func testIgnoredThreats_areExcluded() {
        let result = SecurityResult(threats: [.vpnDetected])
        let assessment = result.assessRisk(context: RiskContext(ignoredThreats: [.vpnDetected]))
        XCTAssertEqual(assessment.score, 0)
        XCTAssertTrue(assessment.contributions.isEmpty)
    }

    func testScore_cappedAtOne() {
        let result = SecurityResult(threats: SecurityThreat.allCases.filter { $0 != .noThreat })
        XCTAssertEqual(result.assessRisk(context: RiskContext(sensitivity: .strict)).score, 1.0)
    }

    func testRiskLevelFromScore_matchesLegacyLevel() {
        let result = SecurityResult(threats: [.jailbreak, .debugger])
        XCTAssertEqual(result.riskLevel, RiskLevel(score: result.riskScore))
    }
}
