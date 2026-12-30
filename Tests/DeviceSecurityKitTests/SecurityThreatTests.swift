//
//  SecurityThreatTests.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 26/04/2026.
//

import XCTest
@testable import DeviceSecurityKit

final class SecurityThreatTests: XCTestCase {

    func testSeverityLevels() {
        XCTAssertEqual(SecurityThreat.jailbreak.severity, .critical)
        XCTAssertEqual(SecurityThreat.reverseEngineering.severity, .critical)
        XCTAssertEqual(SecurityThreat.hooked.severity, .critical)
        XCTAssertEqual(SecurityThreat.pinningBypassed.severity, .critical)
        XCTAssertEqual(SecurityThreat.debugger.severity, .high)
        XCTAssertEqual(SecurityThreat.screenRecording.severity, .high)
        XCTAssertEqual(SecurityThreat.emulator.severity, .medium)
        XCTAssertEqual(SecurityThreat(rawValue: "noThreat").severity, .normal)
    }

    func testSeverityComparison() {
        XCTAssertLessThan(ThreatSeverity.normal, .low)
        XCTAssertLessThan(ThreatSeverity.low, .medium)
        XCTAssertLessThan(ThreatSeverity.medium, .high)
        XCTAssertLessThan(ThreatSeverity.high, .critical)
        XCTAssertGreaterThan(ThreatSeverity.critical, .normal)
        XCTAssertEqual(SecurityThreat.emulator.severity, .medium)
    }

    func testDescriptions_nonEmpty() {
        for threat in SecurityThreat.allCases {
            XCTAssertFalse(threat.description.isEmpty, "Missing description for \(threat)")
        }
    }

    func testHashable() {
        let set: Set<SecurityThreat> = [.jailbreak, .jailbreak, .debugger, .screenRecording, .hooked]
        XCTAssertEqual(set.count, 4)
    }

    func testAllCasesCount() {
        let expectedThreats: Set<SecurityThreat> = [
            .jailbreak, .debugger, .emulator, .reverseEngineering, .appIntegrity,
            .screenRecording, .hooked, .pinningBypassed, .vpnDetected, .proxyDetected,
            .methodSwizzling, .fridaDetected, .attestationFailed, .dskTampered,
            .repackaged, .screenshotTaken, .dylibInjection, .mdmDetected, .clipboardExfiltration,
            .externalDisplayConnected, .thirdPartyKeyboardActive,
            .untrustedInstall, .lockdownMode, .clockRollback,
            .missingSecureEnclave, .deviceChanged, .automationDetected
        ]
        XCTAssertEqual(Set(SecurityThreat.allCases), expectedThreats.union([SecurityThreat(rawValue: "noThreat")]))
    }

    // MARK: - Open Identifiers

    func testCodable_usesTheRawString() throws {
        let data = try JSONEncoder().encode([SecurityThreat.jailbreak])
        XCTAssertEqual(String(data: data, encoding: .utf8), "[\"jailbreak\"]")
        XCTAssertEqual(try JSONDecoder().decode([SecurityThreat].self, from: data), [.jailbreak])
    }

    func testResultEncoding_keepsTheArrayShapedDictionary() throws {
        let result = SecurityResult(threats: [.jailbreak], evidence: [.jailbreak: ["x"]])
        let json = String(data: try JSONEncoder().encode(result), encoding: .utf8)
        XCTAssertTrue(json?.contains("\"evidence\":[\"jailbreak\",[\"x\"]]") == true, json ?? "")
    }

    func testUnknownIdentifier_decodesWithSafeDefaults() throws {
        let threat = try JSONDecoder().decode(SecurityThreat.self, from: Data("\"futureSignal\"".utf8))
        XCTAssertEqual(threat.rawValue, "futureSignal")
        XCTAssertEqual(threat.severity, .normal)
        XCTAssertFalse(threat.isPersistent)
    }

    func testCustomThreat_getsSeverityAndStatus() {
        let threat = SecurityThreat.custom("test.customSignal", severity: .high, description: "Custom signal")
        XCTAssertEqual(threat.severity, .high)
        XCTAssertEqual(threat.description, "Custom signal")
        XCTAssertEqual(ThreatCatalog.status(for: [threat]), .compromised)
        XCTAssertEqual(SecurityThreat.custom("jailbreak", severity: .low, description: "x").severity, .critical)
    }

    func testStatusDescriptions_coverEveryStatus() {
        XCTAssertEqual(SecurityStatus.secure.description, String(localized: "Device is secure", bundle: .module))
        XCTAssertFalse(SecurityStatus.compromised.description.isEmpty)
        for info in ThreatCatalog.all {
            XCTAssertNotEqual(info.status.description, info.status.id)
        }
    }

    // MARK: - Risk Score

    func testRiskScore_noThreats() {
        let result = SecurityResult(threats: [])
        XCTAssertEqual(result.riskScore, 0.0)
        XCTAssertEqual(result.riskLevel, .none)
    }

    func testRiskScore_noThreatOnly() {
        // .noThreat is deprecated — verify empty array gives secure result
        let result = SecurityResult(threats: [])
        XCTAssertEqual(result.riskScore, 0.0)
        XCTAssertEqual(result.riskLevel, .none)
    }

    func testRiskScore_singleMedium() {
        let result = SecurityResult(threats: [.emulator])
        XCTAssertGreaterThan(result.riskScore, 0.2)
        XCTAssertLessThan(result.riskScore, 0.5)
        XCTAssertEqual(result.riskLevel, .medium)
    }

    func testRiskScore_singleCritical() {
        let result = SecurityResult(threats: [.jailbreak])
        XCTAssertGreaterThan(result.riskScore, 0.7)
        XCTAssertLessThanOrEqual(result.riskScore, 1.0)
        XCTAssertEqual(result.riskLevel, .critical)
    }

    func testRiskScore_multipleCritical() {
        let result = SecurityResult(threats: [.jailbreak, .fridaDetected, .hooked])
        XCTAssertGreaterThan(result.riskScore, 0.8)
        XCTAssertEqual(result.riskLevel, .critical)
    }

    func testRiskScore_escalatesWithMoreThreats() {
        let single = SecurityResult(threats: [.jailbreak])
        let double = SecurityResult(threats: [.jailbreak, .fridaDetected])
        let triple = SecurityResult(threats: [.jailbreak, .fridaDetected, .hooked])
        XCTAssertLessThan(single.riskScore, double.riskScore)
        XCTAssertLessThan(double.riskScore, triple.riskScore)
    }

    func testRiskScore_cappedAtOne() {
        let result = SecurityResult(threats: [
            .jailbreak, .fridaDetected, .hooked, .reverseEngineering,
            .appIntegrity, .methodSwizzling, .dylibInjection, .repackaged
        ])
        XCTAssertLessThanOrEqual(result.riskScore, 1.0)
        XCTAssertEqual(result.riskLevel, .critical)
    }

    func testRiskLevel_comparable() {
        XCTAssertLessThan(RiskLevel.none, .low)
        XCTAssertLessThan(RiskLevel.low, .medium)
        XCTAssertLessThan(RiskLevel.medium, .high)
        XCTAssertLessThan(RiskLevel.high, .critical)
    }

    func testRiskLevel_descriptions() {
        for level in [RiskLevel.none, .low, .medium, .high, .critical] {
            XCTAssertFalse(level.description.isEmpty)
        }
    }
}
