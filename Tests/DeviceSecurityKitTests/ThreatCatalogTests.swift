//
//  ThreatCatalogTests.swift
//  DeviceSecurityKitTests
//
//  Created by tBug on 30/12/2026.
//

import XCTest
@testable import DeviceSecurityKit

final class ThreatCatalogTests: XCTestCase {

    private var activeCases: [SecurityThreat] {
        SecurityThreat.allCases.filter { $0.rawValue != "noThreat" }
    }

    func testEveryThreatHasOneCatalogRow() {
        XCTAssertEqual(ThreatCatalog.all.count, Set(ThreatCatalog.all.map(\.threat)).count)
        XCTAssertEqual(Set(ThreatCatalog.all.map(\.threat)), Set(activeCases))
    }

    func testEveryCatalogThreatHasADetector() {
        let monitor = SecurityMonitor(configuration: .all)
        let detectors = Set(monitor.detectorEntries(.all, nil).map(\.threat))
        XCTAssertEqual(detectors, Set(activeCases))
    }

    func testEveryThreatHasAUniqueNonEmptyDescription() {
        let descriptions = activeCases.map(\.description)
        XCTAssertTrue(descriptions.allSatisfy { !$0.isEmpty })
        XCTAssertEqual(Set(descriptions).count, descriptions.count)
    }

    func testStatusPriorityPicksTheFirstCatalogRow() {
        XCTAssertEqual(ThreatCatalog.status(for: [.lockdownMode, .jailbreak]), .jailbroken)
        XCTAssertEqual(ThreatCatalog.status(for: [.deviceChanged, .clockRollback]), .clockRollback)
        XCTAssertEqual(ThreatCatalog.status(for: []), .compromised)
    }

    func testCatalogValuesAreSane() {
        for info in ThreatCatalog.all {
            XCTAssertTrue((0...1).contains(info.confidence), "\(info.threat)")
            XCTAssertNotEqual(info.severity, .normal, "\(info.threat)")
        }
    }

    func testOptInSignalsAreOffByDefaultAndOnInAll() {
        let optIn = ThreatCatalog.all.filter(\.isOptIn).map(\.threat)
        XCTAssertFalse(optIn.isEmpty)
        for threat in optIn {
            XCTAssertFalse(DeviceSecurityConfiguration.default.isEnabled(threat), "\(threat)")
            XCTAssertTrue(DeviceSecurityConfiguration.all.isEnabled(threat), "\(threat)")
        }
    }

    func testWithCheck_togglesASignal() {
        let on = DeviceSecurityConfiguration.default.withCheck(.lockdownMode)
        XCTAssertTrue(on.isEnabled(.lockdownMode))
        XCTAssertFalse(on.withCheck(.lockdownMode, false).isEnabled(.lockdownMode))
    }

    // MARK: - Contract

    private var repoRoot: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }

    func testEveryDescriptionIsInTheStringCatalog() throws {
        let url = repoRoot.appendingPathComponent("Sources/DeviceSecurityKit/Resources/Localizable.xcstrings")
        let json = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any]
        let keys = Set((json?["strings"] as? [String: Any] ?? [:]).keys)
        for info in ThreatCatalog.all {
            XCTAssertTrue(keys.contains(info.description()), "missing string for \(info.threat): \(info.description())")
            XCTAssertTrue(keys.contains(info.statusDescription()), "missing status string for \(info.threat): \(info.statusDescription())")
        }
    }

    func testEveryThreatIsDocumentedInTheValidationMatrix() throws {
        let doc = try String(contentsOf: repoRoot.appendingPathComponent("docs/VALIDATION.md"), encoding: .utf8)
        for info in ThreatCatalog.all {
            XCTAssertTrue(doc.contains("`\(info.threat.rawValue)`"), "docs/VALIDATION.md has no row for \(info.threat)")
        }
    }

    func testEveryThreatHasAStockDeviceExpectation() {
        let baseline = ValidationReport.cleanDeviceBaseline
        XCTAssertEqual(baseline, Set(ThreatCatalog.all.filter(\.isCleanOnStockDevice).map(\.threat)))
        XCTAssertFalse(baseline.contains(.debugger))
        XCTAssertTrue(baseline.contains(.jailbreak))
        XCTAssertEqual(baseline.count, 13)
    }

    func testValidationReportListsEveryDetector() {
        let report = SecurityMonitor(configuration: .all).validationReport()
        XCTAssertEqual(Set(report.detectors.map(\.threat)), Set(ThreatCatalog.all.map(\.threat)))
    }
}
