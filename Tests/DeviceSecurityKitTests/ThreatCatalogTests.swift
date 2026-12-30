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
}
