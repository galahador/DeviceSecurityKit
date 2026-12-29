//
//  JailbreakDetectorTests.swift
//  DeviceSecurityKit
//
//  Created by tBug on 07/06/2026.
//

import XCTest
@testable import DeviceSecurityKit

final class JailbreakDetectorTests: XCTestCase {

    // MARK: - Simulator Baseline

    func testIsJailbroken_simulator() {
        #if targetEnvironment(simulator)
        // Simulator has no jailbreak artifacts — should return false
        XCTAssertFalse(JailbreakDetector.isJailbroken())
        #endif
    }

    func testGetDetectionDetails_simulator_isEmpty() {
        #if targetEnvironment(simulator)
        let details = JailbreakDetector.getDetectionDetails()
        XCTAssertTrue(details.isEmpty, "No jailbreak evidence expected on simulator")
        #endif
    }

    // MARK: - SecurityResult Integration

    func testSecurityResult_isJailbroken() {
        let result = SecurityResult(threats: [.jailbreak])
        XCTAssertTrue(result.isJailbroken)
        XCTAssertFalse(result.isSecure)
    }

    func testThreatSeverity_jailbreak_isCritical() {
        XCTAssertEqual(SecurityThreat.jailbreak.severity, .critical)
    }

    // MARK: - Monitor Integration

    func testMonitor_jailbreakCheck_disabled() {
        let monitor = SecurityMonitor(
            configuration: .disabled.withJailbreakCheck(false)
        )
        let result = monitor.performCheck()
        XCTAssertFalse(result.isJailbroken)
    }

    func testMonitor_jailbreakCheck_enabled_simulator() {
        #if targetEnvironment(simulator)
        let monitor = SecurityMonitor(
            configuration: .disabled.withJailbreakCheck(true)
        )
        let result = monitor.performCheck()
        XCTAssertFalse(result.isJailbroken, "Simulator should not report jailbreak")
        #endif
    }

    // MARK: - TrollStore Detection Lists

    func testJailbreakListOptions_includesTrollStorePaths() {
        let options = JailbreakListOptions()
        XCTAssertTrue(options.suspiciousPaths.contains("/Applications/TrollStore.app"))
        XCTAssertTrue(options.suspiciousPaths.contains("/Applications/TrollStore.app/Info.plist"))
        XCTAssertTrue(options.suspiciousPaths.contains("/Applications/TrollStore.app/TrollStore"))
        XCTAssertTrue(options.suspiciousPaths.contains("/var/containers/Bundle/Application/.TrollStorePersistenceHelper"))
    }

    func testJailbreakListOptions_excludesStockIOSEntries() {
        let options = JailbreakListOptions()
        XCTAssertFalse(options.urlSchemes.contains("apple-magnifier://"))
        XCTAssertFalse(options.suspiciousPaths.contains("/Library/LaunchDaemons"))
    }

    // MARK: - Anti-Detection Tool Lists

    func testJailbreakListOptions_includesAntiDetectionToolMarkers() {
        let options = JailbreakListOptions()
        XCTAssertTrue(options.antiDetectionToolMarkers.contains("shadow.dylib"))
        XCTAssertTrue(options.antiDetectionToolMarkers.contains("libertylite"))
        XCTAssertTrue(options.antiDetectionToolMarkers.contains("abypass"))
    }

    func testJailbreakListOptions_includesAntiDetectionToolPaths() {
        let options = JailbreakListOptions()
        XCTAssertTrue(options.suspiciousPaths.contains("/Library/MobileSubstrate/DynamicLibraries/Shadow.dylib"))
        XCTAssertTrue(options.suspiciousPaths.contains("/Library/MobileSubstrate/DynamicLibraries/LibertyLite.dylib"))
        XCTAssertTrue(options.suspiciousPaths.contains("/Library/MobileSubstrate/DynamicLibraries/ABypass.dylib"))
        XCTAssertTrue(options.suspiciousPaths.contains("/var/jb/Library/MobileSubstrate/DynamicLibraries/Shadow.dylib"))
        XCTAssertTrue(options.suspiciousPaths.contains("/var/mobile/Library/Preferences/com.opa334.shadow.plist"))
    }

    func testGetDetectionDetails_simulator_noAntiDetectionToolFalsePositives() {
        #if targetEnvironment(simulator)
        let details = JailbreakDetector.getDetectionDetails()
        XCTAssertFalse(details.contains { $0.hasPrefix("antiDetectionTool(") })
        #endif
    }
}
