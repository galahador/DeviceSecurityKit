//
//  FridaDetectorTests.swift
//  DeviceSecurityKit
//
//  Created by tBug on 07/06/2026.
//

import XCTest
@testable import DeviceSecurityKit

final class FridaDetectorTests: XCTestCase {

    // MARK: - Simulator Baseline

    func testIsFridaDetected_simulator_noFrida() {
        #if targetEnvironment(simulator)
        // Port scan disabled to avoid flaky results from localhost services
        XCTAssertFalse(DSKU02.isFridaDetected(portScanEnabled: false))
        #endif
    }

    func testIsFridaDetected_portScanDisabled() {
        let result = DSKU02.isFridaDetected(portScanEnabled: false)
        // Without port scan, only library and symbol checks run
        // On a clean simulator these should return false
        _ = result // No assertion — just verifying it doesn't crash
    }

    func testCollectEvidence_noFrida_isEmpty() {
        #if targetEnvironment(simulator)
        let evidence = DSKU02.collectEvidence(portScanEnabled: false)
        XCTAssertTrue(evidence.isEmpty, "No Frida evidence expected on clean simulator")
        #endif
    }

    func testDefaultPorts_containsExpectedValues() {
        XCTAssertTrue(DSKU02.defaultPorts.contains(27042), "Should contain Frida default port")
        XCTAssertEqual(DSKU02.defaultPorts.count, 5)
    }

    // MARK: - Frida Gadget / frida-server Signature Checks

    func testCollectEvidence_noGadgetDylibSignature() {
        #if targetEnvironment(simulator)
        let evidence = DSKU02.collectEvidence(portScanEnabled: false)
        XCTAssertFalse(evidence.contains("fridaGadgetDylibSignature"), "No FridaGadget.dylib expected on clean simulator")
        #endif
    }

    func testCollectEvidence_noFridaServerFilesystemArtifacts() {
        #if targetEnvironment(simulator)
        let evidence = DSKU02.collectEvidence(portScanEnabled: false)
        XCTAssertFalse(evidence.contains { $0.hasPrefix("fridaServerFilesystemArtifact") }, "No re.frida.server artifacts expected on clean simulator")
        #endif
    }

    // MARK: - Port Cache Sharing

    func testCollectEvidence_reusesFridaPortCache() {
        let port: UInt16 = 27045
        let ports: [UInt16] = [port]
        DSKU02.portCheckCacheInterval = 5
        defer { DSKU02.portCheckCacheInterval = 5 }

        func makeListener() -> Int32 {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { return -1 }
            var yes: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            addr.sin_addr.s_addr = inet_addr("127.0.0.1")
            let bound = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bound == 0, listen(fd, 1) == 0 else {
                close(fd)
                return -1
            }
            return fd
        }

        var shared = false
        for _ in 0..<25 {
            let listener = makeListener()
            XCTAssertGreaterThanOrEqual(listener, 0)
            guard listener >= 0 else { break }

            DSKU02.portCheckCacheInterval = 0
            XCTAssertTrue(DSKU02.isFridaDetected(portScanEnabled: true, ports: ports))
            close(listener)
            DSKU02.portCheckCacheInterval = 5

            let evidence = DSKU02.collectEvidence(portScanEnabled: true, ports: ports)
            if evidence.contains("openPort(\(port))") {
                shared = true
                break
            }
        }
        XCTAssertTrue(shared)

        DSKU02.portCheckCacheInterval = 0
        XCTAssertFalse(DSKU02.isFridaDetected(portScanEnabled: true, ports: ports))
    }

    // MARK: - SecurityResult Integration

    func testSecurityResult_isFridaDetected() {
        let result = SecurityResult(threats: [.fridaDetected])
        XCTAssertTrue(result.isFridaDetected)
        XCTAssertFalse(result.isSecure)
    }

    func testThreatSeverity_frida_isCritical() {
        XCTAssertEqual(SecurityThreat.fridaDetected.severity, .critical)
    }

    // MARK: - Monitor Integration

    func testMonitor_fridaCheck_disabled() {
        let monitor = SecurityMonitor(
            configuration: .disabled.withFridaDetection(false)
        )
        let result = monitor.performCheck()
        XCTAssertFalse(result.isFridaDetected)
    }
}
