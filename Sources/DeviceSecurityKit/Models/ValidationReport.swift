//
//  ValidationReport.swift
//  DeviceSecurityKit
//
//  Created by tBug on 30/12/2026.
//

import Foundation

public struct DetectorValidation: Equatable, Sendable {
    public let threat: SecurityThreat
    public let enabled: Bool
    public let fired: Bool
    public let evidence: [String]
    public let duration: TimeInterval?
    public let timedOut: Bool
}

public struct ValidationReport: Equatable, Sendable {
    public let detectors: [DetectorValidation]

    public static let cleanDeviceBaseline: Set<SecurityThreat> = [
        .jailbreak, .emulator, .reverseEngineering, .appIntegrity, .hooked, .pinningBypassed,
        .methodSwizzling, .fridaDetected, .attestationFailed, .dskTampered, .repackaged,
        .dylibInjection, .missingSecureEnclave
    ]

    public var firedThreats: [SecurityThreat] {
        detectors.filter(\.fired).map(\.threat)
    }

    public var firedChecks: [String] {
        detectors.filter(\.fired).flatMap { detector in
            detector.evidence.map { "\(detector.threat.rawValue).\(SecurityMonitor.checkID($0))" }
        }
    }

    public var cleanDeviceViolations: [SecurityThreat] {
        firedThreats.filter { Self.cleanDeviceBaseline.contains($0) }
    }

    public var text: String {
        detectors.map { detector in
            let state = !detector.enabled ? "off" : detector.timedOut ? "timeout" : detector.fired ? "FIRED" : "clean"
            let time = detector.duration.map { String(format: " %.0fms", $0 * 1000) } ?? ""
            let evidence = detector.evidence.isEmpty ? "" : "\n    " + detector.evidence.joined(separator: "\n    ")
            return "\(detector.threat.rawValue): \(state)\(time)\(evidence)"
        }.joined(separator: "\n")
    }
}

extension SecurityMonitor {
    public func validationReport() -> ValidationReport {
        let (configuration, provider) = state.withLock { ($0.configuration, $0.screenRecordingProvider) }
        let result = executeCheckCycle()
        let diagnostics = lastDetectorDiagnostics
        let detectors = detectorEntries(configuration, provider).map { entry -> DetectorValidation in
            let evidence = result.evidence(for: entry.threat)
            let diagnostic = diagnostics[entry.threat.rawValue]
            return DetectorValidation(threat: entry.threat,
                                      enabled: entry.enabled,
                                      fired: entry.enabled && result.threats.contains(entry.threat),
                                      evidence: entry.enabled ? evidence : [],
                                      duration: diagnostic?.duration,
                                      timedOut: diagnostic?.timedOut ?? false)
        }
        return ValidationReport(detectors: detectors)
    }
}
