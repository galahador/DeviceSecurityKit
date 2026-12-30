//
//  ThreatConfidence.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 29/12/2026.
//

import Foundation

// MARK: - Verdict

public enum ThreatVerdict: Int, Codable, Comparable, Sendable {
    case suspicious = 0
    case confirmed = 1

    public static func < (lhs: ThreatVerdict, rhs: ThreatVerdict) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

// MARK: - Policy

public struct ConfidencePolicy: Hashable, Sendable {
    public var confirmedThreshold: Double
    public var minimumConfidence: Double
    public var threatWeights: [SecurityThreat: Double]
    public var evidenceWeights: [String: Double]

    public init(confirmedThreshold: Double = 0.8,
                minimumConfidence: Double = 0,
                threatWeights: [SecurityThreat: Double] = [:],
                evidenceWeights: [String: Double] = [:]) {
        self.confirmedThreshold = confirmedThreshold
        self.minimumConfidence = minimumConfidence
        self.threatWeights = threatWeights
        self.evidenceWeights = evidenceWeights
    }

    public static let standard = ConfidencePolicy()
}

// MARK: - Confidence

public struct ThreatConfidence: Equatable, Sendable {
    public let threat: SecurityThreat
    public let score: Double
    public let verdict: ThreatVerdict
}

// MARK: - Engine

public enum ConfidenceEngine {

    private static let evidenceWeights: [SecurityThreat: [(prefix: String, weight: Double)]] = [
        .jailbreak: [
            ("forkSucceeded", 0.95), ("dopamineDyldMarker", 0.95), ("sandboxEscapeWritable", 0.9), ("antiDetectionTool(", 0.8),
            ("symbolicLink(", 0.6), ("suspiciousPath(", 0.6), ("prebootPath(", 0.7),
            ("urlSchemeResponds(", 0.5), ("envVar(", 0.4)
        ],
        .fridaDetected: [
            ("fridaGadget", 0.95), ("fridaThread(", 0.9), ("fridaServerFilesystemArtifact(", 0.9), ("fridaSymbol(", 0.85),
            ("loadedLibrary(", 0.8), ("openPort(", 0.4)
        ],
        .dylibInjection: [
            ("unexpectedLoadCommand", 0.9), ("injectedImage", 0.8), ("envVar", 0.5), ("rwxRegion(", 0.6)
        ]
    ]

    private static let defaultWeights: [SecurityThreat: Double] = [
        .jailbreak: 0.6, .debugger: 0.7, .emulator: 0.5, .reverseEngineering: 0.85,
        .appIntegrity: 0.9, .screenRecording: 0.95, .hooked: 0.6, .pinningBypassed: 0.8,
        .vpnDetected: 0.95, .proxyDetected: 0.95, .methodSwizzling: 0.8, .fridaDetected: 0.6,
        .attestationFailed: 0.95, .dskTampered: 0.9, .repackaged: 0.95, .screenshotTaken: 0.95,
        .dylibInjection: 0.6, .mdmDetected: 0.95, .clipboardExfiltration: 0.5,
        .externalDisplayConnected: 0.95, .thirdPartyKeyboardActive: 0.9,
        .untrustedInstall: 0.7, .lockdownMode: 0.95, .clockRollback: 0.5,
        .missingSecureEnclave: 0.9, .deviceChanged: 0.6, .automationDetected: 0.85
    ]

    public static func score(for threat: SecurityThreat, evidence: [String]) -> Double {
        score(for: threat, evidence: evidence, policy: .standard)
    }

    public static func score(for threat: SecurityThreat, evidence: [String], policy: ConfidencePolicy) -> Double {
        let fallback = clamp(policy.threatWeights[threat] ?? defaultWeights[threat] ?? 0.5)
        guard !evidence.isEmpty else { return fallback }
        let rules = evidenceWeights[threat] ?? []
        let overrides = policy.evidenceWeights.sorted { $0.key.count > $1.key.count }
        let miss = evidence.reduce(1.0) { partial, item in
            let weight = overrides.first { item.hasPrefix($0.key) }?.value
                ?? rules.first { item.hasPrefix($0.prefix) }?.weight
                ?? fallback
            return partial * (1 - clamp(weight))
        }
        return 1 - miss
    }

    private static func clamp(_ value: Double) -> Double {
        min(1, max(0, value))
    }

    public static func evaluate(_ result: SecurityResult, policy: ConfidencePolicy = .standard) -> [ThreatConfidence] {
        result.threats.compactMap { threat in
            let score = score(for: threat, evidence: result.evidence(for: threat), policy: policy)
            guard score >= policy.minimumConfidence else { return nil }
            return ThreatConfidence(threat: threat, score: score,
                                    verdict: score >= policy.confirmedThreshold ? .confirmed : .suspicious)
        }
    }
}

extension SecurityResult {
    public func confidences(policy: ConfidencePolicy = .standard) -> [ThreatConfidence] {
        ConfidenceEngine.evaluate(self, policy: policy)
    }

    public func confidence(for threat: SecurityThreat, policy: ConfidencePolicy = .standard) -> ThreatConfidence? {
        confidences(policy: policy).first { $0.threat == threat }
    }

    public func confirmedThreats(policy: ConfidencePolicy = .standard) -> [SecurityThreat] {
        confidences(policy: policy).filter { $0.verdict == .confirmed }.map(\.threat)
    }

    public func suspiciousThreats(policy: ConfidencePolicy = .standard) -> [SecurityThreat] {
        confidences(policy: policy).filter { $0.verdict == .suspicious }.map(\.threat)
    }
}
