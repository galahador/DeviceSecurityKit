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

    public static func score(for threat: SecurityThreat, evidence: [String]) -> Double {
        score(for: threat, evidence: evidence, policy: .standard)
    }

    public static func score(for threat: SecurityThreat, evidence: [String], policy: ConfidencePolicy) -> Double {
        let fallback = clamp(policy.threatWeights[threat] ?? ThreatCatalog.info(for: threat)?.confidence ?? 0.5)
        guard !evidence.isEmpty else { return fallback }
        let rules = ThreatCatalog.evidenceWeights(for: threat)
        let overrides: [(key: String, value: Double)] = policy.evidenceWeights.isEmpty
            ? []
            : policy.evidenceWeights.sorted { $0.key.count > $1.key.count }
        let miss = evidence.reduce(1.0) { partial, item in
            let check = Evidence(item).check
            let weight = overrides.first { item.hasPrefix($0.key) }?.value
                ?? rules[check]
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
