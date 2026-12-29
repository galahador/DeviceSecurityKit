//
//  RiskEngine.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 29/12/2026.
//

import Foundation

// MARK: - Context

public struct RiskContext: Hashable, Sendable {
    public enum Sensitivity: Double, Hashable, Sendable {
        case relaxed = 0.8
        case standard = 1.0
        case elevated = 1.2
        case strict = 1.4
    }

    public var sensitivity: Sensitivity
    public var ignoredThreats: Set<SecurityThreat>
    public var confidencePolicy: ConfidencePolicy
    public var thresholds: RiskThresholds

    public init(sensitivity: Sensitivity = .standard,
                ignoredThreats: Set<SecurityThreat> = [],
                confidencePolicy: ConfidencePolicy = .standard,
                thresholds: RiskThresholds = .standard) {
        self.sensitivity = sensitivity
        self.ignoredThreats = ignoredThreats
        self.confidencePolicy = confidencePolicy
        self.thresholds = thresholds
    }

    public static let standard = RiskContext()
}

// MARK: - Assessment

public struct RiskAssessment: Equatable, Sendable {
    public struct Correlation: Equatable, Sendable {
        public let name: String
        public let threats: Set<SecurityThreat>
        public let bonus: Double
    }

    public let score: Double
    public let level: RiskLevel
    public let contributions: [SecurityThreat: Double]
    public let correlations: [Correlation]
    public let context: RiskContext
}

// MARK: - Engine

public enum RiskEngine {

    private static let rules: [(name: String, threats: Set<SecurityThreat>, bonus: Double)] = [
        ("instrumentation", [.jailbreak, .fridaDetected], 0.25),
        ("injectionOnCompromisedDevice", [.jailbreak, .dylibInjection], 0.25),
        ("runtimeTampering", [.hooked, .methodSwizzling], 0.15),
        ("liveDebugInstrumentation", [.debugger, .fridaDetected], 0.2),
        ("tamperedBinary", [.repackaged, .appIntegrity], 0.3),
        ("analysisEnvironment", [.emulator, .hooked], 0.15),
        ("trafficInterception", [.pinningBypassed, .proxyDetected], 0.25),
        ("dataExfiltration", [.screenRecording, .clipboardExfiltration], 0.15),
        ("inputCapture", [.thirdPartyKeyboardActive, .screenRecording], 0.1)
    ]

    public static func assess(_ result: SecurityResult, context: RiskContext = .standard) -> RiskAssessment {
        let active = Set(result.threats).subtracting(context.ignoredThreats)
        guard !active.isEmpty else {
            return RiskAssessment(score: 0, level: .none, contributions: [:], correlations: [], context: context)
        }

        var contributions: [SecurityThreat: Double] = [:]
        for threat in active {
            let confidence = ConfidenceEngine.score(for: threat, evidence: result.evidence(for: threat), policy: context.confidencePolicy)
            guard confidence >= context.confidencePolicy.minimumConfidence else { continue }
            contributions[threat] = (0.1 + 0.2 * Double(threat.severity.rawValue)) * confidence
        }
        guard !contributions.isEmpty else {
            return RiskAssessment(score: 0, level: .none, contributions: [:], correlations: [], context: context)
        }

        let combined = 1 - contributions.values.reduce(1.0) { $0 * (1 - $1) }
        let scored = Set(contributions.keys)
        let correlations = rules
            .filter { $0.threats.isSubset(of: scored) }
            .map { RiskAssessment.Correlation(name: $0.name, threats: $0.threats, bonus: $0.bonus) }
        let bonus = correlations.reduce(0) { $0 + $1.bonus }

        let score = min(1.0, (combined + bonus) * context.sensitivity.rawValue)
        return RiskAssessment(score: score, level: RiskLevel(score: score, thresholds: context.thresholds), contributions: contributions,
                              correlations: correlations, context: context)
    }
}

extension SecurityResult {
    public func assessRisk(context: RiskContext = .standard) -> RiskAssessment {
        RiskEngine.assess(self, context: context)
    }
}
