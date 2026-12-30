//
//  SecurityDecision.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation

public enum DecisionAction: String, Codable, Sendable {
    case allow
    case review
    case block
}

public struct DecisionPolicy: Equatable, Sendable {
    public var reviewScore: Int
    public var blockScore: Int
    public var blockingThreats: Set<SecurityThreat>

    public init(reviewScore: Int = 25, blockScore: Int = 75, blockingThreats: Set<SecurityThreat> = []) {
        self.reviewScore = reviewScore
        self.blockScore = blockScore
        self.blockingThreats = blockingThreats
    }

    public static let standard = DecisionPolicy()
}

public struct SecurityDecision: Equatable, Sendable {
    public let action: DecisionAction
    public let score: Int
    public let level: RiskLevel
    public let reasons: [SecurityThreat]
}

extension RiskEngine {
    public static func decide(_ result: SecurityResult,
                              policy: DecisionPolicy = .standard,
                              context: RiskContext = .standard) -> SecurityDecision {
        let assessment = assess(result, context: context)
        let score = Int((assessment.score * 100).rounded())
        let reasons = assessment.contributions
            .sorted { $0.value == $1.value ? $0.key.rawValue < $1.key.rawValue : $0.value > $1.value }
            .map(\.key)
        let action: DecisionAction
        if reasons.contains(where: policy.blockingThreats.contains) || score >= policy.blockScore {
            action = .block
        } else if score >= policy.reviewScore {
            action = .review
        } else {
            action = .allow
        }
        return SecurityDecision(action: action, score: score, level: assessment.level, reasons: reasons)
    }
}

extension SecurityResult {
    public func decision(policy: DecisionPolicy = .standard, context: RiskContext = .standard) -> SecurityDecision {
        RiskEngine.decide(self, policy: policy, context: context)
    }
}
