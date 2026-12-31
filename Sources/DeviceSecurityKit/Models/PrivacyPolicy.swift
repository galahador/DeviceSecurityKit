//
//  PrivacyPolicy.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 29/12/2026.
//

import Foundation

// MARK: - Policy

public struct PrivacyPolicy: Hashable, Codable, Sendable {

    public enum EvidenceDisclosure: String, Hashable, Codable, Sendable {
        case full
        case redacted
        case omitted
    }

    public var evidence: EvidenceDisclosure
    public var includeDeviceIdentity: Bool
    public var historyRetention: TimeInterval?

    public init(evidence: EvidenceDisclosure = .redacted,
                includeDeviceIdentity: Bool = true,
                historyRetention: TimeInterval? = nil) {
        self.evidence = evidence
        self.includeDeviceIdentity = includeDeviceIdentity
        self.historyRetention = historyRetention
    }

    public static let standard = PrivacyPolicy()

    public static let strict = PrivacyPolicy(evidence: .redacted, includeDeviceIdentity: false, historyRetention: 24 * 60 * 60)

    // MARK: - Redaction

    public func apply(to evidence: [String]) -> [String] {
        switch self.evidence {
        case .full: return evidence
        case .redacted: return evidence.map(Self.redact)
        case .omitted: return []
        }
    }

    internal static func redact(_ item: String) -> String {
        Evidence(item).redacted().raw
    }
}

// MARK: - Application

extension SecurityResult {
    public func applying(_ policy: PrivacyPolicy) -> SecurityResult {
        guard policy.evidence != .full else { return self }
        return SecurityResult(threats: threats, evidence: evidence.mapValues { policy.apply(to: $0) })
    }
}

extension ThreatEvent {
    public func applying(_ policy: PrivacyPolicy) -> ThreatEvent {
        guard policy.evidence != .full else { return self }
        return ThreatEvent(threat: threat, severity: severity, detectedAt: detectedAt, evidence: policy.apply(to: evidence))
    }
}
