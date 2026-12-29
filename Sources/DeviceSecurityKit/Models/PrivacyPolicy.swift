//
//  PrivacyPolicy.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 29/12/2026.
//

import Foundation
import CryptoKit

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

    public init(evidence: EvidenceDisclosure = .full,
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
        let open = item.firstIndex(of: "(")
        let colon = item.range(of: ": ")?.lowerBound
        let equals = item.firstIndex(of: "=")
        let earliest = [open, colon, equals].compactMap { $0 }.min()
        guard let earliest else { return item }

        if earliest == open, let close = item.lastIndex(of: ")"), earliest < close {
            let inner = item[item.index(after: earliest)..<close]
            return "\(item[..<earliest])(\(token(String(inner))))\(item[item.index(after: close)...])"
        }
        if earliest == colon {
            let valueStart = item.index(earliest, offsetBy: 2)
            return "\(item[..<valueStart])\(token(String(item[valueStart...])))"
        }
        if earliest == equals {
            let valueStart = item.index(after: earliest)
            return "\(item[..<valueStart])\(token(String(item[valueStart...])))"
        }
        return item
    }

    private static func token(_ value: String) -> String {
        guard !value.isEmpty else { return "" }
        guard !(value.hasPrefix("<h:") && value.hasSuffix(">")) else { return value }
        let digest = SHA256.hash(data: Data(value.utf8))
        return "<h:" + digest.prefix(4).map { String(format: "%02x", $0) }.joined() + ">"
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
