//
//  Evidence.swift
//  DeviceSecurityKit
//
//  Created by tBug on 30/12/2026.
//

import Foundation
import CryptoKit

public struct Evidence: Hashable, Sendable, CustomStringConvertible {

    public let raw: String
    public let check: String
    public let detail: String?

    public init(_ raw: String) {
        self.raw = raw
        guard let (index, _) = Self.separator(in: raw) else {
            check = raw
            detail = nil
            return
        }
        check = String(raw[..<index])
        detail = Self.detail(of: raw)
    }

    public init(check: String, detail: String? = nil) {
        self.init(detail.map { "\(check)(\($0))" } ?? check)
    }

    public var description: String { raw }

    public func redacted() -> Evidence {
        guard let (earliest, kind) = Self.separator(in: raw) else { return self }
        switch kind {
        case .parenthesis:
            guard let close = raw.lastIndex(of: ")"), earliest < close else { return self }
            let inner = raw[raw.index(after: earliest)..<close]
            return Evidence("\(raw[..<earliest])(\(Self.token(String(inner))))\(raw[raw.index(after: close)...])")
        case .colon:
            let start = raw.index(earliest, offsetBy: 2)
            return Evidence("\(raw[..<start])\(Self.token(String(raw[start...])))")
        case .equals:
            let start = raw.index(after: earliest)
            return Evidence("\(raw[..<start])\(Self.token(String(raw[start...])))")
        }
    }

    // MARK: - Parsing

    private enum Separator { case parenthesis, colon, equals }

    private static func separator(in raw: String) -> (String.Index, Separator)? {
        let candidates: [(String.Index?, Separator)] = [
            (raw.firstIndex(of: "("), .parenthesis),
            (raw.range(of: ": ")?.lowerBound, .colon),
            (raw.firstIndex(of: "="), .equals)
        ]
        return candidates.compactMap { index, kind in index.map { ($0, kind) } }.min { $0.0 < $1.0 }
    }

    private static func detail(of raw: String) -> String? {
        guard let (index, kind) = separator(in: raw) else { return nil }
        switch kind {
        case .parenthesis:
            let start = raw.index(after: index)
            let end = raw.lastIndex(of: ")").flatMap { $0 > index ? $0 : nil } ?? raw.endIndex
            return String(raw[start..<end])
        case .colon:
            return String(raw[raw.index(index, offsetBy: 2)...])
        case .equals:
            return String(raw[raw.index(after: index)...])
        }
    }

    private static func token(_ value: String) -> String {
        guard !value.isEmpty else { return "" }
        guard !(value.hasPrefix("<h:") && value.hasSuffix(">")) else { return value }
        let digest = SHA256.hash(data: Data(value.utf8))
        return "<h:" + digest.prefix(4).map { String(format: "%02x", $0) }.joined() + ">"
    }
}

extension SecurityResult {
    public func evidenceItems(for threat: SecurityThreat) -> [Evidence] {
        evidence(for: threat).map(Evidence.init)
    }
}

extension ThreatEvent {
    public var evidenceItems: [Evidence] {
        evidence.map(Evidence.init)
    }
}
