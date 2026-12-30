//
//  AttestedReport.swift
//  DeviceSecurityKit
//
//  Created by tBug on 30/12/2026.
//

import Foundation
import CryptoKit

public struct AttestedReport: Sendable {
    public let report: SignedSecurityReport
    public let keyId: String
    public let assertion: Data

    public func clientDataHash() -> Data {
        AttestedReportBuilder.clientDataHash(for: report)
    }
}

public enum AttestedReportError: Error, Equatable {
    case challengeTooShort
}

internal enum AttestedReportBuilder {

    static let minimumChallengeBytes = 16

    static func clientDataHash(for report: SignedSecurityReport) -> Data {
        Data(SHA256.hash(data: report.payload))
    }

    static func build(serverNonce: Data,
                      sign: (String) throws -> SignedSecurityReport,
                      assert: (Data) async throws -> AssertionResult) async throws -> AttestedReport {
        guard serverNonce.count >= minimumChallengeBytes else { throw AttestedReportError.challengeTooShort }
        let report = try sign(serverNonce.base64EncodedString())
        let result = try await assert(clientDataHash(for: report))
        return AttestedReport(report: report, keyId: result.keyId, assertion: result.assertion)
    }
}

extension DSK {
    public func attestedReport(serverNonce: Data) async throws -> AttestedReport {
        guard serverNonce.count >= AttestedReportBuilder.minimumChallengeBytes else { throw AttestedReportError.challengeTooShort }
        let result = await performCheckAsync()
        let privacy = currentConfiguration().privacy
        return try await AttestedReportBuilder.build(
            serverNonce: serverNonce,
            sign: { try DeviceIdentity.shared.sign(result, nonce: $0, privacy: privacy) },
            assert: { try await generateAssertion(clientDataHash: $0) }
        )
    }
}
