//
//  DSKClient+ReportSigning.swift
//  DeviceSecurityKit
//

import Foundation

public extension DSKClient {
    func signedCheck() throws -> SignedSecurityReport {
        try DSKU12.shared.sign(performCheck().applying(currentConfiguration().privacy))
    }

    func signedCheck(using signer: any DSKReportSigning) throws -> SignedSecurityReport {
        try signer.sign(performCheck().applying(currentConfiguration().privacy))
    }
}
