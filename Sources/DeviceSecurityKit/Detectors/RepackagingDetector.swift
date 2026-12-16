//
//  RepackagingDetector.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 30/05/2026.
//

import Foundation
import DSKStaticAnalysis

public final class RepackagingDetector {
    
    private static let logger = SecurityLogger.security(subsystem: "RepackagingDetector")
    
    private static let missingHashWarning: Void = {
        logger.warning("Repackaging detection is enabled but no expectedCertificateHash is configured — the check is inactive")
    }()

    private static let cachedLeafHash: String? = {
        extractLeafCertificateHashFromDisk()
    }()
    
    // MARK: - Public
    public static func isRepackaged(expectedCertificateHash: String?) -> Bool {
#if targetEnvironment(simulator)
        return false
#else
        return checkCertificateMismatch(expected: expectedCertificateHash)
#endif
    }
    
    public static func currentCertificateHash() -> String? {
        return cachedLeafHash
    }
    
    // MARK: - Check: Leaf signing certificate hash must match expected value
    
    private static func checkCertificateMismatch(expected: String?) -> Bool {
        guard let expected, !expected.isEmpty else {
            _ = missingHashWarning
            return false
        }
        
        guard let hash = cachedLeafHash else {
            logger.warning("Repackaging: could not extract signing certificate — assuming compromised")
            return true
        }
        
        if hash != expected.lowercased() {
            logger.warning("Repackaging: signing certificate hash mismatch")
            return true
        }
        return false
    }
    
    // MARK: - Certificate Extraction Pipeline
    private static func extractLeafCertificateHashFromDisk() -> String? {
        guard let path = Bundle.main.executablePath,
              let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe) else {
            logger.debug("Repackaging: could not read executable binary")
            return nil
        }
        
        guard let hash = MachOCodeSignature.leafCertificateSHA256Hex(executableData: data) else {
            logger.debug("Repackaging: could not extract leaf certificate from code signature")
            return nil
        }
        
        return hash
    }
}
