//
//  SecureEnclaveDetector.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation
import CryptoKit

internal enum SecureEnclaveDetector {

    static func collectEvidence(isAvailable: Bool = SecureEnclave.isAvailable) -> [String]? {
#if targetEnvironment(simulator)
        return nil
#else
        return isAvailable ? nil : ["secureEnclaveUnavailable"]
#endif
    }
}
