//
//  LockdownModeDetector.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation

internal enum LockdownModeDetector {

    static func isEnabled(defaults: UserDefaults = .standard) -> Bool {
        defaults.bool(forKey: "LDMGlobalEnabled")
    }

    static func collectEvidence() -> [String]? {
        isEnabled() ? ["lockdownModeEnabled"] : nil
    }
}
