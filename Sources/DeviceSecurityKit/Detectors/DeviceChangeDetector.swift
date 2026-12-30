//
//  DeviceChangeDetector.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation

internal enum DeviceChangeDetector {

    static func evidence(for change: InstallChange) -> [String]? {
        switch change {
        case .movedToNewDevice: return ["installMovedToNewDevice"]
        case .inconsistent: return ["installIdentityInconsistent"]
        case .none, .firstLaunch, .reinstalled: return nil
        }
    }

    static func collectEvidence(identity: DeviceIdentity = .shared) -> [String]? {
        guard let change = try? identity.installChange() else { return nil }
        return evidence(for: change)
    }
}
