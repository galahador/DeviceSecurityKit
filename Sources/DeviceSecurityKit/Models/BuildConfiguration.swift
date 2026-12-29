//
//  BuildConfiguration.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation

internal enum BuildConfiguration {
    static let isDebug: Bool = {
#if DEBUG
        return true
#else
        return false
#endif
    }()
}
