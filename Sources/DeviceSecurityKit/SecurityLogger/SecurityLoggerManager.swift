//
//  SecurityLoggerManager.swift
//  DeviceSecurityKit
//
//  Created by tBug on 17. 2. 2026..
//

import Foundation

final class SecurityLoggerManager {
    public static let shared = SecurityLoggerManager()

    private let configuration = LockedState(SecurityLoggerConfiguration.default)

    private init() {}

    public func configure(_ configuration: SecurityLoggerConfiguration) {
        self.configuration.withLock { $0 = configuration }
    }

    internal func currentConfiguration() -> SecurityLoggerConfiguration {
        configuration.withLock { $0 }
    }
}
