//
//  SecurityThreat.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 26/04/2026.
//

import Foundation

public enum SecurityThreat: String, CaseIterable, Codable, Equatable, Sendable {
    case jailbreak
    case debugger
    case emulator
    case reverseEngineering
    case appIntegrity
    case screenRecording
    case hooked
    case pinningBypassed
    case vpnDetected
    case proxyDetected
    case methodSwizzling
    case fridaDetected
    case attestationFailed
    case dskTampered
    case repackaged
    case screenshotTaken
    case dylibInjection
    case mdmDetected
    case clipboardExfiltration
    case externalDisplayConnected
    case thirdPartyKeyboardActive
    case untrustedInstall
    case lockdownMode
    case clockRollback
    case missingSecureEnclave
    case deviceChanged
    case automationDetected

    @available(*, deprecated, message: "Use an empty threats array instead of .noThreat")
    case noThreat

    public static var allCases: [SecurityThreat] {
        var cases = ThreatCatalog.all.map(\.threat)
        if let legacy = SecurityThreat(rawValue: "noThreat") {
            cases.append(legacy)
        }
        return cases
    }

    public var description: String {
        ThreatCatalog.info(for: self)?.description() ?? String(localized: "App is Secure", bundle: .module)
    }

    public var isPersistent: Bool {
        ThreatCatalog.info(for: self)?.isPersistent ?? false
    }

    public var severity: ThreatSeverity {
        ThreatCatalog.info(for: self)?.severity ?? .normal
    }
}

public enum ThreatSeverity: Int, Codable, Comparable, Sendable, CustomStringConvertible {
    case normal = 0
    case low = 1
    case medium = 2
    case high = 3
    case critical = 4
    
    public static func < (lhs: ThreatSeverity, rhs: ThreatSeverity) -> Bool {
        return lhs.rawValue < rhs.rawValue
    }

    public var description: String {
        switch self {
        case .normal:   return String(localized: "Normal", bundle: .module)
        case .low:      return String(localized: "Low", bundle: .module)
        case .medium:   return String(localized: "Medium", bundle: .module)
        case .high:     return String(localized: "High", bundle: .module)
        case .critical: return String(localized: "Critical", bundle: .module)
        }
    }
}
