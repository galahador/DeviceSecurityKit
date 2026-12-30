//
//  SecurityThreat.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 26/04/2026.
//

import Foundation

public struct SecurityThreat: RawRepresentable, CaseIterable, Codable, Hashable, Sendable, CustomStringConvertible {

    public let rawValue: String

    public init(rawValue: String) {
        self.rawValue = rawValue
    }

    public static let jailbreak = SecurityThreat(rawValue: "jailbreak")
    public static let reverseEngineering = SecurityThreat(rawValue: "reverseEngineering")
    public static let appIntegrity = SecurityThreat(rawValue: "appIntegrity")
    public static let hooked = SecurityThreat(rawValue: "hooked")
    public static let methodSwizzling = SecurityThreat(rawValue: "methodSwizzling")
    public static let fridaDetected = SecurityThreat(rawValue: "fridaDetected")
    public static let attestationFailed = SecurityThreat(rawValue: "attestationFailed")
    public static let dskTampered = SecurityThreat(rawValue: "dskTampered")
    public static let dylibInjection = SecurityThreat(rawValue: "dylibInjection")
    public static let repackaged = SecurityThreat(rawValue: "repackaged")
    public static let pinningBypassed = SecurityThreat(rawValue: "pinningBypassed")
    public static let debugger = SecurityThreat(rawValue: "debugger")
    public static let screenRecording = SecurityThreat(rawValue: "screenRecording")
    public static let emulator = SecurityThreat(rawValue: "emulator")
    public static let automationDetected = SecurityThreat(rawValue: "automationDetected")
    public static let missingSecureEnclave = SecurityThreat(rawValue: "missingSecureEnclave")
    public static let vpnDetected = SecurityThreat(rawValue: "vpnDetected")
    public static let proxyDetected = SecurityThreat(rawValue: "proxyDetected")
    public static let screenshotTaken = SecurityThreat(rawValue: "screenshotTaken")
    public static let clipboardExfiltration = SecurityThreat(rawValue: "clipboardExfiltration")
    public static let externalDisplayConnected = SecurityThreat(rawValue: "externalDisplayConnected")
    public static let thirdPartyKeyboardActive = SecurityThreat(rawValue: "thirdPartyKeyboardActive")
    public static let mdmDetected = SecurityThreat(rawValue: "mdmDetected")
    public static let untrustedInstall = SecurityThreat(rawValue: "untrustedInstall")
    public static let clockRollback = SecurityThreat(rawValue: "clockRollback")
    public static let lockdownMode = SecurityThreat(rawValue: "lockdownMode")
    public static let deviceChanged = SecurityThreat(rawValue: "deviceChanged")

    @available(*, deprecated, message: "Use an empty threats array instead of .noThreat")
    public static let noThreat = SecurityThreat(rawValue: "noThreat")

    public static var allCases: [SecurityThreat] {
        ThreatCatalog.all.map(\.threat) + [SecurityThreat(rawValue: "noThreat")]
    }

    public static func custom(_ id: String,
                              severity: ThreatSeverity,
                              isPersistent: Bool = false,
                              description: String) -> SecurityThreat {
        let threat = SecurityThreat(rawValue: id)
        ThreatCatalog.register(ThreatInfo(
            threat, status: .compromised, severity: severity, persistent: isPersistent, cleanOnStockDevice: false, confidence: 0.5,
            description: { description }, statusDescription: { description }
        ))
        return threat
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
