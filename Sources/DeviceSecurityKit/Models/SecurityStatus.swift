//
//  SecurityStatus.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 26/04/2026.
//

import Foundation

public struct SecurityStatus: Hashable, Sendable, CustomStringConvertible {

    public let id: String

    public init(id: String) {
        self.id = id
    }

    public static let secure = SecurityStatus(id: "secure")
    public static let jailbroken = SecurityStatus(id: "jailbroken")
    public static let reverseEngineered = SecurityStatus(id: "reverseEngineered")
    public static let appIntegrityCompromised = SecurityStatus(id: "appIntegrityCompromised")
    public static let hooked = SecurityStatus(id: "hooked")
    public static let methodSwizzled = SecurityStatus(id: "methodSwizzled")
    public static let fridaDetected = SecurityStatus(id: "fridaDetected")
    public static let attestationFailed = SecurityStatus(id: "attestationFailed")
    public static let dskTampered = SecurityStatus(id: "dskTampered")
    public static let dylibInjection = SecurityStatus(id: "dylibInjection")
    public static let repackaged = SecurityStatus(id: "repackaged")
    public static let pinningBypassed = SecurityStatus(id: "pinningBypassed")
    public static let debuggerAttached = SecurityStatus(id: "debuggerAttached")
    public static let screenRecording = SecurityStatus(id: "screenRecording")
    public static let emulator = SecurityStatus(id: "emulator")
    public static let automationDetected = SecurityStatus(id: "automationDetected")
    public static let missingSecureEnclave = SecurityStatus(id: "missingSecureEnclave")
    public static let vpnDetected = SecurityStatus(id: "vpnDetected")
    public static let proxyDetected = SecurityStatus(id: "proxyDetected")
    public static let screenshotTaken = SecurityStatus(id: "screenshotTaken")
    public static let clipboardExfiltration = SecurityStatus(id: "clipboardExfiltration")
    public static let externalDisplayConnected = SecurityStatus(id: "externalDisplayConnected")
    public static let thirdPartyKeyboardActive = SecurityStatus(id: "thirdPartyKeyboardActive")
    public static let mdmDetected = SecurityStatus(id: "mdmDetected")
    public static let untrustedInstall = SecurityStatus(id: "untrustedInstall")
    public static let clockRollback = SecurityStatus(id: "clockRollback")
    public static let lockdownMode = SecurityStatus(id: "lockdownMode")
    public static let deviceChanged = SecurityStatus(id: "deviceChanged")
    public static let compromised = SecurityStatus(id: "compromised")

    public var isSecure: Bool {
        return self == .secure
    }

    public var description: String {
        switch self {
        case .secure:
            return String(localized: "Device is secure", bundle: .module)
        case .compromised:
            return String(localized: "Device is compromised", bundle: .module)
        default:
            return ThreatCatalog.all.first { $0.status == self }?.statusDescription() ?? id
        }
    }
}
