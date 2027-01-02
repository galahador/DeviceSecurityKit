//
//  ThreatCatalog.swift
//  DeviceSecurityKit
//
//  Created by tBug on 30/12/2026.
//

import Foundation

struct ThreatInfo {
    let threat: SecurityThreat
    let status: SecurityStatus
    let severity: ThreatSeverity
    let isPersistent: Bool
    let isOptIn: Bool
    let isCleanOnStockDevice: Bool
    let confidence: Double
    let description: () -> String
    let statusDescription: () -> String
    let evidenceWeights: [(check: String, weight: Double)]

    init(_ threat: SecurityThreat,
         status: SecurityStatus,
         severity: ThreatSeverity,
         persistent: Bool,
         optIn: Bool = false,
         cleanOnStockDevice: Bool,
         confidence: Double,
         description: @escaping () -> String,
         statusDescription: @escaping () -> String,
         evidenceWeights: [(check: String, weight: Double)] = []) {
        self.threat = threat
        self.status = status
        self.severity = severity
        self.isPersistent = persistent
        self.isOptIn = optIn
        self.isCleanOnStockDevice = cleanOnStockDevice
        self.confidence = confidence
        self.description = description
        self.statusDescription = statusDescription
        self.evidenceWeights = evidenceWeights
    }
}

enum ThreatCatalog {

    static func info(for threat: SecurityThreat) -> ThreatInfo? {
        byThreat[threat] ?? custom.withLock { $0[threat] }
    }

    static func register(_ info: ThreatInfo) {
        guard byThreat[info.threat] == nil else { return }
        custom.withLock { $0[info.threat] = info }
        rulesCache.withLock { $0.removeAll() }
    }

    private static let custom = LockedState<[SecurityThreat: ThreatInfo]>([:])
    private static let rulesCache = LockedState<[SecurityThreat: [String: Double]]>([:])

    static func evidenceWeights(for threat: SecurityThreat) -> [String: Double] {
        if let cached = rulesCache.withLock({ $0[threat] }) { return cached }
        var weights: [String: Double] = [:]
        for rule in info(for: threat)?.evidenceWeights ?? [] {
            weights[rule.check] = rule.weight
        }
        rulesCache.withLock { $0[threat] = weights }
        return weights
    }

    static func status(for threats: [SecurityThreat]) -> SecurityStatus {
        all.first { threats.contains($0.threat) }?.status ?? .compromised
    }

    private static let byThreat = Dictionary(uniqueKeysWithValues: all.map { ($0.threat, $0) })

    static let all: [ThreatInfo] = [
    ThreatInfo(
        .jailbreak, status: .jailbroken, severity: .critical, persistent: true, cleanOnStockDevice: true, confidence: 0.6,
        description: { String(localized: "Device is jailbroken", bundle: .module) },
        statusDescription: { String(localized: "Device is jailbroken", bundle: .module) },
        evidenceWeights: [("forkSucceeded", 0.95), ("dopamineDyldMarker", 0.95), ("sandboxEscapeWritable", 0.9), ("antiDetectionTool", 0.8), ("symbolicLink", 0.6), ("suspiciousPath", 0.6), ("prebootPath", 0.7), ("urlSchemeResponds", 0.5), ("envVar", 0.4)]
    ),
    ThreatInfo(
        .reverseEngineering, status: .reverseEngineered, severity: .critical, persistent: true, cleanOnStockDevice: true, confidence: 0.85,
        description: { String(localized: "App tampering detected", bundle: .module) },
        statusDescription: { String(localized: "App has been tampered", bundle: .module) }
    ),
    ThreatInfo(
        .appIntegrity, status: .appIntegrityCompromised, severity: .critical, persistent: true, cleanOnStockDevice: true, confidence: 0.9,
        description: { String(localized: "App signature integrity compromised", bundle: .module) },
        statusDescription: { String(localized: "App signature integrity compromised", bundle: .module) }
    ),
    ThreatInfo(
        .hooked, status: .hooked, severity: .critical, persistent: true, cleanOnStockDevice: true, confidence: 0.6,
        description: { String(localized: "Security functions have been hooked", bundle: .module) },
        statusDescription: { String(localized: "Security functions have been hooked", bundle: .module) }
    ),
    ThreatInfo(
        .methodSwizzling, status: .methodSwizzled, severity: .critical, persistent: true, cleanOnStockDevice: true, confidence: 0.8,
        description: { String(localized: "Objective-C method swizzling detected", bundle: .module) },
        statusDescription: { String(localized: "Objective-C method swizzling detected", bundle: .module) }
    ),
    ThreatInfo(
        .fridaDetected, status: .fridaDetected, severity: .critical, persistent: true, cleanOnStockDevice: true, confidence: 0.6,
        description: { String(localized: "Frida instrumentation runtime detected", bundle: .module) },
        statusDescription: { String(localized: "Frida instrumentation runtime detected", bundle: .module) },
        evidenceWeights: [("fridaGadget", 0.95), ("fridaThread", 0.9), ("fridaServerFilesystemArtifact", 0.9), ("fridaSymbol", 0.85), ("loadedLibrary", 0.8), ("openPort", 0.4)]
    ),
    ThreatInfo(
        .attestationFailed, status: .attestationFailed, severity: .critical, persistent: true, cleanOnStockDevice: true, confidence: 0.95,
        description: { String(localized: "Device integrity attestation failed", bundle: .module) },
        statusDescription: { String(localized: "Device integrity attestation failed", bundle: .module) }
    ),
    ThreatInfo(
        .dskTampered, status: .dskTampered, severity: .critical, persistent: true, cleanOnStockDevice: true, confidence: 0.9,
        description: { String(localized: "Security library integrity compromised", bundle: .module) },
        statusDescription: { String(localized: "Security library integrity compromised", bundle: .module) }
    ),
    ThreatInfo(
        .dylibInjection, status: .dylibInjection, severity: .critical, persistent: true, cleanOnStockDevice: true, confidence: 0.6,
        description: { String(localized: "Unauthorized dynamic library injected into process", bundle: .module) },
        statusDescription: { String(localized: "Unauthorized dynamic library injected into process", bundle: .module) },
        evidenceWeights: [("unexpectedLoadCommand", 0.9), ("injectedImage", 0.8), ("envVar", 0.5), ("rwxRegion", 0.6)]
    ),
    ThreatInfo(
        .repackaged, status: .repackaged, severity: .critical, persistent: true, cleanOnStockDevice: true, confidence: 0.95,
        description: { String(localized: "App has been resigned with a different certificate", bundle: .module) },
        statusDescription: { String(localized: "App has been resigned with a different certificate", bundle: .module) }
    ),
    ThreatInfo(
        .pinningBypassed, status: .pinningBypassed, severity: .critical, persistent: true, cleanOnStockDevice: true, confidence: 0.8,
        description: { String(localized: "Certificate pinning bypass detected", bundle: .module) },
        statusDescription: { String(localized: "Certificate pinning has been bypassed", bundle: .module) }
    ),
    ThreatInfo(
        .debugger, status: .debuggerAttached, severity: .high, persistent: true, cleanOnStockDevice: false, confidence: 0.7,
        description: { String(localized: "Debugger attached", bundle: .module) },
        statusDescription: { String(localized: "Debugger is attached", bundle: .module) }
    ),
    ThreatInfo(
        .screenRecording, status: .screenRecording, severity: .high, persistent: false, cleanOnStockDevice: false, confidence: 0.95,
        description: { String(localized: "Screen is being recorded", bundle: .module) },
        statusDescription: { String(localized: "Screen is being recorded", bundle: .module) }
    ),
    ThreatInfo(
        .emulator, status: .emulator, severity: .medium, persistent: true, cleanOnStockDevice: true, confidence: 0.5,
        description: { String(localized: "Running in emulator", bundle: .module) },
        statusDescription: { String(localized: "Running in emulator", bundle: .module) }
    ),
    ThreatInfo(
        .automationDetected, status: .automationDetected, severity: .medium, persistent: true, optIn: true, cleanOnStockDevice: false, confidence: 0.85,
        description: { String(localized: "UI automation framework detected", bundle: .module) },
        statusDescription: { String(localized: "UI automation framework detected", bundle: .module) }
    ),
    ThreatInfo(
        .missingSecureEnclave, status: .missingSecureEnclave, severity: .medium, persistent: true, optIn: true, cleanOnStockDevice: true, confidence: 0.9,
        description: { String(localized: "Secure Enclave is not available on this device", bundle: .module) },
        statusDescription: { String(localized: "Secure Enclave is not available on this device", bundle: .module) }
    ),
    ThreatInfo(
        .vpnDetected, status: .vpnDetected, severity: .medium, persistent: false, cleanOnStockDevice: false, confidence: 0.95,
        description: { String(localized: "VPN connection detected", bundle: .module) },
        statusDescription: { String(localized: "VPN connection is active", bundle: .module) }
    ),
    ThreatInfo(
        .proxyDetected, status: .proxyDetected, severity: .medium, persistent: false, cleanOnStockDevice: false, confidence: 0.95,
        description: { String(localized: "Proxy configuration detected", bundle: .module) },
        statusDescription: { String(localized: "Proxy configuration is active", bundle: .module) }
    ),
    ThreatInfo(
        .screenshotTaken, status: .screenshotTaken, severity: .medium, persistent: false, cleanOnStockDevice: false, confidence: 0.95,
        description: { String(localized: "User took a screenshot of the app", bundle: .module) },
        statusDescription: { String(localized: "User took a screenshot of the app", bundle: .module) }
    ),
    ThreatInfo(
        .clipboardExfiltration, status: .clipboardExfiltration, severity: .medium, persistent: false, cleanOnStockDevice: false, confidence: 0.5,
        description: { String(localized: "Clipboard contents changed unexpectedly after a sensitive copy", bundle: .module) },
        statusDescription: { String(localized: "Clipboard contents changed unexpectedly after a sensitive copy", bundle: .module) }
    ),
    ThreatInfo(
        .externalDisplayConnected, status: .externalDisplayConnected, severity: .medium, persistent: false, cleanOnStockDevice: false, confidence: 0.95,
        description: { String(localized: "An external display is connected — possible screen mirroring", bundle: .module) },
        statusDescription: { String(localized: "An external display is connected — possible screen mirroring", bundle: .module) }
    ),
    ThreatInfo(
        .thirdPartyKeyboardActive, status: .thirdPartyKeyboardActive, severity: .medium, persistent: false, cleanOnStockDevice: false, confidence: 0.9,
        description: { String(localized: "A third-party keyboard is active on a sensitive field", bundle: .module) },
        statusDescription: { String(localized: "A third-party keyboard is active on a sensitive field", bundle: .module) }
    ),
    ThreatInfo(
        .mdmDetected, status: .mdmDetected, severity: .low, persistent: false, cleanOnStockDevice: false, confidence: 0.95,
        description: { String(localized: "Device is under MDM/enterprise management", bundle: .module) },
        statusDescription: { String(localized: "Device is under MDM/enterprise management", bundle: .module) }
    ),
    ThreatInfo(
        .untrustedInstall, status: .untrustedInstall, severity: .low, persistent: true, optIn: true, cleanOnStockDevice: false, confidence: 0.7,
        description: { String(localized: "App was not installed from the App Store or TestFlight", bundle: .module) },
        statusDescription: { String(localized: "App was not installed from the App Store or TestFlight", bundle: .module) }
    ),
    ThreatInfo(
        .clockRollback, status: .clockRollback, severity: .low, persistent: false, optIn: true, cleanOnStockDevice: false, confidence: 0.5,
        description: { String(localized: "Device clock was changed", bundle: .module) },
        statusDescription: { String(localized: "Device clock was changed", bundle: .module) }
    ),
    ThreatInfo(
        .lockdownMode, status: .lockdownMode, severity: .low, persistent: false, optIn: true, cleanOnStockDevice: false, confidence: 0.95,
        description: { String(localized: "Lockdown Mode is enabled", bundle: .module) },
        statusDescription: { String(localized: "Lockdown Mode is enabled", bundle: .module) }
    ),
    ThreatInfo(
        .deviceChanged, status: .deviceChanged, severity: .low, persistent: false, optIn: true, cleanOnStockDevice: false, confidence: 0.6,
        description: { String(localized: "App data was moved from another device", bundle: .module) },
        statusDescription: { String(localized: "App data was moved from another device", bundle: .module) }
    )
    ]
}
