//
//  SecurityMonitor+Detectors.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation

extension SecurityMonitor {

    struct DetectorEntry: Detector {
        let threat: SecurityThreat
        let enabled: Bool
        let check: @Sendable () -> [String]?

        func run() -> [String]? { check() }
    }

    static func flagged(_ detected: Bool, _ evidence: @autoclosure () -> [String]) -> [String]? {
        detected ? evidence() : nil
    }

    static func flagged(_ evidence: [String]) -> [String]? {
        evidence.isEmpty ? nil : evidence
    }
    
    func detectorEntries(_ cfg: DeviceSecurityConfiguration, _ provider: ScreenRecordingProvider?) -> [DetectorEntry] {
        if let custom = customDetectors {
            return custom.map { detector in DetectorEntry(threat: detector.threat, enabled: true, check: { detector.run() }) }
        }
        let skipsInDebug = BuildConfiguration.isDebug && !cfg.enforceInDebugBuilds
        let emulatorEnabled = cfg.emulatorCheckEnabled && !skipsInDebug
        return [
            DetectorEntry(threat: .jailbreak, enabled: cfg.jailbreakCheckEnabled,
                          check: { Self.flagged(JailbreakDetector.getDetectionDetails(includeForkCheck: cfg.jailbreakForkCheckEnabled)) }),
            DetectorEntry(threat: .debugger, enabled: cfg.debuggerCheckEnabled,
                          check: { Self.flagged(DebuggerDetector.triggeredMethods(enforceInDebug: cfg.enforceInDebugBuilds, denyAttach: cfg.debuggerDenyAttachEnabled)) }),
            DetectorEntry(threat: .emulator, enabled: emulatorEnabled,
                          check: { let result = EmulatorDetector.detectEmulator(); return Self.flagged(result.isEmulator, result.detectionMethods) }),
            DetectorEntry(threat: .reverseEngineering, enabled: cfg.reverseEngineeringCheckEnabled,
                          check: { Self.flagged(ReverseEngineeringDetector.isReverseEngineered(), ["reverseEngineeringToolDetected"]) }),
            DetectorEntry(threat: .appIntegrity, enabled: cfg.appIntegrityCheckEnabled,
                          check: {
                var evidence: [String] = []
                if AppIntegrityDetector.isIntegrityCompromised(expectedTeamID: cfg.expectedTeamID) { evidence.append("integrityCheckFailed") }
                if cfg.decryptedAppCheckEnabled, ExecutableEncryptionDetector.collectEvidence() != nil { evidence.append("executableNotEncrypted") }
                if AppIntegrityDetector.bundleIdentifierMismatch(expected: cfg.expectedBundleID, actual: Bundle.main.bundleIdentifier) { evidence.append("bundleIdentifierMismatch") }
                return Self.flagged(evidence)
            }),
            DetectorEntry(threat: .screenRecording, enabled: cfg.screenRecordingCheckEnabled && provider != nil,
                          check: { Self.flagged(provider?.isScreenBeingRecorded() ?? false, ["screenBeingRecorded"]) }),
            DetectorEntry(threat: .hooked, enabled: cfg.hookDetectionEnabled,
                          check: { Self.flagged(HookDetector.isFunctionHooked(), HookDetector.collectEvidence()) }),
            DetectorEntry(threat: .pinningBypassed, enabled: cfg.pinningBypassDetectionEnabled,
                          check: { Self.flagged(CertificatePinningDetector.isPinningBypassed(), ["pinningBypassDetected"]) }),
            DetectorEntry(threat: .vpnDetected, enabled: cfg.vpnProxyDetectionEnabled,
                          check: { Self.flagged(VPNProxyDetector.isVPNActive(allowedVPNBundleIDs: cfg.allowedVPNBundleIDs), ["vpnConnectionActive"]) }),
            DetectorEntry(threat: .proxyDetected, enabled: cfg.vpnProxyDetectionEnabled,
                          check: { Self.flagged(VPNProxyDetector.isProxyActive(), ["proxyConfigured"]) }),
            DetectorEntry(threat: .methodSwizzling, enabled: cfg.swizzlingDetectionEnabled,
                          check: { Self.flagged((SwizzlingDetector.isSwizzled() ? ["methodSwizzlingDetected"] : []) + SensitiveMethodDetector.collectEvidence(cfg.sensitiveMethods)) }),
            DetectorEntry(threat: .fridaDetected, enabled: cfg.fridaDetectionEnabled,
                          check: { Self.flagged(FridaDetector.collectEvidence(portScanEnabled: cfg.fridaPortScanEnabled, ports: cfg.fridaPorts)) }),
            DetectorEntry(threat: .attestationFailed, enabled: cfg.attestationCheckEnabled,
                          check: { Self.flagged(AttestationDetector.isAttestationFailed(), ["attestationFailed"]) }),
            DetectorEntry(threat: .dskTampered, enabled: true,
                          check: { Self.flagged(DSKIntegrityChecker.isDSKCompromised(), ["dskIntegrityCheckFailed"]) }),
            DetectorEntry(threat: .repackaged, enabled: cfg.antiRepackagingEnabled,
                          check: { Self.flagged(RepackagingDetector.isRepackaged(expectedCertificateHash: cfg.expectedCertificateHash), ["signingCertificateMismatch"]) }),
            DetectorEntry(threat: .screenshotTaken, enabled: cfg.screenshotDetectionEnabled,
                          check: { Self.flagged(ScreenshotDetector.wasScreenshotTaken(), ["screenshotDetectedInWindow"]) }),
            DetectorEntry(threat: .dylibInjection, enabled: cfg.dylibInjectionDetectionEnabled,
                          check: {
                var evidence = DylibInjectionDetector.isDylibInjected() ? DylibInjectionDetector.collectEvidence() : []
                if cfg.rwxMemoryCheckEnabled && !skipsInDebug { evidence += RWXRegionDetector.collectEvidence() }
                return Self.flagged(evidence)
            }),
            DetectorEntry(threat: .mdmDetected, enabled: cfg.mdmDetectionEnabled,
                          check: { Self.flagged(MDMDetector.isManagedConfigurationPresent(), MDMDetector.collectEvidence()) }),
            DetectorEntry(threat: .clipboardExfiltration, enabled: cfg.clipboardMonitoringEnabled,
                          check: { Self.flagged(ClipboardMonitor.wasClipboardModifiedExternally(), ClipboardMonitor.collectEvidence()) }),
            DetectorEntry(threat: .externalDisplayConnected, enabled: cfg.externalDisplayDetectionEnabled,
                          check: { Self.flagged(ExternalDisplayDetector.isExternalDisplayConnected(), ExternalDisplayDetector.collectEvidence()) }),
            DetectorEntry(threat: .thirdPartyKeyboardActive, enabled: cfg.keyboardExtensionDetectionEnabled,
                          check: { Self.flagged(KeyboardExtensionMonitor.isThirdPartyKeyboardActive(), KeyboardExtensionMonitor.collectEvidence()) }),
            DetectorEntry(threat: .untrustedInstall, enabled: cfg.isEnabled(.untrustedInstall),
                          check: { InstallSourceDetector.collectEvidence(allowed: cfg.allowedInstallSources) }),
            DetectorEntry(threat: .lockdownMode, enabled: cfg.isEnabled(.lockdownMode),
                          check: { LockdownModeDetector.collectEvidence() }),
            DetectorEntry(threat: .clockRollback, enabled: cfg.isEnabled(.clockRollback),
                          check: { ClockRollbackDetector.collectEvidence() }),
            DetectorEntry(threat: .missingSecureEnclave, enabled: cfg.isEnabled(.missingSecureEnclave),
                          check: { SecureEnclaveDetector.collectEvidence() }),
            DetectorEntry(threat: .automationDetected, enabled: cfg.isEnabled(.automationDetected),
                          check: { AutomationDetector.collectEvidence() }),
            DetectorEntry(threat: .deviceChanged, enabled: cfg.isEnabled(.deviceChanged),
                          check: { DeviceChangeDetector.collectEvidence() })
        ]
    }
}
