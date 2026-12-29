//
//  DeviceSecurityConfiguration.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 26/04/2026.
//

import Foundation

public struct DeviceSecurityConfiguration: Hashable, Codable, Sendable {
    public var jailbreakCheckEnabled: Bool
    public var debuggerCheckEnabled: Bool
    public var emulatorCheckEnabled: Bool
    public var reverseEngineeringCheckEnabled: Bool
    public var appIntegrityCheckEnabled: Bool
    public var expectedTeamID: String?
    public var expectedFileHashes: [String: String]
    public var screenRecordingCheckEnabled: Bool
    public var hookDetectionEnabled: Bool
    public var pinningBypassDetectionEnabled: Bool
    public var vpnProxyDetectionEnabled: Bool
    public var allowedVPNBundleIDs: [String]
    public var swizzlingDetectionEnabled: Bool
    public var fridaDetectionEnabled: Bool
    public var fridaPortScanEnabled: Bool
    public var fridaPorts: [UInt16]
    public var attestationCheckEnabled: Bool
    public var attestationPersistenceEnabled: Bool
    public var antiRepackagingEnabled: Bool
    public var expectedCertificateHash: String?
    public var screenshotDetectionEnabled: Bool
    public var dylibInjectionDetectionEnabled: Bool
    public var detectorTimeout: TimeInterval
    public var threatHistoryPersistenceEnabled: Bool
    public var mdmDetectionEnabled: Bool
    public var clipboardMonitoringEnabled: Bool
    public var externalDisplayDetectionEnabled: Bool
    public var keyboardExtensionDetectionEnabled: Bool
    public var privacy: PrivacyPolicy
    public var jailbreakForkCheckEnabled: Bool
    public var enforceInDebugBuilds: Bool
    public var ignoredChecks: Set<String>
    public var flagDetectorTimeouts: Bool
    public var sensitiveMethods: [SensitiveMethod]
    public var debuggerDenyAttachEnabled: Bool
    public var installSourceCheckEnabled: Bool
    public var allowedInstallSources: Set<InstallSource>
    public var decryptedAppCheckEnabled: Bool
    public var automationDetectionEnabled: Bool
    public var rwxMemoryCheckEnabled: Bool
    public var expectedBundleID: String?
    public var lockdownModeDetectionEnabled: Bool
    public var clockRollbackDetectionEnabled: Bool
    public var secureEnclaveCheckEnabled: Bool
    public var deviceChangeDetectionEnabled: Bool
    
    public init(
        jailbreakCheckEnabled: Bool = true,
        debuggerCheckEnabled: Bool = true,
        emulatorCheckEnabled: Bool = true,
        reverseEngineeringCheckEnabled: Bool = true,
        appIntegrityCheckEnabled: Bool = true,
        expectedTeamID: String? = nil,
        expectedFileHashes: [String: String] = [:],
        screenRecordingCheckEnabled: Bool = true,
        hookDetectionEnabled: Bool = true,
        pinningBypassDetectionEnabled: Bool = true,
        vpnProxyDetectionEnabled: Bool = true,
        allowedVPNBundleIDs: [String] = [],
        swizzlingDetectionEnabled: Bool = true,
        fridaDetectionEnabled: Bool = true,
        fridaPortScanEnabled: Bool = true,
        fridaPorts: [UInt16] = [27042, 27043, 27044, 27045, 1337],
        attestationCheckEnabled: Bool = false,
        attestationPersistenceEnabled: Bool = false,
        antiRepackagingEnabled: Bool = false,
        expectedCertificateHash: String? = nil,
        screenshotDetectionEnabled: Bool = false,
        dylibInjectionDetectionEnabled: Bool = true,
        detectorTimeout: TimeInterval = 5.0,
        threatHistoryPersistenceEnabled: Bool = false,
        mdmDetectionEnabled: Bool = false,
        clipboardMonitoringEnabled: Bool = false,
        externalDisplayDetectionEnabled: Bool = false,
        keyboardExtensionDetectionEnabled: Bool = false,
        privacy: PrivacyPolicy = .standard,
        jailbreakForkCheckEnabled: Bool = false,
        enforceInDebugBuilds: Bool = false,
        ignoredChecks: Set<String> = [],
        flagDetectorTimeouts: Bool = false,
        sensitiveMethods: [SensitiveMethod] = [],
        debuggerDenyAttachEnabled: Bool = false,
        installSourceCheckEnabled: Bool = false,
        allowedInstallSources: Set<InstallSource> = [.appStore, .testFlight],
        decryptedAppCheckEnabled: Bool = false,
        automationDetectionEnabled: Bool = false,
        rwxMemoryCheckEnabled: Bool = false,
        expectedBundleID: String? = nil,
        lockdownModeDetectionEnabled: Bool = false,
        clockRollbackDetectionEnabled: Bool = false,
        secureEnclaveCheckEnabled: Bool = false,
        deviceChangeDetectionEnabled: Bool = false
    ) {
        self.jailbreakCheckEnabled = jailbreakCheckEnabled
        self.debuggerCheckEnabled = debuggerCheckEnabled
        self.emulatorCheckEnabled = emulatorCheckEnabled
        self.reverseEngineeringCheckEnabled = reverseEngineeringCheckEnabled
        self.appIntegrityCheckEnabled = appIntegrityCheckEnabled
        self.expectedTeamID = expectedTeamID
        self.expectedFileHashes = expectedFileHashes
        self.screenRecordingCheckEnabled = screenRecordingCheckEnabled
        self.hookDetectionEnabled = hookDetectionEnabled
        self.pinningBypassDetectionEnabled = pinningBypassDetectionEnabled
        self.vpnProxyDetectionEnabled = vpnProxyDetectionEnabled
        self.allowedVPNBundleIDs = allowedVPNBundleIDs
        self.swizzlingDetectionEnabled = swizzlingDetectionEnabled
        self.fridaDetectionEnabled = fridaDetectionEnabled
        self.fridaPortScanEnabled = fridaPortScanEnabled
        self.fridaPorts = fridaPorts
        self.attestationCheckEnabled = attestationCheckEnabled
        self.attestationPersistenceEnabled = attestationPersistenceEnabled
        self.antiRepackagingEnabled = antiRepackagingEnabled
        self.expectedCertificateHash = expectedCertificateHash
        self.screenshotDetectionEnabled = screenshotDetectionEnabled
        self.dylibInjectionDetectionEnabled = dylibInjectionDetectionEnabled
        self.detectorTimeout = detectorTimeout
        self.threatHistoryPersistenceEnabled = threatHistoryPersistenceEnabled
        self.mdmDetectionEnabled = mdmDetectionEnabled
        self.clipboardMonitoringEnabled = clipboardMonitoringEnabled
        self.externalDisplayDetectionEnabled = externalDisplayDetectionEnabled
        self.keyboardExtensionDetectionEnabled = keyboardExtensionDetectionEnabled
        self.privacy = privacy
        self.jailbreakForkCheckEnabled = jailbreakForkCheckEnabled
        self.enforceInDebugBuilds = enforceInDebugBuilds
        self.ignoredChecks = ignoredChecks
        self.flagDetectorTimeouts = flagDetectorTimeouts
        self.sensitiveMethods = sensitiveMethods
        self.debuggerDenyAttachEnabled = debuggerDenyAttachEnabled
        self.installSourceCheckEnabled = installSourceCheckEnabled
        self.allowedInstallSources = allowedInstallSources
        self.decryptedAppCheckEnabled = decryptedAppCheckEnabled
        self.automationDetectionEnabled = automationDetectionEnabled
        self.rwxMemoryCheckEnabled = rwxMemoryCheckEnabled
        self.expectedBundleID = expectedBundleID
        self.lockdownModeDetectionEnabled = lockdownModeDetectionEnabled
        self.clockRollbackDetectionEnabled = clockRollbackDetectionEnabled
        self.secureEnclaveCheckEnabled = secureEnclaveCheckEnabled
        self.deviceChangeDetectionEnabled = deviceChangeDetectionEnabled
    }
    
    // MARK: - Presets
    public static let `default` = DeviceSecurityConfiguration()
    
    public static let jailbreakOnly = disabled.withJailbreakCheck(true)
    
    public static let production = DeviceSecurityConfiguration(
        jailbreakCheckEnabled: true,
        debuggerCheckEnabled: true,
        emulatorCheckEnabled: true,
        reverseEngineeringCheckEnabled: true,
        appIntegrityCheckEnabled: true,
        screenRecordingCheckEnabled: true,
        hookDetectionEnabled: true,
        pinningBypassDetectionEnabled: true,
        vpnProxyDetectionEnabled: true,
        swizzlingDetectionEnabled: true,
        fridaDetectionEnabled: true,
        fridaPortScanEnabled: true,
        attestationCheckEnabled: true,
        antiRepackagingEnabled: true,
        screenshotDetectionEnabled: true,
        dylibInjectionDetectionEnabled: true
    )
    
    public static let staging = production
        .withAttestationCheck(false)
        .withAntiRepackagingCheck(false)
        .withThreatHistoryPersistence(true)
    
    public static let all = DeviceSecurityConfiguration(
        attestationCheckEnabled: true,
        attestationPersistenceEnabled: true,
        antiRepackagingEnabled: true,
        screenshotDetectionEnabled: true,
        threatHistoryPersistenceEnabled: true,
        mdmDetectionEnabled: true,
        clipboardMonitoringEnabled: true,
        externalDisplayDetectionEnabled: true,
        keyboardExtensionDetectionEnabled: true,
        jailbreakForkCheckEnabled: true,
        enforceInDebugBuilds: true,
        installSourceCheckEnabled: true,
        decryptedAppCheckEnabled: true,
        automationDetectionEnabled: true,
        rwxMemoryCheckEnabled: true,
        lockdownModeDetectionEnabled: true,
        clockRollbackDetectionEnabled: true,
        secureEnclaveCheckEnabled: true,
        deviceChangeDetectionEnabled: true
    )
    
    public static func custom(_ build: (DeviceSecurityConfiguration) -> DeviceSecurityConfiguration) -> DeviceSecurityConfiguration {
        build(.disabled)
    }
    
    public static let minimal = DeviceSecurityConfiguration(
        jailbreakCheckEnabled: true,
        debuggerCheckEnabled: true,
        emulatorCheckEnabled: false,
        reverseEngineeringCheckEnabled: false,
        appIntegrityCheckEnabled: false,
        screenRecordingCheckEnabled: false,
        hookDetectionEnabled: false,
        pinningBypassDetectionEnabled: false,
        vpnProxyDetectionEnabled: false,
        swizzlingDetectionEnabled: false,
        fridaDetectionEnabled: false,
        fridaPortScanEnabled: false,
        screenshotDetectionEnabled: false,
        dylibInjectionDetectionEnabled: false
    )
    
    public static let disabled = DeviceSecurityConfiguration(
        jailbreakCheckEnabled: false,
        debuggerCheckEnabled: false,
        emulatorCheckEnabled: false,
        reverseEngineeringCheckEnabled: false,
        appIntegrityCheckEnabled: false,
        screenRecordingCheckEnabled: false,
        hookDetectionEnabled: false,
        pinningBypassDetectionEnabled: false,
        vpnProxyDetectionEnabled: false,
        swizzlingDetectionEnabled: false,
        fridaDetectionEnabled: false,
        fridaPortScanEnabled: false,
        attestationCheckEnabled: false,
        attestationPersistenceEnabled: false,
        antiRepackagingEnabled: false,
        screenshotDetectionEnabled: false,
        dylibInjectionDetectionEnabled: false,
        threatHistoryPersistenceEnabled: false,
        mdmDetectionEnabled: false,
        clipboardMonitoringEnabled: false,
        externalDisplayDetectionEnabled: false,
        keyboardExtensionDetectionEnabled: false
    )
    
    // MARK: - Builder Pattern
    
    public func withJailbreakCheck(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.jailbreakCheckEnabled = enabled
        return config
    }
    
    public func withDebuggerCheck(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.debuggerCheckEnabled = enabled
        return config
    }
    
    public func withEmulatorCheck(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.emulatorCheckEnabled = enabled
        return config
    }
    
    public func withReverseEngineeringCheck(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.reverseEngineeringCheckEnabled = enabled
        return config
    }
    
    public func withScreenRecordingCheck(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.screenRecordingCheckEnabled = enabled
        return config
    }
    
    public func withHookDetection(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.hookDetectionEnabled = enabled
        return config
    }
    
    public func withPinningBypassDetection(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.pinningBypassDetectionEnabled = enabled
        return config
    }
    
    public func withVPNProxyDetection(_ enabled: Bool, allowedBundleIDs: [String]? = nil) -> DeviceSecurityConfiguration {
        var config = self
        config.vpnProxyDetectionEnabled = enabled
        if let ids = allowedBundleIDs {
            config.allowedVPNBundleIDs = ids
        }
        return config
    }
    
    public func withAppIntegrityCheck(_ enabled: Bool, expectedTeamID: String? = nil) -> DeviceSecurityConfiguration {
        var config = self
        config.appIntegrityCheckEnabled = enabled
        if let expectedTeamID { config.expectedTeamID = expectedTeamID }
        return config
    }
    
    public func withSwizzlingDetection(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.swizzlingDetectionEnabled = enabled
        return config
    }
    
    public func withFridaDetection(_ enabled: Bool,
                                   portScanEnabled: Bool? = nil,
                                   customPorts: [UInt16]? = nil) -> DeviceSecurityConfiguration {
        var config = self
        config.fridaDetectionEnabled = enabled
        if let portScan = portScanEnabled {
            config.fridaPortScanEnabled = portScan
        }
        if let ports = customPorts {
            config.fridaPorts = ports
        }
        return config
    }
    
    public func withAttestationCheck(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.attestationCheckEnabled = enabled
        return config
    }
    
    public func withAttestationPersistence(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.attestationPersistenceEnabled = enabled
        return config
    }
    
    public func withAntiRepackagingCheck(_ enabled: Bool,
                                         expectedCertificateHash: String? = nil) -> DeviceSecurityConfiguration {
        var config = self
        config.antiRepackagingEnabled = enabled
        if let expectedCertificateHash { config.expectedCertificateHash = expectedCertificateHash }
        return config
    }
    
    public func withScreenshotDetection(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.screenshotDetectionEnabled = enabled
        return config
    }
    
    public func withDylibInjectionDetection(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.dylibInjectionDetectionEnabled = enabled
        return config
    }
    
    public func withDetectorTimeout(_ timeout: TimeInterval) -> DeviceSecurityConfiguration {
        var config = self
        config.detectorTimeout = timeout
        return config
    }
    
    public func withExpectedTeamID(_ teamID: String?) -> DeviceSecurityConfiguration {
        var config = self
        config.expectedTeamID = teamID
        return config
    }
    
    public func withExpectedFileHashes(_ hashes: [String: String]) -> DeviceSecurityConfiguration {
        var config = self
        config.expectedFileHashes = hashes
        return config
    }
    
    public func withThreatHistoryPersistence(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.threatHistoryPersistenceEnabled = enabled
        return config
    }
    
    public func withMDMDetection(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.mdmDetectionEnabled = enabled
        return config
    }
    
    public func withClipboardMonitoring(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.clipboardMonitoringEnabled = enabled
        return config
    }
    
    public func withExternalDisplayDetection(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.externalDisplayDetectionEnabled = enabled
        return config
    }
    
    public func withJailbreakForkCheck(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.jailbreakForkCheckEnabled = enabled
        return config
    }
    
    public func withFlagDetectorTimeouts(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.flagDetectorTimeouts = enabled
        return config
    }

    public func withSensitiveMethods(_ methods: [SensitiveMethod]) -> DeviceSecurityConfiguration {
        var config = self
        config.sensitiveMethods = methods
        return config
    }

    public func withDebuggerDenyAttach(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.debuggerDenyAttachEnabled = enabled
        return config
    }

    public func withAutomationDetection(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.automationDetectionEnabled = enabled
        return config
    }

    public func withRWXMemoryCheck(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.rwxMemoryCheckEnabled = enabled
        return config
    }

    public func withDecryptedAppCheck(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.decryptedAppCheckEnabled = enabled
        return config
    }

    public func withAllowedInstallSources(_ sources: Set<InstallSource>) -> DeviceSecurityConfiguration {
        var config = self
        config.allowedInstallSources = sources
        return config
    }

    public func withExpectedBundleID(_ bundleID: String?) -> DeviceSecurityConfiguration {
        var config = self
        config.expectedBundleID = bundleID
        return config
    }

    public func withInstallSourceCheck(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.installSourceCheckEnabled = enabled
        return config
    }

    public func withLockdownModeDetection(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.lockdownModeDetectionEnabled = enabled
        return config
    }

    public func withSecureEnclaveCheck(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.secureEnclaveCheckEnabled = enabled
        return config
    }

    public func withDeviceChangeDetection(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.deviceChangeDetectionEnabled = enabled
        return config
    }

    public func withClockRollbackDetection(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.clockRollbackDetectionEnabled = enabled
        return config
    }

    public func withIgnoredChecks(_ checks: Set<String>) -> DeviceSecurityConfiguration {
        var config = self
        config.ignoredChecks = checks
        return config
    }

    public func withDebugBuildEnforcement(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.enforceInDebugBuilds = enabled
        return config
    }
    
    public func withPrivacy(_ policy: PrivacyPolicy) -> DeviceSecurityConfiguration {
        var config = self
        config.privacy = policy
        return config
    }
    
    public func withKeyboardExtensionDetection(_ enabled: Bool) -> DeviceSecurityConfiguration {
        var config = self
        config.keyboardExtensionDetectionEnabled = enabled
        return config
    }
}
