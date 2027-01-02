//
//  DSK+Launch.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 29/12/2026.
//

import Foundation
import CryptoKit

// MARK: - Setup

public struct DSKSetup {

    public struct SignatureUpdates {
        public var publicKey: Curve25519.Signing.PublicKey
        public var manifestURL: URL
        public var urlSession: URLSession

        public init(publicKey: Curve25519.Signing.PublicKey, manifestURL: URL, urlSession: URLSession = .shared) {
            self.publicKey = publicKey
            self.manifestURL = manifestURL
            self.urlSession = urlSession
        }
    }

    public var configuration: DeviceSecurityConfiguration = .default
    public var monitoringInterval: TimeInterval?
    public var minMonitoringInterval: TimeInterval?
    public var maxMonitoringInterval: TimeInterval?
    public var threatCallbackThrottleInterval: TimeInterval?
    public var checkCoalescingWindow: TimeInterval?
    public var threatHistoryMaxSize: Int?
    public var screenRecordingProvider: ScreenRecordingProvider?
    public var privacy: PrivacyPolicy?
    public var logger: SecurityLoggerConfiguration?
    public var screenshotDetectionWindow: TimeInterval?
    public var clipboardDetectionWindow: TimeInterval?
    public var keyboardDetectionWindow: TimeInterval?
    public var riskContext: RiskContext = .standard
    public var onStatusChange: ((SecurityStatus) -> Void)?
    public var onThreatDetected: ((SecurityThreat) -> Void)?
    public var onThreatEvent: ((ThreatEvent) -> Void)?
    public var countermeasures: [Countermeasure] = []
    public var eventSinks: [any SecurityEventSink] = []
    public var signatureUpdates: SignatureUpdates?
    public var backgroundTaskIdentifier: String?
    public var prepareDeviceIdentity = false
    public var autoStart = true

    public init() {}

    public mutating func countermeasure(
        for threat: SecurityThreat,
        throttled: Bool = true,
        action: @escaping @Sendable (SecurityThreat) -> Void
    ) {
        countermeasures.append(Countermeasure(trigger: .threat(threat), throttled: throttled, action: action))
    }

    public mutating func countermeasure(
        forMinimumSeverity severity: ThreatSeverity,
        throttled: Bool = true,
        action: @escaping @Sendable (SecurityThreat) -> Void
    ) {
        countermeasures.append(Countermeasure(trigger: .minimumSeverity(severity), throttled: throttled, action: action))
    }

    public mutating func countermeasure(
        throttled: Bool = true,
        action: @escaping @Sendable (SecurityThreat) -> Void
    ) {
        countermeasures.append(Countermeasure(trigger: .anyThreat, throttled: throttled, action: action))
    }
}

// MARK: - Launch

struct LaunchState {
    var hasLaunched = false
    var riskContext: RiskContext = .standard
    var retainedSinks: [ObjectIdentifier: any SecurityEventSink] = [:]
}

extension DSK {

    private static let launchLogger = SecurityLogger.security(subsystem: "DSK+Launch")

    @discardableResult
    public func launch(_ build: (inout DSKSetup) -> Void) -> Self {
        var setup = DSKSetup()
        build(&setup)
        return launch(setup)
    }

    @discardableResult
    public func launch(_ setup: DSKSetup) -> Self {
        let first = launchState.withLock { s -> Bool in
            if s.hasLaunched { return false }
            s.hasLaunched = true
            return true
        }
        guard first else {
            Self.launchLogger.warning("launch ignored: DSK is already launched; use configure(_:) for later changes")
            return self
        }
        return apply(setup)
    }

    // MARK: - Risk

    @discardableResult
    public func riskContext(_ context: RiskContext) -> Self {
        launchState.withLock { $0.riskContext = context }
        monitor.confidencePolicy = context.confidencePolicy
        return self
    }

    public var currentRiskContext: RiskContext {
        launchState.withLock { $0.riskContext }
    }

    public func decision(policy: DecisionPolicy = .standard) -> SecurityDecision {
        performCheck().decision(policy: policy, context: currentRiskContext)
    }

    public func integrityAnchors() -> IntegrityAnchors {
        IntegrityAnchors.current()
    }

    public func riskAssessment(for result: SecurityResult? = nil) -> RiskAssessment {
        (result ?? performCheck()).assessRisk(context: currentRiskContext)
    }

    public func threatConfidences(for result: SecurityResult? = nil) -> [ThreatConfidence] {
        (result ?? performCheck()).confidences(policy: currentRiskContext.confidencePolicy)
    }

    // MARK: - Internal

    internal func retainSinks(_ sinks: [any SecurityEventSink]) {
        launchState.withLock { s in
            for sink in sinks { s.retainedSinks[ObjectIdentifier(sink)] = sink }
        }
    }

    internal func releaseSink(_ sink: (any SecurityEventSink)?) {
        launchState.withLock { s in
            if let sink { s.retainedSinks.removeValue(forKey: ObjectIdentifier(sink)) } else { s.retainedSinks.removeAll() }
        }
    }

    @discardableResult
    internal func apply(_ setup: DSKSetup) -> Self {
        if let logger = setup.logger { SecurityLoggerManager.shared.configure(logger) }
        if let window = setup.screenshotDetectionWindow { ScreenshotDetector.detectionWindowSeconds = window }
        if let window = setup.clipboardDetectionWindow { ClipboardMonitor.detectionWindowSeconds = window }
        if let window = setup.keyboardDetectionWindow { KeyboardExtensionMonitor.detectionWindowSeconds = window }

        var configuration = setup.configuration
        if let privacy = setup.privacy { configuration.privacy = privacy }
        configure(configuration)
        riskContext(setup.riskContext)

        if let value = setup.monitoringInterval { monitor.monitoringInterval = value }
        if let value = setup.minMonitoringInterval { monitor.minMonitoringInterval = value }
        if let value = setup.maxMonitoringInterval { monitor.maxMonitoringInterval = value }
        if let value = setup.threatCallbackThrottleInterval { monitor.threatCallbackThrottleInterval = value }
        if let value = setup.checkCoalescingWindow { monitor.checkCoalescingWindow = value }
        if let value = setup.threatHistoryMaxSize { monitor.threatHistoryMaxSize = value }
        if let provider = setup.screenRecordingProvider { monitor.screenRecordingProvider = provider }

        if let handler = setup.onStatusChange { monitor.onStatusChange(handler) }
        if let handler = setup.onThreatDetected { monitor.onThreatDetected(handler) }
        if let handler = setup.onThreatEvent { monitor.onThreatEvent(handler) }
        setup.countermeasures.forEach { monitor.addCountermeasure($0) }
        retainSinks(setup.eventSinks)
        setup.eventSinks.forEach { monitor.addEventSink($0) }

        if let updates = setup.signatureUpdates { startSignatureUpdates(updates) }
        if let identifier = setup.backgroundTaskIdentifier { startBackgroundChecks(identifier) }
        if setup.prepareDeviceIdentity { prepareDeviceIdentity() }
        if setup.autoStart { start() }
        return self
    }

    private func startBackgroundChecks(_ identifier: String) {
        let permitted = Bundle.main.object(forInfoDictionaryKey: "BGTaskSchedulerPermittedIdentifiers") as? [String] ?? []
        guard permitted.contains(identifier) else {
            Self.launchLogger.warning("Background task '\(identifier)' skipped: add it to BGTaskSchedulerPermittedIdentifiers in Info.plist")
            return
        }
        registerBackgroundTask(identifier: identifier)
        scheduleBackgroundCheck(identifier: identifier)
    }

    private func startSignatureUpdates(_ updates: DSKSetup.SignatureUpdates) {
        SignatureUpdateManager.shared.configure(publicKey: updates.publicKey)
        Task.detached(priority: .utility) {
            do {
                try await SignatureUpdateManager.shared.update(from: updates.manifestURL, urlSession: updates.urlSession)
            } catch {
                Self.launchLogger.warning("Signature update failed: \(SecurityLogger.redact(String(describing: error)))")
            }
        }
    }

    private func prepareDeviceIdentity() {
        Task.detached(priority: .utility) {
            do {
                _ = try DeviceIdentity.shared.binding()
            } catch {
                Self.launchLogger.warning("Device identity unavailable: \(SecurityLogger.redact(String(describing: error)))")
            }
        }
    }
}
