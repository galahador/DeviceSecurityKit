//
//  DSK.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 26/04/2026.
//

import Foundation

public final class DSK: DSKClient, @unchecked Sendable {
    
    // MARK: - Singleton
    
    public static let shared = DSK()
    
    // MARK: - Private
    
    private let monitor: SecurityMonitor
    internal let launchState = LockedState(LaunchState())
    
    public init(monitor: SecurityMonitor = SecurityMonitor()) {
        self.monitor = monitor
    }
    
    // MARK: - Configuration
    
    public func currentConfiguration() -> DeviceSecurityConfiguration {
        monitor.currentConfiguration()
    }
    
    @discardableResult
    public func configure(_ configuration: DeviceSecurityConfiguration = .default) -> Self {
        monitor.configure(configuration)
        return self
    }
    
    @discardableResult
    func monitoringInterval(_ interval: TimeInterval) -> Self {
        monitor.monitoringInterval = interval
        return self
    }
    
    @discardableResult
    func minMonitoringInterval(_ interval: TimeInterval) -> Self {
        monitor.minMonitoringInterval = interval
        return self
    }
    
    @discardableResult
    func maxMonitoringInterval(_ interval: TimeInterval) -> Self {
        monitor.maxMonitoringInterval = interval
        return self
    }
    
    public var currentMonitoringInterval: TimeInterval {
        monitor.currentMonitoringInterval
    }
    
    @discardableResult
    func screenRecordingProvider(_ provider: ScreenRecordingProvider) -> Self {
        monitor.screenRecordingProvider = provider
        return self
    }
    
    // MARK: - Handlers
    
    @discardableResult
    func onStatusChange(_ handler: @escaping (SecurityStatus) -> Void) -> Self {
        monitor.onStatusChange(handler)
        return self
    }
    
    @discardableResult
    func onThreatDetected(_ handler: @escaping (SecurityThreat) -> Void) -> Self {
        monitor.onThreatDetected(handler)
        return self
    }
    
    @discardableResult
    func onThreatEvent(_ handler: @escaping (ThreatEvent) -> Void) -> Self {
        monitor.onThreatEvent(handler)
        return self
    }
    
    @discardableResult
    func threatCallbackThrottleInterval(_ interval: TimeInterval) -> Self {
        monitor.threatCallbackThrottleInterval = interval
        return self
    }
    
    @discardableResult
    func checkCoalescingWindow(_ window: TimeInterval) -> Self {
        monitor.checkCoalescingWindow = window
        return self
    }
    
    // MARK: - Countermeasures
    @discardableResult
    func countermeasure(
        for threat: SecurityThreat,
        throttled: Bool = true,
        action: @escaping @Sendable (SecurityThreat) -> Void
    ) -> Self {
        monitor.addCountermeasure(Countermeasure(trigger: .threat(threat), throttled: throttled, action: action))
        return self
    }
    
    @discardableResult
    func countermeasure(
        forMinimumSeverity severity: ThreatSeverity,
        throttled: Bool = true,
        action: @escaping @Sendable (SecurityThreat) -> Void
    ) -> Self {
        monitor.addCountermeasure(Countermeasure(trigger: .minimumSeverity(severity), throttled: throttled, action: action))
        return self
    }
    
    @discardableResult
    func countermeasure(
        throttled: Bool = true,
        action: @escaping @Sendable (SecurityThreat) -> Void
    ) -> Self {
        monitor.addCountermeasure(Countermeasure(trigger: .anyThreat, throttled: throttled, action: action))
        return self
    }
    
    @discardableResult
    func addCountermeasure(_ countermeasure: Countermeasure) -> Self {
        monitor.addCountermeasure(countermeasure)
        return self
    }
    
    @discardableResult
    public func removeCountermeasure(_ countermeasure: Countermeasure) -> Self {
        monitor.removeCountermeasure(countermeasure)
        return self
    }
    
    public func removeAllCountermeasures() {
        monitor.removeAllCountermeasures()
    }
    
    // MARK: - Event Sinks
    
    @discardableResult
    func addEventSink(_ sink: any SecurityEventSink) -> Self {
        monitor.addEventSink(sink)
        return self
    }
    
    @discardableResult
    public func removeEventSink(_ sink: any SecurityEventSink) -> Self {
        monitor.removeEventSink(sink)
        releaseSink(sink)
        return self
    }
    
    public func removeAllEventSinks() {
        monitor.removeAllEventSinks()
        releaseSink(nil)
    }
    
    // MARK: - Lifecycle
    public func start() {
        monitor.startMonitoring()
    }
    
    public func stop() {
        monitor.stopMonitoring()
    }
    
    // MARK: - Accessors
    
    public var status: SecurityStatus {
        return monitor.status
    }
    
    public var currentThreats: Set<SecurityThreat> {
        return monitor.currentThreats
    }
    
    public func validationReport() -> ValidationReport {
        monitor.validationReport()
    }

    @discardableResult
    public func performCheck() -> SecurityResult {
        return monitor.performCheck()
    }
    
    public var isSecure: Bool {
        return monitor.isSecure
    }
    
    public var threatHistory: [ThreatEvent] {
        return monitor.threatHistory
    }
    
    @discardableResult
    func threatHistoryMaxSize(_ size: Int) -> Self {
        monitor.threatHistoryMaxSize = size
        return self
    }
    
    public func clearThreatHistory() {
        monitor.clearThreatHistory()
    }
    
    public var lastDetectorDiagnostics: [String: DetectorDiagnostic] {
        monitor.lastDetectorDiagnostics
    }
    
    // MARK: - Async
    
    public func performCheckAsync() async -> SecurityResult {
        await monitor.performCheckAsync()
    }
    
    public func isSecureAsync() async -> Bool {
        await monitor.isSecureAsync()
    }
    
    public func attest(challengeHash: Data) async throws -> Data {
        try await AttestationDetector.attest(challengeHash: challengeHash)
    }
    
    public func attestKey(challengeHash: Data) async throws -> AttestationResult {
        try await AttestationDetector.attestKey(challengeHash: challengeHash)
    }
    
    public func generateAssertion(clientDataHash: Data) async throws -> AssertionResult {
        try await AttestationDetector.generateAssertion(clientDataHash: clientDataHash)
    }
    
    // MARK: - Device Identity
    
    public func deviceIdentity() throws -> DeviceIdentityBinding {
        try DeviceIdentity.shared.binding()
    }
    
    public func signedBoundReport(nonce: String = UUID().uuidString) throws -> SignedSecurityReport {
        try DeviceIdentity.shared.sign(performCheck(), nonce: nonce, privacy: currentConfiguration().privacy)
    }
    
    public func attestDevice(serverNonce: Data) async throws -> BoundAttestation {
        try await DeviceIdentity.shared.attest(serverNonce: serverNonce)
    }
    
    // MARK: - AsyncStream
    public var threatEvents: AsyncStream<ThreatEvent> {
        monitor.threatEvents
    }
    
    public var statusUpdates: AsyncStream<SecurityStatus> {
        monitor.statusUpdates
    }
}
