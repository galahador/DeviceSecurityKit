//
//  DSKClient.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 26/04/2026.
//

import Foundation

public protocol DSKClient: AnyObject {

    // MARK: - Configuration
    func currentConfiguration() -> DeviceSecurityConfiguration
    @discardableResult func configure(_ configuration: DeviceSecurityConfiguration) -> Self
    var currentMonitoringInterval: TimeInterval { get }

    // MARK: - Event Sinks
    @discardableResult func removeEventSink(_ sink: any SecurityEventSink) -> Self
    func removeAllEventSinks()

    // MARK: - Countermeasures
    @discardableResult func removeCountermeasure(_ countermeasure: Countermeasure) -> Self
    func removeAllCountermeasures()

    // MARK: - Lifecycle
    func start()
    func stop()

    // MARK: - Accessors
    var status: SecurityStatus { get }
    var currentThreats: Set<SecurityThreat> { get }
    @discardableResult func performCheck() -> SecurityResult
    var isSecure: Bool { get }
    var threatHistory: [ThreatEvent] { get }
    func clearThreatHistory()
    var lastDetectorDiagnostics: [String: DetectorDiagnostic] { get }

    @available(iOS 15.0, *)
    var threatEvents: AsyncStream<ThreatEvent> { get }

    @available(iOS 15.0, *)
    var statusUpdates: AsyncStream<SecurityStatus> { get }
}
