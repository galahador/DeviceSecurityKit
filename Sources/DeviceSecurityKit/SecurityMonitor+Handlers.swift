//
//  SecurityMonitor+Handlers.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation

extension SecurityMonitor {

    // MARK: - Handlers
    @discardableResult
    public func onStatusChange(_ handler: @escaping (SecurityStatus) -> Void) -> Self {
        let replaced = state.withLock { s -> Bool in
            defer { s.onStatusChange = handler }
            return s.onStatusChange != nil
        }
        if replaced { Self.logReplacedHandler("onStatusChange") }
        return self
    }

    @discardableResult
    public func onThreatDetected(_ handler: @escaping (SecurityThreat) -> Void) -> Self {
        let replaced = state.withLock { s -> Bool in
            defer { s.onThreatDetected = handler }
            return s.onThreatDetected != nil
        }
        if replaced { Self.logReplacedHandler("onThreatDetected") }
        return self
    }

    @discardableResult
    public func onThreatEvent(_ handler: @escaping (ThreatEvent) -> Void) -> Self {
        let replaced = state.withLock { s -> Bool in
            defer { s.onThreatEvent = handler }
            return s.onThreatEvent != nil
        }
        if replaced { Self.logReplacedHandler("onThreatEvent") }
        return self
    }

    static func logReplacedHandler(_ name: String) {
        logger.warning("\(name) replaced an existing handler; use addEventSink to observe from more than one place")
    }

    // MARK: - Countermeasures

    @discardableResult
    public func addCountermeasure(_ countermeasure: Countermeasure) -> Self {
        state.withLock { $0.countermeasures.append(countermeasure) }
        return self
    }

    @discardableResult
    public func removeCountermeasure(_ countermeasure: Countermeasure) -> Self {
        state.withLock { $0.countermeasures.removeAll { $0 == countermeasure } }
        return self
    }

    public func removeAllCountermeasures() {
        state.withLock { $0.countermeasures.removeAll() }
    }

    // MARK: - Event Sinks

    @discardableResult
    public func addEventSink(_ sink: any SecurityEventSink) -> Self {
        state.withLock {
            $0.eventSinks = $0.eventSinks.filter { $0.value.sink != nil }
            $0.eventSinks[ObjectIdentifier(sink)] = WeakSink(sink: sink)
        }
        return self
    }

    @discardableResult
    public func removeEventSink(_ sink: any SecurityEventSink) -> Self {
        state.withLock { _ = $0.eventSinks.removeValue(forKey: ObjectIdentifier(sink)) }
        return self
    }

    public func removeAllEventSinks() {
        state.withLock { $0.eventSinks.removeAll() }
    }
}
