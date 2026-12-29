//
//  SecurityMonitor+Pipeline.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation

extension SecurityMonitor {

    func runChecks() {
        let result = executeCheckCycle()

        let threats = Set(result.threats)
        let (interval, cycles) = state.withLock { s -> (TimeInterval, Int) in
            let hasNewThreat = !threats.subtracting(s.lastCycleThreats).isEmpty
            let hasSevereThreat = threats.contains { $0.severity >= .high }
            s.lastCycleThreats = threats
            if hasNewThreat || hasSevereThreat {
                s.consecutiveCleanCycles = 0
                s.currentInterval = s.minInterval
            } else {
                s.consecutiveCleanCycles += 1
                let backoff = s.baseInterval * pow(2.0, Double(min(s.consecutiveCleanCycles - 1, 10)))
                s.currentInterval = min(max(backoff, s.minInterval), s.maxInterval)
            }
            return (s.currentInterval, s.consecutiveCleanCycles)
        }
        Self.logger.debug("Adaptive interval: \(interval)s (cleanCycles: \(cycles), threats: \(!threats.isEmpty))")
    }

    func scheduleNextCheck() {
        state.withLock { s in
            guard s.isMonitoring else { return }
            let timer = DispatchSource.makeTimerSource(queue: timerQueue)
            timer.schedule(deadline: .now() + s.currentInterval)
            timer.setEventHandler { [weak self] in
                guard let self else { return }
                self.runChecks()
                self.scheduleNextCheck()
            }
            s.timer?.cancel()
            s.timer = timer
            timer.resume()
        }
    }

    static let logger = SecurityLogger.security(subsystem: "SecurityMonitor")
    
    static let detectorQueue = DispatchQueue(
        label: "com.devicesecuritykit.monitor.detectors",
        qos: .userInitiated,
        attributes: .concurrent
    )
    
    static let persistenceQueue = DispatchQueue(
        label: "com.devicesecuritykit.monitor.persistence",
        qos: .utility
    )
    
    func runDetector<T>(name: String,
                                timeout: TimeInterval,
                                diagnostics: inout [String: DetectorDiagnostic],
                                _ body: @escaping () -> T) -> T? {
        let start = Date()
        if Thread.isMainThread {
            let value = body()
            diagnostics[name] = DetectorDiagnostic(duration: Date().timeIntervalSince(start), timedOut: false)
            return value
        }
        let alreadyRunning = runningDetectors.withLock { !$0.insert(name).inserted }
        if alreadyRunning {
            diagnostics[name] = DetectorDiagnostic(duration: 0, timedOut: true)
            Self.logger.warning("Detector \(name) skipped, previous run still in progress")
            return nil
        }
        var result: T?
        let group = DispatchGroup()
        group.enter()
        Self.detectorQueue.async { [runningDetectors] in
            result = body()
            runningDetectors.withLock { _ = $0.remove(name) }
            group.leave()
        }
        let status = group.wait(timeout: .now() + timeout)
        let duration = Date().timeIntervalSince(start)
        let timedOut = status == .timedOut
        diagnostics[name] = DetectorDiagnostic(duration: duration, timedOut: timedOut)
        if timedOut {
            Self.logger.warning("Detector \(name) timed out after \(timeout)s")
            return nil
        }
        return result
    }
    
    

    static func checkID(_ evidence: String) -> String {
        evidence.prefix { $0 != "(" }.description
    }

    func gatherThreats() -> (SecurityResult, [String: DetectorDiagnostic]) {
        let (cfg, provider) = state.withLock { ($0.configuration, $0.screenRecordingProvider) }
        let timeout = cfg.detectorTimeout
        var threats: [SecurityThreat] = []
        var evidence: [SecurityThreat: [String]] = [:]
        var diagnostics: [String: DetectorDiagnostic] = [:]

        for entry in detectorEntries(cfg, provider) where entry.enabled {
            let name = entry.threat.rawValue
            let outcome = runDetector(name: name, timeout: timeout, diagnostics: &diagnostics, entry.run) ?? nil
            if outcome == nil, cfg.flagDetectorTimeouts, !cfg.ignoredChecks.contains("detectorTimedOut"), diagnostics[name]?.timedOut == true {
                threats.append(entry.threat)
                evidence[entry.threat] = ["detectorTimedOut"]
                continue
            }
            if let raw = outcome {
                let found = cfg.ignoredChecks.isEmpty ? raw : raw.filter { !cfg.ignoredChecks.contains(Self.checkID($0)) }
                guard !found.isEmpty else { continue }
                threats.append(entry.threat)
                evidence[entry.threat] = found
            }
        }

        return (SecurityResult(threats: threats, evidence: evidence), diagnostics)
    }

    func applyResult(_ result: SecurityResult, diagnostics: [String: DetectorDiagnostic], to s: inout State) -> CycleOutcome {
        s.lastDetectorDiagnostics = diagnostics

        var outcome = CycleOutcome()
        let newStatus = mapToStatus(result)
        if newStatus != s.status {
            s.status = newStatus
            outcome.statusChange = newStatus
        }

        let currentThreats = Set(result.threats)
        let newThreats = result.threats.filter { !s.previousThreats.contains($0) }
        let stalled = s.previousThreats.filter { diagnostics[$0.rawValue]?.timedOut == true }
        s.previousThreats = currentThreats.union(stalled)

        let now = Date()
        let privacy = s.configuration.privacy
        outcome.sinkResult = result.applying(privacy)
        outcome.historyEvents = newThreats.map { threat in
            ThreatEvent(threat: threat, severity: threat.severity, detectedAt: now, evidence: privacy.apply(to: result.evidence[threat] ?? []))
        }
        outcome.callbackEvents = outcome.historyEvents.filter { event in
            guard let last = s.lastThreatCallbackTime[event.threat] else { return true }
            return now.timeIntervalSince(last) >= s.threatCallbackThrottleInterval
        }
        for event in outcome.callbackEvents {
            s.lastThreatCallbackTime[event.threat] = now
        }
        outcome.currentThreats = Array(currentThreats)
        outcome.confirmedThreats = Set(result.confirmedThreats())

        let pruned = s.pruneExpiredHistory(now: now)
        if pruned || !outcome.historyEvents.isEmpty {
            outcome.persist = s.configuration.threatHistoryPersistenceEnabled
        }
        if !outcome.historyEvents.isEmpty {
            s.threatHistory.append(contentsOf: outcome.historyEvents)
            s.trimHistory()
            outcome.threatContinuations = Array(s.threatEventContinuations.values)
        }
        if outcome.statusChange != nil {
            outcome.statusContinuations = Array(s.statusContinuations.values)
        }

        outcome.statusHandler = s.onStatusChange
        outcome.threatHandler = s.onThreatDetected
        outcome.threatEventHandler = s.onThreatEvent
        outcome.countermeasures = s.countermeasures
        outcome.sinks = s.eventSinks.values.compactMap { $0.sink }
        return outcome
    }

    func fire(_ outcome: CycleOutcome, timedOut: [String]) {
        for event in outcome.historyEvents {
            for continuation in outcome.threatContinuations { continuation.yield(event) }
        }
        if let status = outcome.statusChange {
            for continuation in outcome.statusContinuations { continuation.yield(status) }
        }
        if outcome.persist {
            schedulePersist()
        }

        let callbackThreats = outcome.callbackEvents.map(\.threat)
        let hasHandlerWork = outcome.statusChange != nil || !callbackThreats.isEmpty || !outcome.countermeasures.isEmpty
        guard hasHandlerWork || !outcome.sinks.isEmpty else { return }

        DispatchQueue.main.async {
            for cm in outcome.countermeasures {
                let targets = cm.throttled ? callbackThreats : outcome.currentThreats
                for threat in targets where cm.matches(threat, confirmed: outcome.confirmedThreats) {
                    cm.action(threat)
                }
            }
            if let status = outcome.statusChange {
                outcome.statusHandler?(status)
            }
            for event in outcome.callbackEvents {
                outcome.threatHandler?(event.threat)
                outcome.threatEventHandler?(event)
            }

            let sinks = outcome.sinks
            if let status = outcome.statusChange {
                for sink in sinks { sink.statusChanged(to: status) }
            }
            for event in outcome.historyEvents {
                for sink in sinks { sink.threatDetected(event) }
            }
            for detector in timedOut {
                for sink in sinks { sink.detectorTimedOut(detector) }
            }
            for sink in sinks { sink.checkCompleted(outcome.sinkResult) }
        }
    }

    func mapToStatus(_ result: SecurityResult) -> SecurityStatus {
        if result.isSecure { return .secure }
        
        if result.isJailbroken              { return .jailbroken }
        if result.isReverseEngineered       { return .reverseEngineered }
        if result.isAppIntegrityCompromised { return .appIntegrityCompromised }
        if result.isFunctionHooked          { return .hooked }
        if result.isMethodSwizzled          { return .methodSwizzled }
        if result.isFridaDetected           { return .fridaDetected }
        if result.isAttestationFailed       { return .attestationFailed }
        if result.isDSKTampered             { return .dskTampered }
        if result.isDylibInjected           { return .dylibInjection }
        if result.isRepackaged              { return .repackaged }
        if result.isPinningBypassed         { return .pinningBypassed }
        // High
        if result.isDebuggerAttached        { return .debuggerAttached }
        if result.isScreenRecorded          { return .screenRecording }
        // Medium
        if result.isEmulator                { return .emulator }
        if result.isAutomationDetected      { return .automationDetected }
        if result.isSecureEnclaveMissing    { return .missingSecureEnclave }
        if result.isVPNDetected              { return .vpnDetected }
        if result.isProxyDetected            { return .proxyDetected }
        if result.isScreenshotTaken         { return .screenshotTaken }
        if result.isClipboardExfiltration   { return .clipboardExfiltration }
        if result.isExternalDisplayConnected { return .externalDisplayConnected }
        if result.isThirdPartyKeyboardActive { return .thirdPartyKeyboardActive }
        // Low
        if result.isMDMDetected             { return .mdmDetected }
        if result.isUntrustedInstall        { return .untrustedInstall }
        if result.isClockRolledBack         { return .clockRollback }
        if result.isLockdownMode            { return .lockdownMode }
        if result.isDeviceChanged           { return .deviceChanged }
        
        return .compromised
    }
}
