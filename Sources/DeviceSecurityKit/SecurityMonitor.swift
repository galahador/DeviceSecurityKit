//
//  SecurityMonitor.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 26/04/2026.
//

import Foundation

public final class SecurityMonitor: SecurityMonitorType, @unchecked Sendable {

    // MARK: - State

    struct WeakSink { weak var sink: (any SecurityEventSink)? }

    struct State {
        var configuration: DeviceSecurityConfiguration
        var isMonitoring = false
        var timer: DispatchSourceTimer?
        var status: SecurityStatus = .secure
        var previousThreats: Set<SecurityThreat> = []
        var lastCycleThreats: Set<SecurityThreat> = []
        var lastThreatCallbackTime: [SecurityThreat: Date] = [:]
        var threatCallbackThrottleInterval: TimeInterval = 300
        var confidencePolicy: ConfidencePolicy = .standard

        var onStatusChange: ((SecurityStatus) -> Void)?
        var onThreatDetected: ((SecurityThreat) -> Void)?
        var onThreatEvent: ((ThreatEvent) -> Void)?
        var screenRecordingProvider: ScreenRecordingProvider? = DefaultScreenRecordingProvider()
        var countermeasures: [Countermeasure] = []
        var eventSinks: [ObjectIdentifier: WeakSink] = [:]
        var threatEventContinuations: [UUID: AsyncStream<ThreatEvent>.Continuation] = [:]
        var statusContinuations: [UUID: AsyncStream<SecurityStatus>.Continuation] = [:]

        var threatHistory: [ThreatEvent] = []
        var threatHistoryMaxSize = 100
        var pendingPersist: DispatchWorkItem?
        var persistGeneration = 0
        var lastPersistDate = Date.distantPast

        var lastDetectorDiagnostics: [String: DetectorDiagnostic] = [:]
        var heldObservers: Set<String> = []

        var currentInterval: TimeInterval = 60.0
        var minInterval: TimeInterval = 5.0
        var maxInterval: TimeInterval = 300.0
        var baseInterval: TimeInterval = 60.0
        var consecutiveCleanCycles = 0

        init(configuration: DeviceSecurityConfiguration) {
            self.configuration = configuration
        }

        mutating func pruneExpiredHistory(now: Date = Date()) -> Bool {
            guard let retention = configuration.privacy.historyRetention else { return false }
            let before = threatHistory.count
            threatHistory.removeAll { now.timeIntervalSince($0.detectedAt) > max(retention, 0) }
            return threatHistory.count != before
        }

        mutating func enforcePrivacyOnHistory(now: Date = Date()) -> Bool {
            var changed = pruneExpiredHistory(now: now)
            let policy = configuration.privacy
            guard policy.evidence != .full else { return changed }
            let redacted = threatHistory.map { $0.applying(policy) }
            if redacted != threatHistory {
                threatHistory = redacted
                changed = true
            }
            return changed
        }

        mutating func trimHistory() {
            if threatHistory.count > threatHistoryMaxSize {
                threatHistory.removeFirst(threatHistory.count - threatHistoryMaxSize)
            }
        }
    }

    struct CycleOutcome {
        var statusChange: SecurityStatus?
        var historyEvents: [ThreatEvent] = []
        var callbackEvents: [ThreatEvent] = []
        var currentThreats: [SecurityThreat] = []
        var confirmedThreats: Set<SecurityThreat> = []
        var statusHandler: ((SecurityStatus) -> Void)?
        var threatHandler: ((SecurityThreat) -> Void)?
        var threatEventHandler: ((ThreatEvent) -> Void)?
        var countermeasures: [Countermeasure] = []
        var sinks: [any SecurityEventSink] = []
        var threatContinuations: [AsyncStream<ThreatEvent>.Continuation] = []
        var statusContinuations: [AsyncStream<SecurityStatus>.Continuation] = []
        var persist = false
        var sinkResult = SecurityResult()
    }

    let state: LockedState<State>
    internal let customDetectors: [any Detector]?
    let historyStore: ThreatHistoryStore
    let runningDetectors = LockedState<Set<String>>([])
    let timerQueue = DispatchQueue(label: "1f7b589570a7", qos: .userInitiated)

    // MARK: - Public Properties
    public var status: SecurityStatus {
        state.withLock { $0.status }
    }

    public var currentThreats: Set<SecurityThreat> {
        state.withLock { $0.previousThreats }
    }

    public var monitoringInterval: TimeInterval {
        get { state.withLock { $0.baseInterval } }
        set {
            let monitoring = state.withLock { s -> Bool in
                s.baseInterval = newValue
                s.currentInterval = newValue
                s.consecutiveCleanCycles = 0
                return s.isMonitoring
            }
            if monitoring {
                timerQueue.async { [weak self] in self?.scheduleNextCheck() }
            }
        }
    }

    public var minMonitoringInterval: TimeInterval {
        get { state.withLock { $0.minInterval } }
        set { state.withLock { $0.minInterval = max(newValue, 1.0) } }
    }

    public var maxMonitoringInterval: TimeInterval {
        get { state.withLock { $0.maxInterval } }
        set { state.withLock { $0.maxInterval = newValue } }
    }

    public var currentMonitoringInterval: TimeInterval {
        state.withLock { $0.currentInterval }
    }

    public var threatCallbackThrottleInterval: TimeInterval {
        get { state.withLock { $0.threatCallbackThrottleInterval } }
        set { state.withLock { $0.threatCallbackThrottleInterval = newValue } }
    }

    public var confidencePolicy: ConfidencePolicy {
        get { state.withLock { $0.confidencePolicy } }
        set { state.withLock { $0.confidencePolicy = newValue } }
    }

    public var screenRecordingProvider: ScreenRecordingProvider? {
        get { state.withLock { $0.screenRecordingProvider } }
        set { state.withLock { $0.screenRecordingProvider = newValue } }
    }

    public var threatHistory: [ThreatEvent] {
        state.withLock { s in
            guard let retention = s.configuration.privacy.historyRetention else { return s.threatHistory }
            let now = Date()
            return s.threatHistory.filter { now.timeIntervalSince($0.detectedAt) <= max(retention, 0) }
        }
    }

    public var threatHistoryMaxSize: Int {
        get { state.withLock { $0.threatHistoryMaxSize } }
        set {
            state.withLock {
                $0.threatHistoryMaxSize = max(newValue, 0)
                $0.trimHistory()
            }
        }
    }

    public var lastDetectorDiagnostics: [String: DetectorDiagnostic] {
        state.withLock { $0.lastDetectorDiagnostics }
    }

    public func clearThreatHistory() {
        let (persistenceEnabled, pending) = state.withLock { s -> (Bool, DispatchWorkItem?) in
            s.threatHistory.removeAll()
            s.persistGeneration += 1
            let pending = s.pendingPersist
            s.pendingPersist = nil
            return (s.configuration.threatHistoryPersistenceEnabled, pending)
        }
        pending?.cancel()
        if persistenceEnabled {
            Self.persistenceQueue.async { [historyStore] in
                historyStore.clear()
            }
        }
    }

    static let persistMinInterval: TimeInterval = 2

    func schedulePersist() {
        let (item, delay) = state.withLock { s -> (DispatchWorkItem, TimeInterval) in
            s.pendingPersist?.cancel()
            s.persistGeneration += 1
            let generation = s.persistGeneration
            let item = DispatchWorkItem { [weak self] in
                guard let self else { return }
                let history = self.state.withLock { s -> [ThreatEvent]? in
                    guard s.persistGeneration == generation else { return nil }
                    s.pendingPersist = nil
                    s.lastPersistDate = Date()
                    return s.threatHistory
                }
                guard let history else { return }
                self.historyStore.save(history)
            }
            s.pendingPersist = item
            return (item, max(0, Self.persistMinInterval - Date().timeIntervalSince(s.lastPersistDate)))
        }
        Self.persistenceQueue.asyncAfter(deadline: .now() + delay, execute: item)
    }

    // MARK: - Initialization

    public init(configuration: DeviceSecurityConfiguration = .default,
                detectors: [any Detector]? = nil,
                storageNamespace: String? = nil) {
        customDetectors = detectors
        historyStore = ThreatHistoryStore(namespace: storageNamespace)
        var initial = State(configuration: configuration)
        DSKIntegrityChecker.captureBaseline()
        if configuration.threatHistoryPersistenceEnabled {
            initial.threatHistory = historyStore.load()
            initial.trimHistory()
        }
        let pruned = initial.enforcePrivacyOnHistory()
        state = LockedState(initial)
        if configuration.attestationPersistenceEnabled { AttestationDetector.persistenceEnabled = true }
        if pruned && configuration.threatHistoryPersistenceEnabled { schedulePersist() }
    }

    deinit {
        let pending = state.withLock { s -> DispatchWorkItem? in
            s.persistGeneration += 1
            let pending = s.pendingPersist
            s.pendingPersist = nil
            return pending
        }
        pending?.cancel()
        stopMonitoring()
    }

    // MARK: - Configuration

    public func configure(_ configuration: DeviceSecurityConfiguration) {
        let (shouldLoadPersisted, monitoring) = state.withLock { s -> (Bool, Bool) in
            let previous = s.configuration
            s.configuration = configuration
            let load = configuration.threatHistoryPersistenceEnabled && !previous.threatHistoryPersistenceEnabled && s.threatHistory.isEmpty
            return (load, s.isMonitoring)
        }
        checkLock.lock()
        _cacheEpoch += 1
        _lastCheckResult = nil
        _lastCheckTime = nil
        checkLock.unlock()
        if shouldLoadPersisted {
            let persisted = historyStore.load()
            if !persisted.isEmpty {
                state.withLock {
                    $0.threatHistory = persisted
                    $0.trimHistory()
                }
            }
        }
        let pruned = state.withLock { $0.enforcePrivacyOnHistory() }
        if pruned && configuration.threatHistoryPersistenceEnabled { schedulePersist() }
        AttestationDetector.persistenceEnabled = configuration.attestationPersistenceEnabled

        if monitoring {
            syncObservers(to: configuration)
            timerQueue.async { [weak self] in
                guard let self else { return }
                self.runChecks()
                self.scheduleNextCheck()
            }
        }
    }

    public func currentConfiguration() -> DeviceSecurityConfiguration {
        state.withLock { $0.configuration }
    }

    // MARK: - Check Coalescing

    let checkLock = NSLock()
    var _inFlightCheckGroup: DispatchGroup?
    var _lastCheckResult: SecurityResult?
    var _lastCheckTime: Date?
    var _checkCoalescingWindow: TimeInterval = 0.5
    var _cacheEpoch = 0

    public var checkCoalescingWindow: TimeInterval {
        get { checkLock.lock(); defer { checkLock.unlock() }; return _checkCoalescingWindow }
        set { checkLock.lock(); _checkCoalescingWindow = max(newValue, 0); checkLock.unlock() }
    }

    // MARK: - Check Methods

    @discardableResult
    public func performCheck() -> SecurityResult {
        executeCheckCycle()
    }

    public var isSecure: Bool {
        return performCheck().isSecure
    }

    @discardableResult
    func executeCheckCycle() -> SecurityResult {
        while true {
            checkLock.lock()
            if let cached = _lastCheckResult, let time = _lastCheckTime,
               Date().timeIntervalSince(time) < _checkCoalescingWindow {
                checkLock.unlock()
                return cached
            }
            var ownGroup: DispatchGroup?
            let epoch = _cacheEpoch
            if let inFlight = _inFlightCheckGroup {
                if Thread.isMainThread, let cached = _lastCheckResult {
                    checkLock.unlock()
                    return cached
                }
                checkLock.unlock()
                inFlight.wait()
                checkLock.lock()
                let result = _lastCheckResult
                checkLock.unlock()
                if let result { return result }
                continue
            } else {
                let group = DispatchGroup()
                group.enter()
                _inFlightCheckGroup = group
                ownGroup = group
                checkLock.unlock()
            }

            let (result, diagnostics) = gatherThreats()
            let timedOut = diagnostics.filter { $0.value.timedOut }.keys.sorted()
            let outcome = state.withLock { applyResult(result, diagnostics: diagnostics, to: &$0) }
            fire(outcome, timedOut: timedOut)

            checkLock.lock()
            if epoch == _cacheEpoch {
                _lastCheckResult = result
                _lastCheckTime = Date()
            }
            if ownGroup != nil { _inFlightCheckGroup = nil }
            checkLock.unlock()

            ownGroup?.leave()
            return result
        }
    }

    // MARK: - Async

    public func performCheckAsync() async -> SecurityResult {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self else {
                    continuation.resume(returning: SecurityResult(threats: [], evidence: [:]))
                    return
                }
                let result = self.performCheck()
                continuation.resume(returning: result)
            }
        }
    }

    public func isSecureAsync() async -> Bool {
        await performCheckAsync().isSecure
    }

    // MARK: - AsyncStream
    public var threatEvents: AsyncStream<ThreatEvent> {
        let id = UUID()
        return AsyncStream { continuation in
            self.state.withLock { $0.threatEventContinuations[id] = continuation }
            continuation.onTermination = { [weak self] _ in
                self?.state.withLock { _ = $0.threatEventContinuations.removeValue(forKey: id) }
            }
        }
    }

    public var statusUpdates: AsyncStream<SecurityStatus> {
        let id = UUID()
        return AsyncStream { continuation in
            self.state.withLock { $0.statusContinuations[id] = continuation }
            continuation.onTermination = { [weak self] _ in
                self?.state.withLock { _ = $0.statusContinuations.removeValue(forKey: id) }
            }
        }
    }

    // MARK: - Monitoring

    public func startMonitoring() {
        let started = state.withLock { s -> DeviceSecurityConfiguration? in
            if s.isMonitoring { return nil }
            s.isMonitoring = true
            return s.configuration
        }
        guard let cfg = started else { return }

        if cfg.debuggerCheckEnabled && cfg.debuggerDenyAttachEnabled {
            DSKU03.applyDenyAttach()
        }

        if BuildConfiguration.isDebug && !cfg.enforceInDebugBuilds && (cfg.debuggerCheckEnabled || cfg.emulatorCheckEnabled) {
            Self.logger.warning("Debugger and emulator checks are skipped in Debug builds; set enforceInDebugBuilds to run them")
        }

#if !targetEnvironment(simulator)
        if cfg.jailbreakCheckEnabled,
           let warning = DSKU01.missingQueriedSchemesWarning(declared: Bundle.main.object(forInfoDictionaryKey: "LSApplicationQueriesSchemes") as? [String]) {
            Self.logger.warning(warning)
        }
#endif

        syncObservers(to: cfg)

        timerQueue.async { [weak self] in
            guard let self else { return }
            self.runChecks()
            self.scheduleNextCheck()
        }
    }

    public func stopMonitoring() {
        let timer = state.withLock { s -> DispatchSourceTimer? in
            s.isMonitoring = false
            s.currentInterval = s.baseInterval
            s.consecutiveCleanCycles = 0
            s.lastCycleThreats = []
            let timer = s.timer
            s.timer = nil
            return timer
        }
        timer?.cancel()
        syncObservers(to: nil)
    }

}
