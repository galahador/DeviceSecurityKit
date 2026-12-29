//
//  SecurityMonitor.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 26/04/2026.
//

import Foundation

public final class SecurityMonitor: SecurityMonitorType, @unchecked Sendable {

    // MARK: - State

    private struct WeakSink { weak var sink: (any SecurityEventSink)? }

    private struct State {
        var configuration: DeviceSecurityConfiguration
        var isMonitoring = false
        var timer: DispatchSourceTimer?
        var status: SecurityStatus = .secure
        var previousThreats: Set<SecurityThreat> = []
        var lastCycleThreats: Set<SecurityThreat> = []
        var lastThreatCallbackTime: [SecurityThreat: Date] = [:]
        var threatCallbackThrottleInterval: TimeInterval = 300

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
        var lastPersistDate = Date.distantPast

        var lastDetectorDiagnostics: [String: DetectorDiagnostic] = [:]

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

    private struct CycleOutcome {
        var statusChange: SecurityStatus?
        var historyEvents: [ThreatEvent] = []
        var callbackEvents: [ThreatEvent] = []
        var currentThreats: [SecurityThreat] = []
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

    private let state: LockedState<State>
    private let runningDetectors = LockedState<Set<String>>([])
    private let timerQueue = DispatchQueue(label: "com.devicesecuritykit.monitor", qos: .userInitiated)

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
            state.withLock {
                $0.baseInterval = newValue
                $0.currentInterval = newValue
                $0.consecutiveCleanCycles = 0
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
            let pending = s.pendingPersist
            s.pendingPersist = nil
            return (s.configuration.threatHistoryPersistenceEnabled, pending)
        }
        pending?.cancel()
        if persistenceEnabled {
            Self.persistenceQueue.async {
                ThreatHistoryStore.shared.clear()
            }
        }
    }

    private static let persistMinInterval: TimeInterval = 2

    private func schedulePersist() {
        let (item, delay) = state.withLock { s -> (DispatchWorkItem, TimeInterval) in
            s.pendingPersist?.cancel()
            let item = DispatchWorkItem { [self] in
                let history = state.withLock { s -> [ThreatEvent] in
                    s.pendingPersist = nil
                    s.lastPersistDate = Date()
                    return s.threatHistory
                }
                ThreatHistoryStore.shared.save(history)
            }
            s.pendingPersist = item
            return (item, max(0, Self.persistMinInterval - Date().timeIntervalSince(s.lastPersistDate)))
        }
        Self.persistenceQueue.asyncAfter(deadline: .now() + delay, execute: item)
    }

    // MARK: - Initialization

    public init(configuration: DeviceSecurityConfiguration = .default) {
        var initial = State(configuration: configuration)
        DSKIntegrityChecker.captureBaseline()
        if configuration.threatHistoryPersistenceEnabled {
            initial.threatHistory = ThreatHistoryStore.shared.load()
            initial.trimHistory()
        }
        let pruned = initial.enforcePrivacyOnHistory()
        state = LockedState(initial)
        AttestationDetector.persistenceEnabled = configuration.attestationPersistenceEnabled
        if pruned && configuration.threatHistoryPersistenceEnabled { schedulePersist() }
    }

    deinit {
        stopMonitoring()
    }

    // MARK: - Configuration

    public func configure(_ configuration: DeviceSecurityConfiguration) {
        let (shouldLoadPersisted, previous, monitoring) = state.withLock { s -> (Bool, DeviceSecurityConfiguration, Bool) in
            let previous = s.configuration
            s.configuration = configuration
            let load = configuration.threatHistoryPersistenceEnabled && !previous.threatHistoryPersistenceEnabled && s.threatHistory.isEmpty
            return (load, previous, s.isMonitoring)
        }
        checkLock.lock()
        _cacheEpoch += 1
        _lastCheckResult = nil
        _lastCheckTime = nil
        checkLock.unlock()
        if shouldLoadPersisted {
            let persisted = ThreatHistoryStore.shared.load()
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
            syncObservers(from: previous, to: configuration)
            timerQueue.async { [weak self] in self?.runChecks() }
        }
    }

    private func syncObservers(from previous: DeviceSecurityConfiguration?, to cfg: DeviceSecurityConfiguration) {
        if cfg.screenshotDetectionEnabled { ScreenshotDetector.startObserving() }
        else if previous?.screenshotDetectionEnabled == true { ScreenshotDetector.stopObserving() }

        if cfg.clipboardMonitoringEnabled { ClipboardMonitor.startObserving() }
        else if previous?.clipboardMonitoringEnabled == true { ClipboardMonitor.stopObserving() }

        if cfg.externalDisplayDetectionEnabled { ExternalDisplayDetector.startObserving() }
        else if previous?.externalDisplayDetectionEnabled == true { ExternalDisplayDetector.stopObserving() }

        if cfg.keyboardExtensionDetectionEnabled { KeyboardExtensionMonitor.startObserving() }
        else if previous?.keyboardExtensionDetectionEnabled == true { KeyboardExtensionMonitor.stopObserving() }
    }

    public func currentConfiguration() -> DeviceSecurityConfiguration {
        state.withLock { $0.configuration }
    }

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

    private static func logReplacedHandler(_ name: String) {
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

    // MARK: - Check Coalescing

    private let checkLock = NSLock()
    private var _inFlightCheckGroup: DispatchGroup?
    private var _lastCheckResult: SecurityResult?
    private var _lastCheckTime: Date?
    private var _checkCoalescingWindow: TimeInterval = 0.5
    private var _cacheEpoch = 0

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
    private func executeCheckCycle() -> SecurityResult {
        checkLock.lock()
        if let cached = _lastCheckResult, let time = _lastCheckTime,
           Date().timeIntervalSince(time) < _checkCoalescingWindow {
            checkLock.unlock()
            return cached
        }
        var ownGroup: DispatchGroup?
        let epoch = _cacheEpoch
        if let inFlight = _inFlightCheckGroup {
            if Thread.isMainThread {
                if let cached = _lastCheckResult {
                    checkLock.unlock()
                    return cached
                }
                checkLock.unlock()
            } else {
                checkLock.unlock()
                inFlight.wait()
                checkLock.lock()
                let result = _lastCheckResult ?? SecurityResult(threats: [], evidence: [:])
                checkLock.unlock()
                return result
            }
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

        if cfg.debuggerCheckEnabled {
            DebuggerDetector.applyDenyAttach()
        }

        if BuildConfiguration.isDebug && !cfg.enforceInDebugBuilds && (cfg.debuggerCheckEnabled || cfg.emulatorCheckEnabled) {
            Self.logger.warning("Debugger and emulator checks are skipped in Debug builds; set enforceInDebugBuilds to run them")
        }

        syncObservers(from: nil, to: cfg)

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
        ScreenshotDetector.stopObserving()
        ClipboardMonitor.stopObserving()
        ExternalDisplayDetector.stopObserving()
        KeyboardExtensionMonitor.stopObserving()
    }

    // MARK: - Private

    private func runChecks() {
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

    private func scheduleNextCheck() {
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

    private static let logger = SecurityLogger.security(subsystem: "SecurityMonitor")
    
    private static let detectorQueue = DispatchQueue(
        label: "com.devicesecuritykit.monitor.detectors",
        qos: .userInitiated,
        attributes: .concurrent
    )
    
    private static let persistenceQueue = DispatchQueue(
        label: "com.devicesecuritykit.monitor.persistence",
        qos: .utility
    )
    
    private func runDetector<T>(name: String,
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
    
    private struct DetectorEntry {
        let threat: SecurityThreat
        let enabled: Bool
        let run: () -> [String]?
    }

    private static func flagged(_ detected: Bool, _ evidence: @autoclosure () -> [String]) -> [String]? {
        detected ? evidence() : nil
    }

    private static func flagged(_ evidence: [String]) -> [String]? {
        evidence.isEmpty ? nil : evidence
    }
    
    private func detectorEntries(_ cfg: DeviceSecurityConfiguration, _ provider: ScreenRecordingProvider?) -> [DetectorEntry] {
        let skipsInDebug = BuildConfiguration.isDebug && !cfg.enforceInDebugBuilds
        let emulatorEnabled = cfg.emulatorCheckEnabled && !skipsInDebug
        return [
            DetectorEntry(threat: .jailbreak, enabled: cfg.jailbreakCheckEnabled,
                          run: { Self.flagged(JailbreakDetector.getDetectionDetails(includeForkCheck: cfg.jailbreakForkCheckEnabled)) }),
            DetectorEntry(threat: .debugger, enabled: cfg.debuggerCheckEnabled,
                          run: { Self.flagged(DebuggerDetector.triggeredMethods(enforceInDebug: cfg.enforceInDebugBuilds)) }),
            DetectorEntry(threat: .emulator, enabled: emulatorEnabled,
                          run: { let result = EmulatorDetector.detectEmulator(); return Self.flagged(result.isEmulator, result.detectionMethods) }),
            DetectorEntry(threat: .reverseEngineering, enabled: cfg.reverseEngineeringCheckEnabled,
                          run: { Self.flagged(ReverseEngineeringDetector.isReverseEngineered(), ["reverseEngineeringToolDetected"]) }),
            DetectorEntry(threat: .appIntegrity, enabled: cfg.appIntegrityCheckEnabled,
                          run: { Self.flagged(AppIntegrityDetector.isIntegrityCompromised(expectedTeamID: cfg.expectedTeamID), ["integrityCheckFailed"]) }),
            DetectorEntry(threat: .screenRecording, enabled: cfg.screenRecordingCheckEnabled && provider != nil,
                          run: { Self.flagged(provider?.isScreenBeingRecorded() ?? false, ["screenBeingRecorded"]) }),
            DetectorEntry(threat: .hooked, enabled: cfg.hookDetectionEnabled,
                          run: { Self.flagged(HookDetector.isFunctionHooked(), HookDetector.collectEvidence()) }),
            DetectorEntry(threat: .pinningBypassed, enabled: cfg.pinningBypassDetectionEnabled,
                          run: { Self.flagged(CertificatePinningDetector.isPinningBypassed(), ["pinningBypassDetected"]) }),
            DetectorEntry(threat: .vpnDetected, enabled: cfg.vpnProxyDetectionEnabled,
                          run: { Self.flagged(VPNProxyDetector.isVPNActive(allowedVPNBundleIDs: cfg.allowedVPNBundleIDs), ["vpnConnectionActive"]) }),
            DetectorEntry(threat: .proxyDetected, enabled: cfg.vpnProxyDetectionEnabled,
                          run: { Self.flagged(VPNProxyDetector.isProxyActive(), ["proxyConfigured"]) }),
            DetectorEntry(threat: .methodSwizzling, enabled: cfg.swizzlingDetectionEnabled,
                          run: { Self.flagged(SwizzlingDetector.isSwizzled(), ["methodSwizzlingDetected"]) }),
            DetectorEntry(threat: .fridaDetected, enabled: cfg.fridaDetectionEnabled,
                          run: { Self.flagged(FridaDetector.collectEvidence(portScanEnabled: cfg.fridaPortScanEnabled, ports: cfg.fridaPorts)) }),
            DetectorEntry(threat: .attestationFailed, enabled: cfg.attestationCheckEnabled,
                          run: { Self.flagged(AttestationDetector.isAttestationFailed(), ["attestationFailed"]) }),
            DetectorEntry(threat: .dskTampered, enabled: true,
                          run: { Self.flagged(DSKIntegrityChecker.isDSKCompromised(), ["dskIntegrityCheckFailed"]) }),
            DetectorEntry(threat: .repackaged, enabled: cfg.antiRepackagingEnabled,
                          run: { Self.flagged(RepackagingDetector.isRepackaged(expectedCertificateHash: cfg.expectedCertificateHash), ["signingCertificateMismatch"]) }),
            DetectorEntry(threat: .screenshotTaken, enabled: cfg.screenshotDetectionEnabled,
                          run: { Self.flagged(ScreenshotDetector.wasScreenshotTaken(), ["screenshotDetectedInWindow"]) }),
            DetectorEntry(threat: .dylibInjection, enabled: cfg.dylibInjectionDetectionEnabled,
                          run: { Self.flagged(DylibInjectionDetector.isDylibInjected(), DylibInjectionDetector.collectEvidence()) }),
            DetectorEntry(threat: .mdmDetected, enabled: cfg.mdmDetectionEnabled,
                          run: { Self.flagged(MDMDetector.isManagedConfigurationPresent(), MDMDetector.collectEvidence()) }),
            DetectorEntry(threat: .clipboardExfiltration, enabled: cfg.clipboardMonitoringEnabled,
                          run: { Self.flagged(ClipboardMonitor.wasClipboardModifiedExternally(), ClipboardMonitor.collectEvidence()) }),
            DetectorEntry(threat: .externalDisplayConnected, enabled: cfg.externalDisplayDetectionEnabled,
                          run: { Self.flagged(ExternalDisplayDetector.isExternalDisplayConnected(), ExternalDisplayDetector.collectEvidence()) }),
            DetectorEntry(threat: .thirdPartyKeyboardActive, enabled: cfg.keyboardExtensionDetectionEnabled,
                          run: { Self.flagged(KeyboardExtensionMonitor.isThirdPartyKeyboardActive(), KeyboardExtensionMonitor.collectEvidence()) })
        ]
    }
    

    private func gatherThreats() -> (SecurityResult, [String: DetectorDiagnostic]) {
        let (cfg, provider) = state.withLock { ($0.configuration, $0.screenRecordingProvider) }
        let timeout = cfg.detectorTimeout
        var threats: [SecurityThreat] = []
        var evidence: [SecurityThreat: [String]] = [:]
        var diagnostics: [String: DetectorDiagnostic] = [:]

        for entry in detectorEntries(cfg, provider) where entry.enabled {
            if let found = runDetector(name: entry.threat.rawValue, timeout: timeout, diagnostics: &diagnostics, entry.run) ?? nil {
                threats.append(entry.threat)
                evidence[entry.threat] = found
            }
        }

        return (SecurityResult(threats: threats, evidence: evidence), diagnostics)
    }

    private func applyResult(_ result: SecurityResult, diagnostics: [String: DetectorDiagnostic], to s: inout State) -> CycleOutcome {
        s.lastDetectorDiagnostics = diagnostics

        var outcome = CycleOutcome()
        let newStatus = mapToStatus(result)
        if newStatus != s.status {
            s.status = newStatus
            outcome.statusChange = newStatus
        }

        let currentThreats = Set(result.threats)
        let newThreats = result.threats.filter { !s.previousThreats.contains($0) }
        s.previousThreats = currentThreats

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

    private func fire(_ outcome: CycleOutcome, timedOut: [String]) {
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
                for threat in targets where cm.matches(threat) {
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

    private func mapToStatus(_ result: SecurityResult) -> SecurityStatus {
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
        if result.isVPNDetected              { return .vpnDetected }
        if result.isProxyDetected            { return .proxyDetected }
        if result.isScreenshotTaken         { return .screenshotTaken }
        if result.isClipboardExfiltration   { return .clipboardExfiltration }
        if result.isExternalDisplayConnected { return .externalDisplayConnected }
        if result.isThirdPartyKeyboardActive { return .thirdPartyKeyboardActive }
        // Low
        if result.isMDMDetected             { return .mdmDetected }
        
        return .compromised
    }
}
