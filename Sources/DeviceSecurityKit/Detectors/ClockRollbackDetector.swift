//
//  ClockRollbackDetector.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation
import Darwin

internal enum ClockRollbackDetector {

    static let tolerance: TimeInterval = 120
    private static let defaultsKey = "500827d8e22f"

    struct Baseline: Equatable {
        let wall: TimeInterval
        let monotonic: TimeInterval
    }

    static func evaluate(now: TimeInterval, monotonic: TimeInterval, baseline: Baseline?) -> [String] {
        guard let baseline, now.isFinite, monotonic.isFinite,
              baseline.wall.isFinite, baseline.monotonic.isFinite else { return [] }
        if now < baseline.wall - tolerance {
            return ["wallClockWentBackward(\(whole(baseline.wall - now))s)"]
        }
        guard monotonic >= baseline.monotonic else { return [] }
        let drift = (now - baseline.wall) - (monotonic - baseline.monotonic)
        return abs(drift) > tolerance ? ["wallClockJump(\(whole(drift))s)"] : []
    }

    private static func whole(_ seconds: TimeInterval) -> Int {
        Int(max(-1e12, min(1e12, seconds)))
    }

    static let baselineWriteInterval: TimeInterval = 60

    static func collectEvidence(defaults: UserDefaults = .standard,
                                now: TimeInterval = Date().timeIntervalSince1970,
                                monotonic: TimeInterval = monotonicSeconds()) -> [String]? {
        let stored = defaults.array(forKey: defaultsKey) as? [Double]
        let baseline = stored.flatMap { $0.count == 2 ? Baseline(wall: $0[0], monotonic: $0[1]) : nil }
        let evidence = evaluate(now: now, monotonic: monotonic, baseline: baseline)
        let elapsed = baseline.map { monotonic - $0.monotonic } ?? .infinity
        if !evidence.isEmpty || elapsed >= baselineWriteInterval || elapsed < 0 || elapsed.isNaN {
            defaults.set([now, monotonic], forKey: defaultsKey)
        }
        return evidence.isEmpty ? nil : evidence
    }

    static func monotonicSeconds() -> TimeInterval {
        TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1_000_000_000
    }
}
