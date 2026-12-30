---
title: Event Sinks
nav_order: 13
---

# Event Sinks

For observers that outlive a single closure (e.g. an analytics or logging object), conform to `SecurityEventSink` instead of using the callback-based handlers:

The callback handlers (`onStatusChange`, `onThreatDetected`, `onThreatEvent`) hold a single closure each: registering a second one replaces the first and logs a warning. When several modules need to observe the same monitor, give each its own `SecurityEventSink`.

```swift
final class SecurityAuditLogger: SecurityEventSink {
    func threatDetected(_ event: ThreatEvent) {
        AuditLog.record(event)
    }

    func statusChanged(to status: SecurityStatus) {
        AuditLog.record(status)
    }

    func checkCompleted(_ result: SecurityResult) {
        AuditLog.record(result.riskScore, result.riskLevel)
    }
}

let sink = SecurityAuditLogger()
DSK.shared.launch { $0.eventSinks = [sink] }

// Later:
DSK.shared.removeEventSink(sink)
DSK.shared.removeAllEventSinks()
```

`statusChanged(to:)`, `checkCompleted(_:)` and `detectorTimedOut(_:)` have default no-op implementations, so a sink only needs to implement `threatDetected(_:)`. A detector that exceeds `detectorTimeout` counts as "no threat" for that cycle, so implement `detectorTimedOut(_:)` if you want to treat repeated timeouts as suspicious.

## Detector Diagnostics

Inspect per-detector timing and timeout information from the most recent check:

```swift
for (name, diagnostic) in DSK.shared.lastDetectorDiagnostics {
    print("\(name): \(diagnostic.duration)s, timedOut: \(diagnostic.timedOut)")
}
```

## Custom Screen Recording Provider

`isScreenBeingRecorded()` is backed by `UIScreen.main.isCaptured` on iOS by default (always `false` on visionOS, which has no `UIScreen`). Inject your own `ScreenRecordingProvider` conformer for testing or custom logic:

```swift
DSK.shared.launch { $0.screenRecordingProvider = myCustomProvider }
```
