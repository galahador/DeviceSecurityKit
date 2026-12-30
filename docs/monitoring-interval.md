---
title: Monitoring Interval
nav_order: 11
---

# Monitoring Interval

```swift
DSK.shared.launch { $0.monitoringInterval = 30 }
```

Default: `60 seconds`

## Adaptive Monitoring

DSK uses exponential backoff to balance responsiveness with efficiency:

- **Threat detected** — interval snaps to `minMonitoringInterval` for rapid re-checking.
- **Consecutive clean cycles** — interval doubles each cycle: `base × 2^cleanCycles`, clamped to `[min, max]`.

```swift
DSK.shared.launch {
    $0.monitoringInterval = 60       // base interval
    $0.minMonitoringInterval = 10    // fastest re-check
    $0.maxMonitoringInterval = 600   // slowest backoff
}
```

Query the current adaptive interval at any time:

```swift
let current = DSK.shared.currentMonitoringInterval
```

## Check Coalescing

Rapid or concurrent calls to `performCheck()` / `isSecure` (e.g. from several
call sites within milliseconds of each other) are coalesced into a single
detector sweep instead of each triggering a full ~20-detector pass:

```swift
DSK.shared.launch { $0.checkCoalescingWindow = 0.5 } // default: 0.5s
```

## Background Monitoring (BGTaskScheduler)

DSK can run a security check while the app is suspended, via `BGAppRefreshTask`:

```swift
DSK.shared.launch {
    $0.backgroundTaskIdentifier = "com.example.app.dsk-refresh"
}
```

`launch` must run during app launch (before `application(_:didFinishLaunchingWithOptions:)` returns) so the task can be registered. Each run automatically reschedules the next check and calls `performCheckAsync()`. If the identifier is not listed in `BGTaskSchedulerPermittedIdentifiers`, DSK logs a warning and skips background checks instead of crashing.
Add the identifier to your `Info.plist`:

```xml
<key>BGTaskSchedulerPermittedIdentifiers</key>
<array>
    <string>com.example.app.dsk-refresh</string>
</array>
```
