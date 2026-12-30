---
title: Countermeasures
nav_order: 12
---

# Countermeasures

Countermeasures are automatic actions that fire when a threat is detected.

## Any Threat

```swift
DSK.shared.launch {
    $0.countermeasure(throttled: false) { threat in
        Analytics.log("dsk_threat", ["type": threat.rawValue])
    }
}
```

## Specific Threat

```swift
DSK.shared.launch {
    $0.countermeasure(for: .jailbreak, throttled: true) { _ in
        AuthManager.shared.clearTokens()
    }
}
```

## Severity-Based

```swift
DSK.shared.launch {
    $0.countermeasure(forMinimumSeverity: .critical, throttled: true) { threat in
        KeychainManager.shared.wipe()
        exit(0)
    }
}
```

## Custom Countermeasure Object

```swift
let cm = Countermeasure(
    trigger: .threat(.fridaDetected),
    throttled: true
) { _ in
    exit(0)
}

DSK.shared.launch { $0.countermeasures = [cm] }
```

## Remove Countermeasures

```swift
DSK.shared.removeCountermeasure(cm)
DSK.shared.removeAllCountermeasures()
```

> Throttled countermeasures execute once every 300 seconds per threat type. Adjust with `threatCallbackThrottleInterval` in `launch`.
