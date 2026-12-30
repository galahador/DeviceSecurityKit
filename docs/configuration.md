---
title: Configuration
nav_order: 7
---

# Configuration

## Presets

```swift
DSK.shared.launch { $0.configuration = .default }
DSK.shared.launch { $0.configuration = .production }
DSK.shared.launch { $0.configuration = .jailbreakOnly }
DSK.shared.launch { $0.configuration = .disabled }
```

(Each line is an alternative — call `launch` once. Use `DSK.shared.configure(_:)` to switch later.)

## Custom Configuration

```swift
let config = DeviceSecurityConfiguration.default
    .withJailbreakCheck(true)
    .withDebuggerCheck(true)
    .withEmulatorCheck(false)
    .withReverseEngineeringCheck(true)
    .withScreenRecordingCheck(true)
    .withScreenshotDetection(true)
    .withHookDetection(true)
    .withPinningBypassDetection(true)
    .withSwizzlingDetection(true)
    .withFridaDetection(true)
    .withAttestationCheck(true)
    .withVPNProxyDetection(
        true,
        allowedBundleIDs: [
            "com.example.corporate-vpn"
        ]
    )
    .withAppIntegrityCheck(
        true,
        expectedTeamID: "ABCDE12345"
    )
    .withAntiRepackagingCheck(
        true,
        expectedCertificateHash: "a1b2c3..."
    )
    .withMDMDetection(true)
    .withClipboardMonitoring(true)
    .withExternalDisplayDetection(true)
    .withKeyboardExtensionDetection(true)

DSK.shared.launch { $0.configuration = config }
```

## Clipboard Monitoring

iOS does not let an app detect when another process *reads* the pasteboard. As a
practical proxy, call `ClipboardMonitor.markSensitiveCopy()` right after copying
sensitive data (passwords, OTPs, tokens) to the clipboard. This baselines
`UIPasteboard.general.changeCount`; if the pasteboard changes again — by this app or
another process — without another `markSensitiveCopy()` call, DSK reports
`SecurityThreat.clipboardExfiltration`.

```swift
UIPasteboard.general.string = oneTimePasscode
ClipboardMonitor.markSensitiveCopy()
```

## External Display Detection

When `withExternalDisplayDetection(true)` is enabled, DSK checks
`UIScreen.screens.count > 1` to detect AirPlay screen mirroring or a connected
external/wired monitor. If a second screen is present, DSK reports
`SecurityThreat.externalDisplayConnected` — useful for hiding sensitive content
(e.g. with `secureScreen(dsk:)`) while the device's screen is being mirrored.
Not applicable on visionOS, which has no discrete external-display concept —
`isExternalDisplayConnected()` always returns `false` there.

## Keyboard Extension Detection

When `withKeyboardExtensionDetection(true)` is enabled, mark sensitive fields as
they become active so DSK can flag a third-party keyboard typing into them:

```swift
textField.becomeFirstResponder()
KeyboardExtensionMonitor.markSensitiveFieldActive(textField)

// When editing ends:
KeyboardExtensionMonitor.markSensitiveFieldInactive()
```

If the active input mode isn't one of Apple's own (`com.apple.*`) while a
sensitive field is marked active, DSK reports
`SecurityThreat.thirdPartyKeyboardActive`. The detection is time-boxed by
`KeyboardExtensionMonitor.detectionWindowSeconds` (default: 10s).

## Concurrent Threats

`status` collapses to the single worst-severity threat, but DSK actually tracks
every threat that's active at once:

```swift
let active = DSK.shared.currentThreats // Set<SecurityThreat>

if active.contains(.jailbreak) && active.contains(.screenRecording) {
    // both conditions are true concurrently, not just the highest-severity one
}
```

In SwiftUI, `DSKObservable.activeThreats` publishes the same set reactively.
