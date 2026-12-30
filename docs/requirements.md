---
title: Requirements
nav_order: 18
---

# Requirements

| Requirement | Version |
|-------------|----------|
| iOS | 16.0+ |
| visionOS | 1.0+ |
| Swift | 5.9+ |
| Xcode | 15.0+ |

visionOS support omits detectors tied to concepts that don't exist there: `ExternalDisplayDetector.isExternalDisplayConnected()` and the default `ScreenRecordingProvider` both return `false` (no `UIScreen`/discrete-display concept). Everything else — jailbreak, debugger, Frida, hook, integrity, attestation, clipboard, keyboard-extension, etc. — behaves the same as on iOS.
