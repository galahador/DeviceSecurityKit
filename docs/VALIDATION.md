---
title: Validation
nav_order: 90
---

# Validating DSK on a device

`DSK.shared.validationReport()` runs one fresh check and returns, for every detector, whether it was enabled, whether it fired, the evidence it produced, how long it took and whether it timed out. `report.text` prints it, `report.firedChecks` lists `threat.check` names (for example `jailbreak.suspiciousPath`) that you can pass to `ignoredChecks`, and `report.cleanDeviceViolations` lists threats that must not fire on a stock device.

```swift
let report = DSK.shared.validationReport()
print(report.text)
precondition(report.cleanDeviceViolations.isEmpty)
```

The report shows raw evidence, including file paths. Do not send it to a server without applying your privacy policy.

## Clean-baseline table

On a stock, non-jailbroken device running an App Store or TestFlight build, these must not fire. If one does, treat it as a false positive, find the evidence name in the report, and either fix the list or add the check to `ignoredChecks`.

| Threat | Evidence names | On a stock device |
|---|---|---|
| `jailbreak` | `suspiciousPath`, `symbolicLink`, `prebootPath`, `urlSchemeResponds`, `envVar`, `sandboxEscapeWritable`, `forkSucceeded`, `antiDetectionTool`, `dopamineDyldMarker` | never |
| `fridaDetected` | `loadedLibrary`, `fridaSymbol`, `openPort`, `fridaGadget`, `fridaServerFilesystemArtifact`, `fridaThread` | never |
| `dylibInjection` | `injectedImage`, `unexpectedLoadCommand`, `envVar` | never |
| `hooked`, `methodSwizzling` | `methodSwizzlingDetected`, `sensitiveMethodHooked`, `sensitiveMethodChanged` and hook evidence | never |
| `appIntegrity` | `integrityCheckFailed`, `bundleIdentifierMismatch`, `executableNotEncrypted` | never on a correctly configured release build |
| `repackaged`, `dskTampered`, `attestationFailed`, `reverseEngineering`, `pinningBypassed` | see the report | never |
| `emulator` | see the report | never on a device. Always on the simulator, where it is skipped in Debug builds. |
| `missingSecureEnclave` | `secureEnclaveUnavailable` | never on iOS 16 hardware |
| `debugger` | `sysctl`, `parentProcess`, `environment`, `timing`, `breakpoint`, `hardwareBreakpoint`, `hardwareWatchpoint`, `exceptionPorts`, `ptrace` | only while a debugger is attached. Debug builds skip it. |
| `untrustedInstall` | `installSource("...")` | not on App Store or TestFlight. Development, ad hoc, enterprise, TrollStore and sideloaded builds report it unless you allow their source. |
| `automationDetected` | `automationImage`, `automationEnv`, `automationClass` | only when WebDriverAgent or XCTest is loaded. It fires under XCTest. |
| `vpnDetected`, `proxyDetected`, `mdmDetected`, `lockdownMode`, `clockRollback`, `deviceChanged` | see the report | situational: they describe the user's setup, not an attack |
| `screenRecording`, `screenshotTaken`, `externalDisplayConnected`, `clipboardExfiltration`, `thirdPartyKeyboardActive` | see the report | situational |

## Runbook

1. **Stock phone, release-like build.** Install a TestFlight or App Store build. Run `validationReport()` and expect an empty `cleanDeviceViolations`. Note anything situational that fires.
2. **Stock phone, development build.** Expect `untrustedInstall` (`development`) if the install-source check is on. Debugger evidence appears only with a debugger attached and Release optimisation.
3. **Jailbroken phone.** Expect `jailbreak` with several checks. On a rootless jailbreak with hide mode on, `dopamineDyldMarker` may be the only one. If nothing fires, record what the report shows and open an issue with the iOS version and jailbreak.
4. **Frida.** With Frida server or gadget running, expect `fridaDetected` (port, library, thread or artifact).
5. **Debugger.** In a Release build, attach lldb and set a breakpoint and a watchpoint. Expect `debugger` with `hardwareBreakpoint` and `hardwareWatchpoint`.
6. **Repackaged build.** Re-sign with a different certificate or bundle ID. Expect `repackaged` or `appIntegrity`.

Record the iOS version, device model and the full `report.text` for every run that disagrees with this table.
