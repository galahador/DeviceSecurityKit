---
title: MASVS mapping
nav_order: 91
---

# OWASP MASVS mapping

DSK helps with the resilience controls of the [OWASP MASVS](https://mas.owasp.org/MASVS/) (MASVS-RESILIENCE). It is a client-side detection library, so it supports a resilience programme; it does not certify compliance and cannot stop a determined attacker. Pair it with server-side checks and App Attest.

| MASVS control | What DSK offers |
|---|---|
| MASVS-RESILIENCE-1: platform integrity | Jailbreak (paths, schemes, sandbox, Dopamine marker), emulator, install source, Secure Enclave, App Attest (`attestKey`, `attestedReport`), device binding (`deviceChanged`) |
| MASVS-RESILIENCE-2: anti-tampering | App integrity (code signature, resource hashes, provisioning profile, bundle ID, Team ID), repackaging (certificate hash), decrypted-binary check, DSK self-integrity |
| MASVS-RESILIENCE-3: anti-static analysis | Reverse-engineering tool detection. Obfuscated detection lists. No obfuscation of your own code. |
| MASVS-RESILIENCE-4: anti-dynamic analysis | Debugger (sysctl, parent process, timing, breakpoints, hardware debug registers, exception ports, optional `PT_DENY_ATTACH`), Frida (libraries, symbols, ports, threads), hooks and swizzling (including `SensitiveMethod` baselines), dylib injection, RWX memory, UI automation |
| MASVS-PRIVACY (screen and input) | Screenshot, screen recording, external display, clipboard and third-party keyboard signals; `secureScreen` |

Not covered: obfuscating your own binary, jailbreak-proofing, server-side verification (see the report-signing and `attestedReport` sections of the README for what your backend must check).
