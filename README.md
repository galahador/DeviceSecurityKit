# 🛡️ DeviceSecurityKit

<p align="center">
  <img src="https://raw.githubusercontent.com/galahador/DeviceSecurityKit/develop/DSK%20Image.png" width="550" alt="DeviceSecurityKit" />
</p>

<p align="center">
  <strong>Lightweight iOS &amp; visionOS Security Detection Framework</strong>
</p>

<p align="center">
  Detect jailbreaks, debuggers, emulators, Frida, runtime hooks, SSL pinning bypasses, VPN/proxy usage and more.
</p>

<p align="center">

![Swift](https://img.shields.io/badge/Swift-5.9+-F05138?style=for-the-badge&logo=swift&logoColor=white)
![iOS](https://img.shields.io/badge/iOS-16.0+-000000?style=for-the-badge&logo=apple&logoColor=white)
![visionOS](https://img.shields.io/badge/visionOS-1.0+-000000?style=for-the-badge&logo=apple&logoColor=white)
![SPM](https://img.shields.io/badge/SPM-Compatible-4BC51D?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

</p>

---

## 🚀 Features

| Category | Detection |
|-----------|-----------|
| 🔓 Jailbreak | Files, sandbox escape, fork capability, URL schemes, symlinks, environment variables |
| 🐞 Debugger | sysctl, ptrace, parent process, timing analysis, breakpoint instructions |
| 📱 Emulator | Hardware mismatch, simulator artifacts, DeviceCheck validation |
| 🧬 Reverse Engineering | Frida, Substrate, libhooker, runtime tampering |
| 🔒 App Integrity | Code signature validation, Team ID verification, CodeResources hash validation |
| 🪝 Hook Detection | Runtime function hook detection via ARM64 prologue inspection |
| 🔄 Swizzling Detection | Objective-C IMP redirection validation, including biometric (`LAContext`) method hooking |
| 👾 Frida Detection | Libraries, symbols, process checks, multi-port scanning |
| 📺 Screen Recording | Active recording and mirroring detection |
| 📸 Screenshot Detection | Real-time screenshot notifications |
| 🌐 Pinning Bypass Detection | Detects bypass tools (SSLKillSwitch, ssl-proxy, etc.) and proxy configurations — not a substitute for implementing certificate/public-key pinning in your networking stack |
| 🔌 VPN / Proxy Detection | VPN interfaces and proxy configuration detection |
| 🔐 App Attest | Apple App Attest validation |
| 📦 Anti-Repackaging | Signing certificate verification |
| 🛡️ DSK Integrity | Runtime validation of DSK internals |
| ⏱️ Monitoring | Continuous background security monitoring, BGTaskScheduler integration |
| 🔄 Signature Updates | Ed25519-verified remote updates to detection lists |
| 🏢 MDM Detection | Flags devices running under an enterprise Managed App Configuration |
| 📋 Clipboard Monitoring | Detects unexpected pasteboard changes after the app copies sensitive data |
| 🖥️ External Display Detection | Flags AirPlay screen mirroring or external/wired monitor connections |
| ⌨️ Keyboard Extension Detection | Flags third-party keyboards active while a sensitive field (password, OTP, payment) is being edited |
| 🎯 Concurrent Threat Tracking | `currentThreats` exposes every threat active right now, not just the most severe one |
| 🌍 Localization | All user-facing strings (threat/status/severity descriptions, reports) ship via a String Catalog and adapt to the device's locale |
| 🎚️ Risk Engine | Dynamic risk scoring with threat correlation and context-aware sensitivity (`RiskEngine`, `RiskContext`) |
| 🧪 False Positive Management | Per-threat confidence scores, evidence weighting and suspicious vs. confirmed verdicts (`ConfidencePolicy`) |
| 🔒 Privacy Mode | Control what evidence leaves the device, redact sensitive values and set history retention (`PrivacyPolicy`) |
| 🪪 Hardware-Backed Device Identity | Binds the app installation, App Attest key and Secure Enclave key together (`DeviceIdentity`) |
| 🔏 Signed Reports | Tamper-evident `SignedSecurityReport` with Secure Enclave-backed ECDSA signing — backends can verify reports weren't forged or replayed client-side |

## ⚡ Quick Start

```text
https://github.com/galahador/DeviceSecurityKit.git
```

```swift
import DeviceSecurityKit

DSK.shared.launch {
    $0.configuration = .production
    $0.onThreatDetected = { print("Threat: \($0)") }
}
```

## 📖 Documentation

Full guides live on the **[documentation site](https://galahador.github.io/DeviceSecurityKit/)**:

- [Installation](https://galahador.github.io/DeviceSecurityKit/installation)
- [Quick Start](https://galahador.github.io/DeviceSecurityKit/quick-start)
- [Risk, Confidence & Device Identity](https://galahador.github.io/DeviceSecurityKit/risk-confidence-and-device-identity)
- [Usage](https://galahador.github.io/DeviceSecurityKit/usage)
- [Responding To Threats](https://galahador.github.io/DeviceSecurityKit/responding-to-threats)
- [Configuration](https://galahador.github.io/DeviceSecurityKit/configuration)
- [Anti-Repackaging](https://galahador.github.io/DeviceSecurityKit/antirepackaging)
- [Signature Updates](https://galahador.github.io/DeviceSecurityKit/signature-updates)
- [VPN Allowlist](https://galahador.github.io/DeviceSecurityKit/vpn-allowlist)
- [Monitoring Interval](https://galahador.github.io/DeviceSecurityKit/monitoring-interval)
- [Countermeasures](https://galahador.github.io/DeviceSecurityKit/countermeasures)
- [Event Sinks](https://galahador.github.io/DeviceSecurityKit/event-sinks)
- [API Reference](https://galahador.github.io/DeviceSecurityKit/api-reference)
- [Supported Threats](https://galahador.github.io/DeviceSecurityKit/supported-threats)
- [Localization](https://galahador.github.io/DeviceSecurityKit/localization)
- [Info.plist](https://galahador.github.io/DeviceSecurityKit/infoplist)
- [Requirements](https://galahador.github.io/DeviceSecurityKit/requirements)
- [Limitations](https://galahador.github.io/DeviceSecurityKit/limitations)
- [Integration](https://galahador.github.io/DeviceSecurityKit/integration)
- [Validation](https://galahador.github.io/DeviceSecurityKit/VALIDATION)
- [MASVS mapping](https://galahador.github.io/DeviceSecurityKit/MASVS)

## 📊 Threat Severity

| Severity | Meaning |
|-----------|-----------|
| 🟢 Normal | No threat detected |
| 🔵 Low | Informational |
| 🟡 Medium | Potential risk |
| 🟠 High | Dangerous environment |
| 🔴 Critical | Immediate action recommended |

## 🤝 Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## 📄 License

MIT License

Created by **@galahador**

<p align="center">
<strong>🛡️ Security First • Zero Dependencies • Open Source Forever</strong>
</p>
