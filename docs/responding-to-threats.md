---
title: Responding To Threats
nav_order: 6
---

# Responding To Threats

```swift
DSK.shared.launch {
    $0.onThreatDetected = { threat in

        switch threat.severity {

        case .critical:

            AuthManager.shared.clearTokens()
            KeychainManager.shared.wipe()

            Analytics.log(
                "security_threat",
                ["type": threat.rawValue]
            )

            exit(0)

        case .high:

            showSecurityAlert()

        default:
            break
        }
    }
}
```
