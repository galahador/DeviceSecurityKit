---
title: API Reference
nav_order: 14
---

# API Reference

## SecurityMonitor

| Method | Description |
|----------|----------|
| performCheck() | Run all configured checks |
| isSecure() | Quick security status |
| startMonitoring() | Begin monitoring |
| stopMonitoring() | Stop monitoring |
| configure() | Update configuration |
| onStatusChange() | Status callback |
| onThreatDetected() | Threat callback |

`SecurityMonitor` is the standalone engine. App integration goes through `DSK.shared.launch { ... }`, which configures an internal `SecurityMonitor` for you.
