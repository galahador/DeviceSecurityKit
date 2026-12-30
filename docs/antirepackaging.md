---
title: Anti-Repackaging
nav_order: 8
---

# Anti-Repackaging

## Obtain Your Certificate Hash

```swift
#if DEBUG
print(
    RepackagingDetector.currentCertificateHash()
)
#endif
```

## Configure

```swift
.withAntiRepackagingCheck(
    true,
    expectedCertificateHash:
    "your-hash-here"
)
```
