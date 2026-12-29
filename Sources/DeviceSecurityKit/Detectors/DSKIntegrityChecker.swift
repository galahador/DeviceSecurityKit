//
//  DSKIntegrityChecker.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 26/04/2026.
//

import Foundation
import Darwin
import MachO

internal struct DSKIntegrityChecker {

    private static let logger = SecurityLogger.security(subsystem: "DSKIntegrityChecker")
    private static let checksumQueue = DispatchQueue(label: "com.devicesecuritykit.integrity.checksum")

    // MARK: - Public

    internal static func isDSKCompromised() -> Bool {
        return checkCriticalIMPs() || checkSectionChecksums() || checkFunctionPrologues() || checkInlineHooks()
    }

    internal static func allCriticalFunctionPointers() -> [UnsafeRawPointer] {
        return [
            FunctionAddress.of(JailbreakDetector.isJailbroken as () -> Bool),
            FunctionAddress.of(JailbreakDetector.getDetectionDetails as (Bool) -> [String]),
            FunctionAddress.of(DebuggerDetector.isDebuggerAttached as () -> Bool),
            FunctionAddress.of(DebuggerDetector.triggeredMethods as (Bool, Bool) -> [String]),
            FunctionAddress.of(FridaDetector.isFridaDetected as (Bool, [UInt16]?) -> Bool),
            FunctionAddress.of(FridaDetector.collectEvidence as (Bool, [UInt16]?) -> [String]),
            FunctionAddress.of(HookDetector.isFunctionHooked as () -> Bool),
            FunctionAddress.of(HookDetector.collectEvidence as () -> [String]),
            FunctionAddress.of(SwizzlingDetector.isSwizzled as () -> Bool),
            FunctionAddress.of(SensitiveMethodDetector.collectEvidence as ([SensitiveMethod]) -> [String]),
            FunctionAddress.of(CertificatePinningDetector.isPinningBypassed as () -> Bool),
            FunctionAddress.of(ReverseEngineeringDetector.isReverseEngineered as () -> Bool),
            FunctionAddress.of(EmulatorDetector.isEmulator as () -> Bool),
            FunctionAddress.of(EmulatorDetector.detectEmulator as () -> EmulatorDetector.DetectionResult),
            FunctionAddress.of(AttestationDetector.isAttestationFailed as () -> Bool),
            FunctionAddress.of(AppIntegrityDetector.isIntegrityCompromised as (String?) -> Bool),
            FunctionAddress.of(VPNProxyDetector.isVPNActive as ([String]) -> Bool),
            FunctionAddress.of(VPNProxyDetector.isProxyActive as () -> Bool),
            FunctionAddress.of(RepackagingDetector.isRepackaged as (String?) -> Bool),
            FunctionAddress.of(DylibInjectionDetector.isDylibInjected as () -> Bool),
            FunctionAddress.of(DylibInjectionDetector.collectEvidence as () -> [String]),
            FunctionAddress.of(ScreenshotDetector.wasScreenshotTaken as () -> Bool),
            FunctionAddress.of(ProxyConfigurationChecker.isProxyConfigured as () -> Bool),
            FunctionAddress.of(MDMDetector.collectEvidence as () -> [String]),
            FunctionAddress.of(InstallSourceDetector.collectEvidence as (Set<InstallSource>) -> [String]?),
            FunctionAddress.of(LockdownModeDetector.collectEvidence as () -> [String]?),
            FunctionAddress.of(ClockRollbackDetector.collectEvidence as (UserDefaults, TimeInterval, TimeInterval) -> [String]?),
            FunctionAddress.of(ConfidenceEngine.score as (SecurityThreat, [String]) -> Double),
            FunctionAddress.of(ConfidenceEngine.score as (SecurityThreat, [String], ConfidencePolicy) -> Double),
            FunctionAddress.of(RiskEngine.assess as (SecurityResult, RiskContext) -> RiskAssessment),
            FunctionAddress.of(RiskEngine.decide as (SecurityResult, DecisionPolicy, RiskContext) -> SecurityDecision),
            FunctionAddress.of(DSKIntegrityChecker.isDSKCompromised as () -> Bool)
        ]
    }

    private static func criticalFunctionPointers() -> [UnsafeRawPointer] {
#if !targetEnvironment(simulator)
        return allCriticalFunctionPointers()
#else
        return []
#endif
    }

    static func hasTrampolineSignature(_ words: [UInt32]) -> Bool {
        guard words.count >= 2 else { return false }
        for index in 0..<(words.count - 1) {
            let load = words[index]
            let register = load & 0x1F
            guard load & 0xFF00_0000 == 0x5800_0000, register == 16 || register == 17 else { continue }
            if words[index + 1] == 0xD61F_0000 | (register << 5) { return true }
        }
        return false
    }

    private static func checkInlineHooks() -> Bool {
#if arch(arm64) && !targetEnvironment(simulator)
        for function in criticalFunctionPointers() {
            let words = (0..<4).map { function.load(fromByteOffset: $0 * 4, as: UInt32.self) }
            if hasTrampolineSignature(words) {
                logger.warning("DSK integrity: detector function starts with an inline-hook trampoline")
                return true
            }
        }
#endif
        return false
    }

    private static func checkCriticalIMPs() -> Bool {
#if !targetEnvironment(simulator)
        let selfPtr = FunctionAddress.of(checkCriticalIMPs as () -> Bool)
        var selfInfo = Dl_info()
        guard dladdr(selfPtr, &selfInfo) != 0, let selfImage = selfInfo.dli_fname else {
            logger.warning("DSK integrity: cannot resolve own image — assuming compromised")
            return true
        }
        let dskImagePath = String(cString: selfImage)

        for funcPtr in criticalFunctionPointers() {
            var info = Dl_info()
            guard dladdr(funcPtr, &info) != 0, let fname = info.dli_fname else {
                logger.warning("DSK integrity: cannot resolve image for critical function")
                return true
            }

            let imagePath = String(cString: fname)
            if imagePath != dskImagePath {
                logger.warning("DSK integrity: critical function redirected to \(SecurityLogger.redact(imagePath))")
                return true
            }
        }
#endif
        return false
    }

    /// Sections checksummed at launch and re-verified on each integrity check.
    private static let monitoredSections: [(segment: String, section: String)] = [
        ("__TEXT", "__text"),
        ("__TEXT", "__cstring"),
        ("__TEXT", "__const"),
    ]

    private static var _baselineChecksums: [String: UInt64] = [:]
    private static var _baselinePrologues: [UInt64] = []

    internal static func captureBaseline() {
#if !targetEnvironment(simulator)
        var checksums: [String: UInt64] = [:]
        for (segment, section) in monitoredSections {
            if let checksum = computeSectionChecksum(segment: segment, section: section) {
                checksums[sectionKey(segment, section)] = checksum
            }
        }
        let prologues = criticalFunctionPointers().map(prologueChecksum)
        checksumQueue.sync {
            _baselineChecksums = checksums
            _baselinePrologues = prologues
        }
#endif
    }

    private static func checkSectionChecksums() -> Bool {
#if !targetEnvironment(simulator)
        let baselines = checksumQueue.sync { _baselineChecksums }
        guard !baselines.isEmpty else { return false }

        for (segment, section) in monitoredSections {
            let key = sectionKey(segment, section)
            guard let baseline = baselines[key] else { continue }

            guard let current = computeSectionChecksum(segment: segment, section: section) else {
                logger.warning("DSK integrity: \(segment),\(section) section vanished — binary has been patched")
                return true
            }

            if current != baseline {
                logger.warning("DSK integrity: \(segment),\(section) section checksum mismatch — binary has been patched")
                return true
            }
        }
#endif
        return false
    }

    private static func checkFunctionPrologues() -> Bool {
#if !targetEnvironment(simulator)
        let baseline = checksumQueue.sync { _baselinePrologues }
        guard !baseline.isEmpty else { return false }

        let current = criticalFunctionPointers().map(prologueChecksum)
        if current != baseline {
            logger.warning("DSK integrity: detector function body has been patched")
            return true
        }
#endif
        return false
    }

    private static let prologueLength = 64
    private static let sampleWindowSize = 256
    private static let sampleWindowCount = 32

    private static func prologueChecksum(_ function: UnsafeRawPointer) -> UInt64 {
        var hash = fnvOffsetBasis
        fold(function, offset: 0, length: prologueLength, into: &hash)
        return hash
    }

    private static func fold(_ base: UnsafeRawPointer, offset: Int, length: Int, into hash: inout UInt64) {
        for i in offset..<(offset + length) {
            hash ^= UInt64(base.load(fromByteOffset: i, as: UInt8.self))
            hash = hash &* fnvPrime
        }
    }

    private static func sectionKey(_ segment: String, _ section: String) -> String {
        "\(segment),\(section)"
    }

    // FNV-1a 64-bit hash constants.
    private static let fnvOffsetBasis: UInt64 = 0xcbf29ce484222325
    private static let fnvPrime: UInt64 = 0x00000100000001B3

    private static let dskImageHeader: UnsafePointer<mach_header_64>? = {
        let selfPtr = FunctionAddress.of(captureBaseline as () -> Void)
        var info = Dl_info()
        guard dladdr(selfPtr, &info) != 0, let base = info.dli_fbase else { return nil }
        return UnsafePointer(base.assumingMemoryBound(to: mach_header_64.self))
    }()

    private static func computeSectionChecksum(segment: String, section: String) -> UInt64? {
#if !targetEnvironment(simulator)
        guard let hdr64 = dskImageHeader else { return nil }
        var size: UInt = 0
        guard let sectionData = getsectiondata(hdr64, segment, section, &size) else { return nil }
        guard size > 0 else { return nil }

        let ptr = UnsafeRawPointer(sectionData)
        let totalSize = Int(size)
        var hash: UInt64 = fnvOffsetBasis

        if totalSize <= sampleWindowSize * sampleWindowCount {
            fold(ptr, offset: 0, length: totalSize, into: &hash)
        } else {
            for window in 0..<sampleWindowCount {
                let start = (totalSize - sampleWindowSize) * window / (sampleWindowCount - 1)
                fold(ptr, offset: start, length: sampleWindowSize, into: &hash)
            }
        }

        return hash
#else
        return nil
#endif
    }
}
