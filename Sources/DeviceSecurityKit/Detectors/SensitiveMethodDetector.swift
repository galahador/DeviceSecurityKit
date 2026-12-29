//
//  SensitiveMethodDetector.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation
import ObjectiveC

public struct SensitiveMethod: Hashable, Codable, Sendable {
    public let className: String
    public let selector: String
    public let isClassMethod: Bool
    public let allowedImages: [String]

    public init(className: String, selector: String, isClassMethod: Bool = false, allowedImages: [String] = []) {
        self.className = className
        self.selector = selector
        self.isClassMethod = isClassMethod
        self.allowedImages = allowedImages
    }

    var label: String { "\(isClassMethod ? "+" : "-")\(className).\(selector)" }
}

internal enum SensitiveMethodDetector {

    private static let logger = SecurityLogger.security(subsystem: "SensitiveMethodDetector")

    static func isHooked(imagePath: String?, appExecutable: String?, allowedImages: [String]) -> Bool {
        guard let imagePath else { return true }
        if SystemImageValidator.shared.isSystemImage(imagePath) { return false }
        if imagePath == appExecutable || SystemImageValidator.shared.pathRelativeToAppBundle(imagePath) != nil { return false }
        return !allowedImages.contains { imagePath.contains($0) }
    }

    private static let baseline = LockedState<[String: UInt]>([:])

    static func resetBaseline() {
        baseline.withLock { $0.removeAll() }
    }

    static func hasChangedSinceBaseline(label: String, address: UInt) -> Bool {
        baseline.withLock { known in
            guard let previous = known[label] else {
                known[label] = address
                return false
            }
            return previous != address
        }
    }

    static func collectEvidence(_ methods: [SensitiveMethod]) -> [String] {
        methods.flatMap { method -> [String] in
            guard let cls = NSClassFromString(method.className) else {
                logger.warning("Sensitive method class not found: \(SecurityLogger.redact(method.className))")
                return []
            }
            guard let target: AnyClass = method.isClassMethod ? object_getClass(cls) : cls,
                  let found = class_getInstanceMethod(target, NSSelectorFromString(method.selector)) else {
                logger.warning("Sensitive method not found: \(SecurityLogger.redact(method.label))")
                return []
            }
            let pointer = unsafeBitCast(method_getImplementation(found), to: UnsafeRawPointer.self)
            var evidence: [String] = []
            var info = Dl_info()
            let image = dladdr(pointer, &info) != 0 ? info.dli_fname.map { String(cString: $0) } : nil
            if isHooked(imagePath: image, appExecutable: Bundle.main.executablePath, allowedImages: method.allowedImages) {
                logger.warning("Sensitive method implementation moved: \(SecurityLogger.redact(method.label))")
                evidence.append("sensitiveMethodHooked(\"\(method.label)\")")
            }
            if hasChangedSinceBaseline(label: method.label, address: UInt(bitPattern: pointer)) {
                logger.warning("Sensitive method implementation changed since first check: \(SecurityLogger.redact(method.label))")
                evidence.append("sensitiveMethodChanged(\"\(method.label)\")")
            }
            return evidence
        }
    }
}
