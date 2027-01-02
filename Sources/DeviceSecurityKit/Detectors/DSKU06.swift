//
//  DSKU06.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 26/04/2026.
//

import Foundation
import Darwin
import MachO

final class DSKU06 {

    private struct Constants {
        static let loggerSubsystem = "DSKU06"
        static let unknownTarget = "unknown"

        static let couldNotResolveImage = "Hook check: could not resolve image for function — treating as suspicious"

        static func hookedFunction(_ name: String, redirectedTo target: String) -> String {
            "hookedFunction(\"\(name)\", redirectedTo: \"\(target)\")"
        }
        static func fridaTrampolineEvidence(_ name: String) -> String {
            "fridaTrampoline(\"\(name)\")"
        }
        static func prologuePatchEvidence(_ name: String) -> String {
            "prologuePatch(\"\(name)\")"
        }
        static func hookingSymbol(_ name: String) -> String {
            "Hooking framework symbol detected: \(name)"
        }
        static func redirectedToNonSystem(_ path: String) -> String {
            "Hook detected: function redirected to non-system image: \(path)"
        }
        static func fridaTrampolineLog(_ name: String) -> String {
            "Frida inline hook trampoline detected on: \(name)"
        }
        static func suspiciousBranch(_ name: String) -> String {
            "Suspicious unconditional branch at start of: \(name)"
        }
        static func splicedTrampoline(_ name: String, _ offset: some CustomStringConvertible) -> String {
            "Inline hook trampoline spliced mid-function in: \(name) (instruction offset \(offset))"
        }
    }

    private static let logger = SecurityLogger.security(subsystem: Constants.loggerSubsystem)
    private static let o = StringObfuscator.shared

    private static let hookedFunctionNames = [
        o.reveal([0xCE, 0xA8, 0x2F, 0x47, 0xE6, 0x3A, 0xD8, 0xBC, 0x1F, 0x1D]),
        o.reveal([0xBF, 0x61, 0xDF, 0xCF, 0x21, 0x57, 0xCC, 0xEB, 0xFA, 0x46]),
        o.reveal([0x64, 0xFC, 0x2A, 0x29, 0x9C, 0x13, 0x5B, 0x0A, 0x44, 0x88]),
        o.reveal([0x96, 0x43, 0x61, 0x2A, 0xA2, 0xE8, 0x6D, 0x89, 0xBB, 0xFE, 0xA4]),
        o.reveal([0x43, 0x35, 0x4A, 0x3A, 0x18, 0x87, 0x3C, 0xF3, 0x69, 0x76, 0x93, 0x5C, 0xBE, 0x92, 0x32, 0x05, 0x66, 0x26, 0xB2, 0xAA, 0x1C]),
        o.reveal([0xCD, 0x40, 0x98, 0x3C, 0x0B, 0x7B, 0x07, 0x1B, 0x42, 0xFA, 0xA4, 0x70, 0x88, 0x5C, 0x8E, 0x7C, 0x1F, 0x3C, 0xFE, 0x48, 0x17, 0x6B, 0xFE, 0x28]),
        o.reveal([0x23, 0xF8, 0xCE, 0xC1, 0xB0, 0xA7, 0x76, 0xA1]),
        o.reveal([0xAA, 0x43, 0xA3, 0xBA, 0x26, 0x77, 0x48, 0x1B]),
        o.reveal([0xC8, 0x31, 0x03, 0x0F, 0x37, 0x46, 0xF3, 0xAC, 0x4F, 0x18]),
        o.reveal([0xFA, 0xE0, 0x79, 0x12, 0x75, 0x6B, 0xDC, 0x16, 0x77, 0xFA, 0x0E, 0xBC, 0xB3, 0x3D, 0xEA, 0xFE]),
        o.reveal([0x82, 0x3E, 0xF0, 0x15, 0x9A, 0xBA, 0x24, 0xF1, 0xD8, 0xCF, 0x7D, 0x8D, 0x0D, 0x0D, 0x8A, 0xD2,
                  0xD0, 0xE3, 0xEB, 0x7B, 0x9C, 0x2E, 0xFB, 0x07, 0x28, 0x38, 0xDE, 0x14, 0xD2, 0x5C, 0x3E, 0x49, 0x68]),
        o.reveal([0x3F, 0x20, 0xAC, 0xF1, 0x93, 0x6D, 0xB4, 0x99, 0x74, 0xE9]),
        o.reveal([0x35, 0x8C, 0x50, 0x07, 0x4A, 0xC0, 0x0A, 0x10, 0x12, 0x91]),
        o.reveal([0x3A, 0xD1, 0x6E, 0x35, 0x0F, 0x33, 0xC2, 0xCE, 0xE3, 0x41, 0x29]),
    ]

    private static let hookedTargets = [
        o.reveal([0xE0, 0x9D, 0x26, 0x98, 0x3E, 0x17, 0xC4, 0x41, 0x23, 0x40]),
        o.reveal([0x6F, 0xC6, 0xBB, 0x48, 0xC1, 0xBB, 0x32, 0x73, 0xBE, 0x56]),
        o.reveal([0xA1, 0x7F, 0xA3, 0xB6, 0xF2, 0x5C, 0x4C, 0x3E]),
        o.reveal([0x0D, 0x2B, 0xFD, 0x65, 0x05, 0x26, 0xA5, 0x9E]),
        o.reveal([0xC0, 0x38, 0x5F, 0x86, 0x87, 0xEA, 0xF9, 0x98, 0xCF, 0xB4]),
        o.reveal([0xB6, 0x93, 0xAC, 0x0C, 0x53, 0xFA, 0x2E, 0x22, 0xE4, 0xB6]),
        o.reveal([0x8F, 0x23, 0x11, 0x81, 0x25, 0xB6, 0x7A, 0xEF, 0x73, 0xF3, 0x28, 0x55, 0x5F, 0xB4, 0x14, 0x7E]),
        o.reveal([0x59, 0x49, 0xC0, 0x60, 0x62, 0xAC, 0x68, 0x60, 0x66, 0x4D]),
        o.reveal([0xDC, 0xC4, 0x8E, 0x35, 0xBC, 0x6D, 0x95, 0x08, 0xDC, 0xE3, 0x5C]),
    ]

    private static let hookingSymbols = [
        o.reveal([0x12, 0x56, 0x36, 0x1F, 0x46, 0xAF, 0xCB, 0x0B, 0x86, 0x65, 0x9A, 0xB3, 0xF5, 0x23, 0x29, 0xE3, 0x7D, 0xCE]),  // MSHookFunction
        o.reveal([0xF8, 0x0C, 0x43, 0xA9, 0xC6, 0x36, 0xC5, 0x5A, 0xBA, 0x70, 0x09, 0xB2, 0xF0, 0x5A, 0x3C, 0xB3, 0xA6, 0xA4, 0x45]),  // MSHookMessageEx
        o.reveal([0xE8, 0xD0, 0xED, 0x13, 0x44, 0xFC, 0xC8, 0xBE, 0x8B, 0xB4, 0x5F, 0x50, 0xB6, 0xE8, 0xE1, 0x25, 0x0B, 0x98, 0xB2, 0xAB]),  // MSGetImageByName
        o.reveal([0x26, 0x8B, 0x81, 0xDC, 0x32, 0xBE, 0x81, 0xAC, 0xE7, 0x43, 0xA5, 0x1A, 0xA8, 0xBE, 0x31, 0x7B]),  // MSFindSymbol
        o.reveal([0x26, 0x30, 0x01, 0xEF, 0xB9, 0x35, 0x3B, 0x46, 0x74, 0x90, 0xD8, 0xBA, 0x03, 0x0E, 0x09, 0xD7, 0xCA, 0x67]),  // LHHookFunction
        o.reveal([0x34, 0xA1, 0xC3, 0x5A, 0x5F, 0x59, 0xA0, 0x65, 0x5C, 0xF9, 0xD7, 0xDA, 0x00, 0xBB, 0x5B]),  // LHOpenImage
        o.reveal([0x16, 0x1E, 0x5E, 0x90, 0x05, 0xCD, 0x1A, 0x24, 0x5F, 0x45, 0x3E, 0x50, 0xA1, 0x93, 0xF5, 0x8E, 0x8F, 0x36, 0x4C]),  // SubHookFunction
        o.reveal([0x7C, 0x10, 0x7E, 0x09, 0x7C, 0x47, 0x21, 0xA1, 0x1C, 0x84, 0x41, 0x5D, 0x5E, 0x95, 0xC0, 0xF0, 0x75, 0xFC, 0x24, 0x23, 0x2A]),  // SubGetImageByName
    ]

    // MARK: - Public

    public static func isFunctionHooked() -> Bool {
        return checkSystemFunctionOrigins()
            || checkHookingFrameworkSymbols()
            || checkFunctionPrologues()
    }

    public static func collectEvidence() -> [String] {
        var evidence: [String] = []

        guard let handle = dlopen(nil, RTLD_NOW) else { return evidence }
        defer { dlclose(handle) }

        for name in hookedFunctionNames {
            guard let sym = dlsym(handle, name) else { continue }
            var info = Dl_info()
            guard dladdr(sym, &info) != 0, let fname = info.dli_fname else {
                evidence.append(Constants.hookedFunction(name, redirectedTo: Constants.unknownTarget))
                continue
            }
            let imagePath = String(cString: fname)
            if !SystemImageValidator.shared.isSystemImage(imagePath) {
                evidence.append(Constants.hookedFunction(name, redirectedTo: imagePath))
            }
        }

#if arch(arm64)
        for name in hookedTargets {
            guard let sym = dlsym(handle, name) else { continue }
            let instructions = UnsafeRawPointer(sym).assumingMemoryBound(to: UInt32.self)
            let first  = instructions.pointee
            let second = instructions.advanced(by: 1).pointee

            if first == 0x58000050 && second == 0xD61F0200 {
                evidence.append(Constants.fridaTrampolineEvidence(name))
            } else if (first & 0xFC000000) == 0x14000000, isBranchToUnknownCode(instructions) {
                evidence.append(Constants.prologuePatchEvidence(name))
            }
        }
#endif

        return evidence
    }

    private static func isBranchToUnknownCode(_ instructions: UnsafePointer<UInt32>) -> Bool {
        let offset = Int(Int32(bitPattern: instructions.pointee << 6) >> 6) * 4
        let target = UnsafeRawPointer(instructions).advanced(by: offset)
        var info = Dl_info()
        guard dladdr(target, &info) != 0, let fname = info.dli_fname else { return true }
        return !SystemImageValidator.shared.isSystemImage(String(cString: fname))
    }

    // MARK: - Check: Hooking framework symbols (Substrate, libhooker, substitute)

    private static func checkHookingFrameworkSymbols() -> Bool {
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        for name in hookingSymbols {
            if dlsym(rtldDefault, name) != nil {
                logger.warning(Constants.hookingSymbol(SecurityLogger.redact(name)))
                return true
            }
        }
        return false
    }

    // MARK: - Check: System function validation

    private static func checkSystemFunctionOrigins() -> Bool {
        guard let handle = dlopen(nil, RTLD_NOW) else { return false }
        defer { dlclose(handle) }

        for name in hookedFunctionNames {
            guard let sym = dlsym(handle, name) else { continue }

            var info = Dl_info()
            guard dladdr(sym, &info) != 0, let fname = info.dli_fname else {
                logger.warning(Constants.couldNotResolveImage)
                return true
            }

            let imagePath = String(cString: fname)
            if !SystemImageValidator.shared.isSystemImage(imagePath) {
                logger.warning(Constants.redirectedToNonSystem(SecurityLogger.redact(imagePath)))
                return true
            }
        }

        return false
    }

    private static func checkFunctionPrologues() -> Bool {
#if arch(arm64)
        guard let handle = dlopen(nil, RTLD_NOW) else { return false }
        defer { dlclose(handle) }

        let scanWindow = 16

        for name in hookedTargets {
            guard let sym = dlsym(handle, name) else { continue }

            let instructions = UnsafeRawPointer(sym).assumingMemoryBound(to: UInt32.self)
            let first  = instructions.pointee
            let second = instructions.advanced(by: 1).pointee

            if first == 0x58000050 && second == 0xD61F0200 {
                logger.warning(Constants.fridaTrampolineLog(SecurityLogger.redact(name)))
                return true
            }

            if (first & 0xFC000000) == 0x14000000, isBranchToUnknownCode(instructions) {
                logger.warning(Constants.suspiciousBranch(SecurityLogger.redact(name)))
                return true
            }

            for offset in 1..<scanWindow {
                let a = instructions.advanced(by: offset).pointee
                let b = instructions.advanced(by: offset + 1).pointee
                if a == 0x58000050 && b == 0xD61F0200 {
                    logger.warning(Constants.splicedTrampoline(SecurityLogger.redact(name), offset))
                    return true
                }
            }
        }
#endif
        return false
    }
}
