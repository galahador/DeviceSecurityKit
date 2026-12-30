//
//  ExecutableEncryptionDetector.swift
//  DeviceSecurityKit
//
//  Created by tBug on 30/12/2026.
//

import Foundation
import MachO

internal enum ExecutableEncryptionDetector {

    private static let encryptionInfo: UInt32 = 0x21
    private static let encryptionInfo64: UInt32 = 0x2C

    static func evidence(cryptID: UInt32?, source: InstallSource) -> [String]? {
        guard source == .appStore || source == .testFlight, cryptID == 0 else { return nil }
        return ["executableNotEncrypted"]
    }

    private static let cachedCryptID: UInt32? = mainExecutableCryptID()

    static func collectEvidence() -> [String]? {
        evidence(cryptID: cachedCryptID, source: InstallSourceDetector.cached)
    }

    static func mainExecutableCryptID() -> UInt32? {
        guard let header = _dyld_get_image_header(0) else { return nil }
        let base = UnsafeRawPointer(header)
        let magic = base.load(as: UInt32.self)
        guard magic == MH_MAGIC_64 else { return nil }
        let machHeader = base.load(as: mach_header_64.self)
        var cursor = base.advanced(by: MemoryLayout<mach_header_64>.size)
        var remaining = min(Int(machHeader.sizeofcmds), 65_536)
        for _ in 0..<machHeader.ncmds {
            guard remaining >= 8 else { return nil }
            let command = cursor.load(as: UInt32.self)
            let size = Int(cursor.load(fromByteOffset: 4, as: UInt32.self))
            guard size >= 8, size <= remaining else { return nil }
            if command == encryptionInfo64 || command == encryptionInfo, size >= 20 {
                return cursor.load(fromByteOffset: 16, as: UInt32.self)
            }
            cursor = cursor.advanced(by: size)
            remaining -= size
        }
        return nil
    }
}
