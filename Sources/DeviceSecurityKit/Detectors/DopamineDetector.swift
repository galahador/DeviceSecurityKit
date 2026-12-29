//
//  DopamineDetector.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation
import Darwin
import MachO

internal enum DopamineDetector {

    private static let uuidMarker = Data("DOPA".utf8)

    static func isDopamineUUID(_ uuid: Data?) -> Bool {
        guard let uuid, uuid.count == 16 else { return false }
        return uuid.starts(with: uuidMarker)
    }

    private static let cachedEvidence: [String] = {
#if targetEnvironment(simulator)
        return []
#else
        return isDopamineUUID(loadedDyldUUID()) ? ["dopamineDyldMarker"] : []
#endif
    }()

    static func collectEvidence() -> [String] { cachedEvidence }

    static func uuid(inHeaderOfSize totalSize: Int, header: UnsafeRawPointer) -> Data? {
        let machHeader = header.assumingMemoryBound(to: mach_header_64.self).pointee
        guard machHeader.magic == MH_MAGIC_64 else { return nil }
        var cursor = header.advanced(by: MemoryLayout<mach_header_64>.size)
        var remaining = min(Int(machHeader.sizeofcmds), totalSize, 65_536)
        for _ in 0..<machHeader.ncmds {
            guard remaining >= MemoryLayout<load_command>.size else { return nil }
            let command = cursor.assumingMemoryBound(to: load_command.self).pointee
            guard command.cmdsize >= MemoryLayout<load_command>.size, Int(command.cmdsize) <= remaining else { return nil }
            if command.cmd == UInt32(LC_UUID) {
                guard command.cmdsize >= MemoryLayout<uuid_command>.size else { return nil }
                var bytes = cursor.assumingMemoryBound(to: uuid_command.self).pointee.uuid
                return withUnsafeBytes(of: &bytes) { Data($0) }
            }
            cursor = cursor.advanced(by: Int(command.cmdsize))
            remaining -= Int(command.cmdsize)
        }
        return nil
    }

    private static func loadedDyldUUID() -> Data? {
        var info = task_dyld_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_dyld_info_data_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_DYLD_INFO), $0, &count)
            }
        }
        guard result == KERN_SUCCESS,
              let images = UnsafePointer<dyld_all_image_infos>(bitPattern: UInt(info.all_image_info_addr)),
              let header = images.pointee.dyldImageLoadAddress else { return nil }
        let machHeader = UnsafeRawPointer(header).assumingMemoryBound(to: mach_header_64.self).pointee
        return uuid(inHeaderOfSize: MemoryLayout<mach_header_64>.size + Int(machHeader.sizeofcmds), header: UnsafeRawPointer(header))
    }
}
