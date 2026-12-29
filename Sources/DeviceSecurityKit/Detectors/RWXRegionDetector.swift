//
//  RWXRegionDetector.swift
//  DeviceSecurityKit
//
//  Created by tBug on 30/12/2026.
//

import Foundation
import Darwin

internal enum RWXRegionDetector {

    static func isReadWriteExecute(_ protection: Int32) -> Bool {
        let all = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE
        return protection & all == all
    }

    static func collectEvidence(limit: Int = 4) -> [String] {
#if targetEnvironment(simulator)
        return []
#else
        var evidence: [String] = []
        var address: vm_address_t = 0
        var depth: natural_t = 0
        var steps = 0
        while evidence.count < limit, steps < 20_000 {
            steps += 1
            var size: vm_size_t = 0
            var info = vm_region_submap_info_data_64_t()
            var count = mach_msg_type_number_t(MemoryLayout<vm_region_submap_info_data_64_t>.size / MemoryLayout<Int32>.size)
            let result = withUnsafeMutablePointer(to: &info) {
                $0.withMemoryRebound(to: Int32.self, capacity: Int(count)) {
                    vm_region_recurse_64(mach_task_self_, &address, &size, &depth, $0, &count)
                }
            }
            guard result == KERN_SUCCESS else { break }
            if info.is_submap != 0 {
                depth += 1
                continue
            }
            if isReadWriteExecute(info.protection) {
                evidence.append("rwxRegion(\(String(address, radix: 16)))")
            }
            let (next, overflow) = address.addingReportingOverflow(size)
            guard !overflow, size > 0 else { break }
            address = next
        }
        return evidence
#endif
    }
}
