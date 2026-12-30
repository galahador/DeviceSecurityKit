//
//  FridaDetector.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 26/04/2026.
//

import Foundation
import Darwin
import MachO

final class FridaDetector {

    private static let logger = SecurityLogger.security(subsystem: "FridaDetector")
    private static let o = StringObfuscator.shared
    private static let cacheQueue = DispatchQueue(label: "com.devicesecuritykit.frida.cache", attributes: .concurrent)
    private static var _portCheckCache: (date: Date, result: Bool, processCount: Int)?

    public static var portCheckCacheInterval: TimeInterval = 5

    public static let defaultPorts: [UInt16] = [27042, 27043, 27044, 27045, 1337]

    private static let fridaMarker = o.reveal([0xB5, 0x86, 0x62, 0x8B, 0xC1, 0x43, 0x5E, 0x71, 0x94])
    private static let fridaSymbols = [
        o.reveal([0x16, 0xD4, 0x14, 0x33, 0x0B, 0xAC, 0xBC, 0x5A, 0x22, 0xBB, 0x4F, 0xBB, 0x98, 0x6C, 0x51, 0xFF, 0x13, 0x0F, 0x28, 0xAA]),          // frida_agent_main
        o.reveal([0xE9, 0xFB, 0xAB, 0xCB, 0x3B, 0x09, 0xBB, 0xDF, 0x13, 0x90, 0x6C, 0xAE, 0x89, 0xC0, 0x8F, 0x9E, 0x73, 0x21, 0x3A, 0x07, 0x42])     // gum_init_embedded
    ]
    private static let fridaThreadNames = [
        o.reveal([0x24, 0x40, 0x42, 0xA4, 0x2B, 0x6B, 0x3B, 0x7F, 0x04, 0x97, 0x2A, 0x68, 0x4D, 0xCA, 0x70]),
        o.reveal([0x3B, 0x0F, 0x29, 0x8E, 0x45, 0xE7, 0x2E, 0x38, 0x5E, 0xA4, 0x02, 0xDB, 0x41, 0xC7])
    ]
    private static let gadgetDylibName = o.reveal([0x5C, 0xCA, 0x21, 0x9A, 0x1A, 0x55, 0xE9, 0xC7, 0x03, 0xFE, 0xCA, 0x95, 0x4D, 0x5D, 0x92, 0x60, 0xFF, 0xE1, 0x22, 0x53, 0x1F])
    private static let gadgetMarkers = [
        o.reveal([0x75, 0x09, 0x1F, 0x37, 0x4A, 0xD5, 0xDA, 0xF7, 0x25, 0x0E, 0x64, 0x5F, 0x94]),                      // libgadget
        o.reveal([0x81, 0x76, 0x1D, 0x6C, 0xDC, 0x04, 0xAB, 0xEA, 0xC5, 0xED, 0x72, 0x45, 0x8E, 0x91, 0x96, 0x9D]),    // frida-gadget
        o.reveal([0x39, 0x99, 0xC1, 0x20, 0x47, 0x30, 0x10, 0x8E, 0x32, 0x1F, 0x45, 0xEC, 0x7E, 0xC5, 0x53]),          // fridagadget
    ]
    private static let configMarkers = [
        o.reveal([0x59, 0x01, 0xF8, 0x70, 0xBE, 0x0A, 0xD7, 0x34, 0xCE, 0x05, 0x52, 0xD2, 0x8E, 0x57, 0xA1, 0xED, 0xE8]), // gadget.config
        o.reveal([0x40, 0xB6, 0xAB, 0xA0, 0x10, 0x26, 0x81, 0xAB, 0x76, 0xFE, 0x42, 0x19, 0xA7, 0xB7]),                   // .config.so
    ]
    private static let localhostAddress = inet_addr(o.reveal([0xA4, 0x4D, 0x21, 0x93, 0xB7, 0xBD, 0xCF, 0xF5, 0xB4, 0x6B, 0x1F, 0x17, 0x77]))

    private static func loadedImagePaths() -> [String] {
        (0..<_dyld_image_count()).compactMap { index in
            _dyld_get_image_name(index).map { String(cString: $0) }
        }
    }

    // MARK: - Public
    public static func isFridaDetected(portScanEnabled: Bool = true, ports: [UInt16]? = nil) -> Bool {
        let images = loadedImagePaths()
        return checkLoadedLibraries(images)
            || checkFridaSymbols()
            || checkGadgetArtifacts(images)
            || checkFridaGadgetDylibSignature(images)
            || !fridaThreadEvidence().isEmpty
            || checkFridaServerFilesystemArtifacts()
            || (portScanEnabled && checkFridaPort(ports: ports ?? defaultPorts))
    }

    public static func collectEvidence(portScanEnabled: Bool = true, ports: [UInt16]? = nil) -> [String] {
        var evidence: [String] = []

        let images = loadedImagePaths()
        for path in images where path.lowercased().contains(fridaMarker) {
            evidence.append("loadedLibrary(\"\(path)\")")
        }

        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        for symbol in fridaSymbols {
            if dlsym(rtldDefault, symbol) != nil {
                evidence.append("fridaSymbol(\"\(symbol)\")")
            }
        }

        if portScanEnabled {
            let portsToScan = ports ?? defaultPorts
            let ipAddr = localhostAddress
            if ipAddr != in_addr_t(0xFFFF_FFFF) {
                for port in portsToScan {
                    if isPortOpen(port, ipAddr: ipAddr) {
                        evidence.append("openPort(\(port))")
                    }
                }
            }
        }

        evidence.append(contentsOf: fridaThreadEvidence())

        if checkFridaGadgetDylibSignature(images) {
            evidence.append("fridaGadgetDylibSignature")
        }

        if checkGadgetArtifacts(images) {
            evidence.append("fridaGadgetArtifact")
        }

        for path in fridaServerArtifactPaths where FileManager.default.fileExists(atPath: path) {
            evidence.append("fridaServerFilesystemArtifact(\"\(path)\")")
        }

        return evidence
    }

    static func isFridaThreadName(_ name: String) -> Bool {
        fridaThreadNames.contains { name.contains($0) }
    }

    static func fridaThreadEvidence() -> [String] {
#if targetEnvironment(simulator)
        return []
#else
        var threads: thread_act_array_t?
        var count: mach_msg_type_number_t = 0
        guard task_threads(mach_task_self_, &threads, &count) == KERN_SUCCESS, let threads else { return [] }
        defer {
            for index in 0..<Int(count) { mach_port_deallocate(mach_task_self_, threads[index]) }
            vm_deallocate(mach_task_self_, vm_address_t(UInt(bitPattern: threads)), vm_size_t(Int(count) * MemoryLayout<thread_t>.size))
        }
        var evidence: [String] = []
        for index in 0..<Int(count) {
            var info = thread_extended_info()
            var infoCount = mach_msg_type_number_t(MemoryLayout<thread_extended_info>.size / MemoryLayout<integer_t>.size)
            let result = withUnsafeMutablePointer(to: &info) {
                $0.withMemoryRebound(to: integer_t.self, capacity: Int(infoCount)) {
                    thread_info(threads[index], thread_flavor_t(THREAD_EXTENDED_INFO), $0, &infoCount)
                }
            }
            guard result == KERN_SUCCESS else { continue }
            let name = withUnsafeBytes(of: &info.pth_name) { raw in
                String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
            }
            if isFridaThreadName(name) { evidence.append("fridaThread(\"\(name)\")") }
        }
        return evidence
#endif
    }

    // MARK: - Private
    private static func checkLoadedLibraries(_ images: [String]) -> Bool {
        guard images.contains(where: { $0.lowercased().contains(fridaMarker) }) else { return false }
        logger.warning("Frida library detected in loaded images")
        return true
    }

    private static func checkFridaSymbols() -> Bool {
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)

        for symbol in fridaSymbols {
            if dlsym(rtldDefault, symbol) != nil {
                logger.warning("Frida symbol present in process memory")
                return true
            }
        }
        return false
    }

    // The generic "frida" marker in `checkLoadedLibraries` misses Gadget
    private static func checkGadgetArtifacts(_ images: [String]) -> Bool {
        return checkGadgetLoadedImages(images) || checkGadgetConfigArtifacts()
    }

    /// Filesystem locations dropped by the `re.frida.server` jailbreak tweak / frida-server binary.
    private static let fridaServerArtifactPaths: [String] = [
        o.reveal([0xF2, 0x5F, 0x05, 0x6C, 0x0C, 0xF1, 0xE2, 0x97, 0x1F, 0x9E, 0xC8, 0xF2, 0xAE, 0x6C, 0x53, 0x62, 0xBA, 0x97, 0xF2, 0xCF, 0xDF, 0x4A, 0xD4, 0x5B, 0xFE, 0xB5, 0x97, 0x40, 0x71, 0xE9, 0x1D, 0xB9, 0x7D, 0xFD, 0x1F, 0x72, 0xA3, 0x07, 0xD0, 0xFA, 0x1A, 0x8D, 0x59, 0xE7, 0x34, 0xD7, 0x84, 0x32]), // /Library/LaunchDaemons/re.frida.server.plist
        o.reveal([0x29, 0xB0, 0x79, 0xC9, 0xA0, 0x8F, 0xEA, 0xE0, 0x9E, 0xF3, 0x06, 0x89, 0x77, 0xD0, 0x5A, 0x85, 0xC4, 0xFB, 0xF1, 0x28, 0x0C, 0x67, 0xF8, 0xAB, 0xD9, 0x4A]), // /usr/sbin/frida-server
        o.reveal([0x28, 0x0F, 0xD5, 0xD6, 0x22, 0x32, 0xB2, 0x61, 0xD4, 0xED, 0xF9, 0xD3, 0x74, 0x5C, 0x84, 0x6C, 0xE8, 0xCB]), // /usr/lib/frida
    ]

    private static func checkFridaGadgetDylibSignature(_ images: [String]) -> Bool {
        for path in images {
            let basename = (path as NSString).lastPathComponent.lowercased()
            if basename == gadgetDylibName {
                logger.warning("FridaGadget.dylib signature detected in loaded images: \(SecurityLogger.redact(path))")
                return true
            }
        }
        return false
    }

    private static func checkFridaServerFilesystemArtifacts() -> Bool {
        let fm = FileManager.default
        for path in fridaServerArtifactPaths {
            if fm.fileExists(atPath: path) {
                logger.warning("frida-server filesystem artifact detected: \(SecurityLogger.redact(path))")
                return true
            }
        }
        return false
    }

    private static func checkGadgetLoadedImages(_ images: [String]) -> Bool {
        for image in images {
            let name = image.lowercased()
            for marker in gadgetMarkers {
                if name.contains(marker) {
                    logger.warning("Frida Gadget library detected in loaded images: \(SecurityLogger.redact(name))")
                    return true
                }
            }
        }
        return false
    }

    private static func checkGadgetConfigArtifacts() -> Bool {
        guard let resourcePath = Bundle.main.resourcePath else { return false }
        let fm = FileManager.default
        guard let enumerator = fm.enumerator(atPath: resourcePath) else { return false }

        let scanLimit = 2000
        var scanned = 0
        for case let item as String in enumerator {
            scanned += 1
            if scanned > scanLimit { break }

            let lower = item.lowercased()
            for marker in configMarkers {
                if lower.contains(marker) {
                    logger.warning("Frida Gadget config artifact detected in app bundle: \(SecurityLogger.redact(item))")
                    return true
                }
            }
        }
        return false
    }

    private static func checkFridaPort(ports: [UInt16]) -> Bool {
        let now = Date()
        let currentProcessCount = getProcessCount()

        let cached: Bool? = cacheQueue.sync(flags: .barrier) {
            if let entry = _portCheckCache,
               now.timeIntervalSince(entry.date) < portCheckCacheInterval,
               entry.processCount == currentProcessCount {
                return entry.result
            }
            return nil
        }
        if let cached { return cached }

        let result = performPortCheck(ports: ports)
        cacheQueue.sync(flags: .barrier) {
            _portCheckCache = (now, result, currentProcessCount)
        }
        return result
    }

    private static func getProcessCount() -> Int {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0]
        var size: Int = 0
        guard sysctl(&mib, 4, nil, &size, nil, 0) == 0 else { return -1 }
        return size / MemoryLayout<kinfo_proc>.stride
    }

    private static func performPortCheck(ports: [UInt16]) -> Bool {
        let ipAddr = localhostAddress
        guard ipAddr != in_addr_t(0xFFFF_FFFF) else { return false }

        for port in ports {
            if isPortOpen(port, ipAddr: ipAddr) {
                logger.warning("Frida server detected: open port on localhost")
                return true
            }
        }
        return false
    }

    private static func isPortOpen(_ port: UInt16, ipAddr: in_addr_t) -> Bool {
        let sock = socket(AF_INET, SOCK_STREAM, 0)
        guard sock >= 0 else { return false }
        defer { close(sock) }

        let flags = fcntl(sock, F_GETFL, 0)
        guard flags != -1 else { return false }
        _ = fcntl(sock, F_SETFL, flags | O_NONBLOCK)

        var addr = sockaddr_in()
        addr.sin_len         = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family      = sa_family_t(AF_INET)
        addr.sin_port        = port.bigEndian
        addr.sin_addr.s_addr = ipAddr

        let result = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }

        if result == 0 { return true }
        guard result < 0 && errno == EINPROGRESS else { return false }

        var pfd = pollfd(fd: sock, events: Int16(POLLOUT | POLLERR), revents: 0)
        let ready = poll(&pfd, 1, 50)
        guard ready > 0 else { return false }

        var soError: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(sock, SOL_SOCKET, SO_ERROR, &soError, &len) == 0 else { return false }

        return soError == 0
    }
}
