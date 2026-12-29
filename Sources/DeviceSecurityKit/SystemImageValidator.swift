//
//  SystemImageValidator.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 08/06/2026.
//

import Foundation

internal struct SystemImageValidator {

    private struct Constants {
        static let privatePrefix = "/private"
        static let privateVarPrefix = "/private/var/"
        static let pathSeparator = "/"
        static let listSeparator: Character = ":"
        static let developerPrefix = "/Developer/"
        static let runtimeRoot = "/RuntimeRoot"
    }

    internal static let shared = SystemImageValidator()

    private let systemPrefixes: [String]

    private init() {
        let o = StringObfuscator.shared
        systemPrefixes = [
            o.reveal([0xA9, 0xBE, 0x53, 0x9D, 0xDE, 0x11, 0x60, 0x66, 0xDC, 0x8A, 0x87, 0xDC, 0xEC]),
            o.reveal([0x62, 0x2E, 0x26, 0x13, 0x48, 0x9F, 0xA6, 0xE7, 0x29, 0xAB, 0x7D, 0xD1, 0x63, 0x9D, 0x63, 0x58, 0xBB, 0x06, 0x9C, 0x39]),
            o.reveal([0x28, 0x24, 0x55, 0xF6, 0x2D, 0xFB, 0x67, 0xF1, 0x82, 0x24, 0xAF, 0x48, 0x6F, 0x99, 0x76, 0x40, 0x75, 0x29, 0x95]),
        ]
    }

    internal func isSystemImage(_ path: String) -> Bool {
        let normalized = normalizedImagePath(path)
        return systemPrefixes.contains { normalized.hasPrefix($0) }
    }

    internal func pathRelativeToAppBundle(_ path: String) -> String? {
        func strip(_ p: String) -> String { p.hasPrefix(Constants.privateVarPrefix) ? String(p.dropFirst(Constants.privatePrefix.count)) : p }
        let bundle = strip(Bundle.main.bundlePath) + Constants.pathSeparator
        let candidate = strip(path)
        return candidate.hasPrefix(bundle) ? String(candidate.dropFirst(bundle.count)) : nil
    }

    internal func isBenignDyldValue(_ value: String) -> Bool {
        value.split(separator: Constants.listSeparator).map(String.init).allSatisfy { entry in
            isSystemImage(entry) || entry.hasPrefix(Constants.developerPrefix) || pathRelativeToAppBundle(entry) != nil
        }
    }

    internal func normalizedImagePath(_ path: String) -> String {
#if targetEnvironment(simulator)
        if let range = path.range(of: Constants.runtimeRoot) {
            return String(path[range.upperBound...])
        }
#endif
        return path
    }
}
