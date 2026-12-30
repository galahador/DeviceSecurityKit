//
//  IntegrityAnchors.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation
import Security

public struct IntegrityAnchors: Equatable, Sendable {
    public let bundleID: String?
    public let teamID: String?
    public let certificateHash: String?

    public var configSnippet: String {
        var lines = ["DeviceSecurityConfiguration.production"]
        if let bundleID { lines.append("    .withExpectedBundleID(\"\(bundleID)\")") }
        if let teamID { lines.append("    .withExpectedTeamID(\"\(teamID)\")") }
        if let certificateHash { lines.append("    .withAntiRepackagingCheck(true, expectedCertificateHash: \"\(certificateHash)\")") }
        return lines.joined(separator: "\n")
    }

    public static func current() -> IntegrityAnchors {
        IntegrityAnchors(bundleID: Bundle.main.bundleIdentifier,
                         teamID: currentTeamID(),
                         certificateHash: RepackagingDetector.currentCertificateHash())
    }

    static func teamID(fromAccessGroup group: String) -> String? {
        guard let prefix = group.split(separator: ".").first, prefix.count == 10 else { return nil }
        return String(prefix)
    }

    private static func currentTeamID() -> String? {
        let account = "com.devicesecuritykit.anchors.probe"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecReturnAttributes as String: true
        ]
        var result: AnyObject?
        var status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            var add = query
            add[kSecValueData as String] = Data()
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(add as CFDictionary, &result)
        }
        defer { SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: account] as CFDictionary) }
        guard status == errSecSuccess,
              let attributes = result as? [String: Any],
              let group = attributes[kSecAttrAccessGroup as String] as? String else { return nil }
        return teamID(fromAccessGroup: group)
    }
}
