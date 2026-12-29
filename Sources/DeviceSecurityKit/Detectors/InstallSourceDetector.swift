//
//  InstallSourceDetector.swift
//  DeviceSecurityKit
//
//  Created by tBug on 29/12/2026.
//

import Foundation

public enum InstallSource: String, Codable, CaseIterable, Sendable {
    case appStore
    case testFlight
    case development
    case adHocOrEnterprise
    case trollStore
    case sideloaded
    case simulator

    public var isTrusted: Bool { self == .appStore || self == .testFlight }
}

internal enum InstallSourceDetector {

    static func classify(profile: [String: Any]?, receiptName: String?, receiptExists: Bool, trollStoreMarker: Bool) -> InstallSource {
        if let profile {
            if profile["ProvisionsAllDevices"] as? Bool == true { return .adHocOrEnterprise }
            let entitlements = profile["Entitlements"] as? [String: Any]
            return entitlements?["get-task-allow"] as? Bool == true ? .development : .adHocOrEnterprise
        }
        if receiptExists { return receiptName == "sandboxReceipt" ? .testFlight : .appStore }
        return trollStoreMarker ? .trollStore : .sideloaded
    }

    static let cached: InstallSource = current()

    static func current() -> InstallSource {
#if targetEnvironment(simulator)
        return .simulator
#else
        let bundlePath = Bundle.main.bundlePath
        let receipt = Bundle.main.appStoreReceiptURL
        return classify(
            profile: embeddedProfile(at: bundlePath + "/embedded.mobileprovision"),
            receiptName: receipt?.lastPathComponent,
            receiptExists: receipt.map { FileManager.default.fileExists(atPath: $0.path) } ?? false,
            trollStoreMarker: FileManager.default.fileExists(atPath: bundlePath + "/_TrollStore")
        )
#endif
    }

    static func collectEvidence(allowed: Set<InstallSource> = [.appStore, .testFlight]) -> [String]? {
        evidence(for: cached, allowed: allowed)
    }

    static func evidence(for source: InstallSource, allowed: Set<InstallSource>) -> [String]? {
        guard source != .simulator, !allowed.contains(source) else { return nil }
        return ["installSource(\"\(source.rawValue)\")"]
    }

    static func embeddedProfile(at path: String) -> [String: Any]? {
        guard let data = FileManager.default.contents(atPath: path),
              let start = data.range(of: Data("<?xml".utf8)),
              let end = data.range(of: Data("</plist>".utf8)),
              start.lowerBound < end.upperBound else { return nil }
        let plist = data.subdata(in: start.lowerBound..<end.upperBound)
        return (try? PropertyListSerialization.propertyList(from: plist, options: [], format: nil)) as? [String: Any]
    }
}
