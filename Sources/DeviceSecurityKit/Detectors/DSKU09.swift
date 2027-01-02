//
//  DSKU09.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 26/04/2026.
//

import Foundation
import DSKStaticAnalysis

final class DSKU09 {

    private static let logger = SecurityLogger.security(subsystem: "DSKU09")

    private static let analyzer: AppBundleAnalyzer? = try? AppBundleAnalyzer(bundlePath: Bundle.main.bundlePath)

    // MARK: - Public

    static func bundleIdentifierMismatch(expected: String?, actual: String?) -> Bool {
        guard let expected, !expected.isEmpty else { return false }
        return actual != expected
    }

    public static func isIntegrityCompromised(expectedTeamID: String? = nil) -> Bool {
        return checkCodeSignaturePresence()
            || checkCodeResourcesHashes()
            || checkMachOCodeSignature()
            || checkProvisioningProfile(expectedTeamID: expectedTeamID)
    }

    // MARK: - Check 1: _CodeSignature/CodeResources must be present

    private static func checkCodeSignaturePresence() -> Bool {
#if targetEnvironment(simulator)
        return false
#else
        guard let analyzer, analyzer.hasCodeResourcesFile() else {
            logger.warning("Code signature missing: _CodeSignature/CodeResources not found")
            return true
        }
        return false
#endif
    }

    // MARK: - Check 2: Validate file hashes against CodeResources

    private static let hashCache = LockedState<(stamp: [Int], mismatches: [String])?>(nil)

    private static func cachedHashMismatches(_ analyzer: AppBundleAnalyzer) -> [String] {
        var stamp: [Int] = []
        for relativePath in analyzer.defaultCriticalFiles() + ["_CodeSignature/CodeResources"] {
            var info = stat()
            guard stat(analyzer.bundlePath + "/" + relativePath, &info) == 0 else {
                stamp.append(-1)
                continue
            }
            stamp += [Int(info.st_size), info.st_mtimespec.tv_sec, info.st_mtimespec.tv_nsec]
        }

        return hashCache.withLock { cache in
            if let cache, cache.stamp == stamp { return cache.mismatches }
            let mismatches = analyzer.codeResourcesHashMismatches()
            cache = (stamp, mismatches)
            return mismatches
        }
    }

    private static func checkCodeResourcesHashes() -> Bool {
#if targetEnvironment(simulator)
        return false
#else
        guard let analyzer else { return false }

        let mismatches = cachedHashMismatches(analyzer)
        if !mismatches.isEmpty {
            logger.warning("Hash mismatch for \(SecurityLogger.redact(mismatches.joined(separator: ","))) — file(s) have been modified")
            return true
        }
        return false
#endif
    }

    // MARK: - Check 3: Mach-O LC_CODE_SIGNATURE load command

    private static let signatureCache = LockedState<(stamp: [Int], value: Bool)?>(nil)
    private static let profileCache = LockedState<(stamp: [Int], value: [String: Any]?)?>(nil)

    private static func fileStamp(_ path: String) -> [Int] {
        var info = stat()
        guard stat(path, &info) == 0 else { return [-1] }
        return [Int(info.st_size), info.st_mtimespec.tv_sec, info.st_mtimespec.tv_nsec]
    }

    private static func cachedHasMachOCodeSignature(_ analyzer: AppBundleAnalyzer) -> Bool {
        let stamp = fileStamp(analyzer.executablePath)
        if let cached = signatureCache.withLock({ $0 }), cached.stamp == stamp {
            return cached.value
        }
        let value = analyzer.hasMachOCodeSignature()
        signatureCache.withLock { $0 = (stamp, value) }
        return value
    }

    private static func cachedProvisioningProfile(_ analyzer: AppBundleAnalyzer) -> [String: Any]? {
        let stamp = fileStamp(analyzer.bundlePath + "/embedded.mobileprovision")
        if let cached = profileCache.withLock({ $0 }), cached.stamp == stamp {
            return cached.value
        }
        let value = analyzer.provisioningProfile()
        profileCache.withLock { $0 = (stamp, value) }
        return value
    }

    private static func checkMachOCodeSignature() -> Bool {
#if targetEnvironment(simulator)
        return false
#else
        guard let analyzer else { return false }

        if !cachedHasMachOCodeSignature(analyzer) {
            logger.warning("LC_CODE_SIGNATURE load command missing — binary may be re-signed or stripped")
            return true
        }
        return false
#endif
    }

    // MARK: - Provisioning profile
    private static func checkProvisioningProfile(expectedTeamID: String?) -> Bool {
#if targetEnvironment(simulator)
        return false
#else
        guard let analyzer else { return false }

        guard let plist = cachedProvisioningProfile(analyzer) else {
            return false
        }

        // Team ID check
        if let expected = expectedTeamID {
            guard let teamIDs = plist["TeamIdentifier"] as? [String], !teamIDs.isEmpty else {
                logger.warning("TeamIdentifier missing from provisioning profile")
                return true
            }
            guard teamIDs.contains(expected) else {
                logger.warning("Team ID mismatch: expected \(SecurityLogger.redact(expected)), found \(SecurityLogger.redact(teamIDs.joined(separator: ",")))")
                return true
            }
        }

        if let bundleID = Bundle.main.bundleIdentifier,
           let entitlements = plist["Entitlements"] as? [String: Any],
           let appID = entitlements["application-identifier"] as? String {
            let isWildcard = appID.hasSuffix(".*")
            let matchesBundleID = appID.hasSuffix(".\(bundleID)")
            if !isWildcard && !matchesBundleID {
                logger.warning("App identifier mismatch: profile has \(SecurityLogger.redact(appID)), bundle is \(SecurityLogger.redact(bundleID))")
                return true
            }
        }

        return false
#endif
    }
}
