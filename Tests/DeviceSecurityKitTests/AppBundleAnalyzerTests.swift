//
//  AppBundleAnalyzerTests.swift
//  DeviceSecurityKitTests
//
//  Created by Petar Lemajic on 16/12/2026.
//

import XCTest
import CryptoKit
@testable import DeviceSecurityKit
import DSKStaticAnalysis

final class AppBundleAnalyzerTests: XCTestCase {

    private var bundleURL: URL!

    override func setUpWithError() throws {
        bundleURL = FileManager.default.temporaryDirectory.appendingPathComponent("analyzer-\(UUID().uuidString).app")
        try FileManager.default.createDirectory(at: bundleURL.appendingPathComponent("_CodeSignature"), withIntermediateDirectories: true)
        let info: [String: Any] = ["CFBundleExecutable": "app"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
            .write(to: bundleURL.appendingPathComponent("Info.plist"))
        try Data("binary".utf8).write(to: bundleURL.appendingPathComponent("app"))
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: bundleURL)
    }

    private func writeCodeResources(files2: [String: Any]?) throws {
        var plist: [String: Any] = [:]
        if let files2 { plist["files2"] = files2 }
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            .write(to: bundleURL.appendingPathComponent("_CodeSignature/CodeResources"))
    }

    private func hash(of name: String) throws -> Data {
        Data(SHA256.hash(data: try Data(contentsOf: bundleURL.appendingPathComponent(name))))
    }

    func testMissingCodeResourcesIsReportedAsMismatch() throws {
        let analyzer = try AppBundleAnalyzer(bundlePath: bundleURL.path)
        XCTAssertEqual(analyzer.codeResourcesHashMismatches(), ["_CodeSignature/CodeResources"])
    }

    func testMissingFiles2IsReportedAsMismatch() throws {
        try writeCodeResources(files2: nil)
        let analyzer = try AppBundleAnalyzer(bundlePath: bundleURL.path)
        XCTAssertEqual(analyzer.codeResourcesHashMismatches(), ["_CodeSignature/CodeResources"])
    }

    func testMatchingHashPasses() throws {
        try writeCodeResources(files2: ["Info.plist": ["hash2": try hash(of: "Info.plist")]])
        let analyzer = try AppBundleAnalyzer(bundlePath: bundleURL.path)
        XCTAssertTrue(analyzer.codeResourcesHashMismatches(criticalFiles: ["Info.plist"]).isEmpty)
    }

    func testDeletedFileWithEntryIsReportedAsMismatch() throws {
        try writeCodeResources(files2: ["Info.plist": ["hash2": try hash(of: "Info.plist")]])
        let analyzer = try AppBundleAnalyzer(bundlePath: bundleURL.path)
        try FileManager.default.removeItem(at: bundleURL.appendingPathComponent("Info.plist"))
        XCTAssertEqual(analyzer.codeResourcesHashMismatches(criticalFiles: ["Info.plist"]), ["Info.plist"])
    }

    func testExplicitCriticalFileWithoutEntryIsReportedAsMismatch() throws {
        try writeCodeResources(files2: [:])
        let analyzer = try AppBundleAnalyzer(bundlePath: bundleURL.path)
        XCTAssertEqual(analyzer.codeResourcesHashMismatches(criticalFiles: ["Info.plist"]), ["Info.plist"])
    }

    func testDefaultListSkipsFilesWithoutEntry() throws {
        try writeCodeResources(files2: [:])
        let analyzer = try AppBundleAnalyzer(bundlePath: bundleURL.path)
        XCTAssertTrue(analyzer.codeResourcesHashMismatches().isEmpty)
    }

    func testNonMachOExecutableDoesNotMatchCodeDirectory() throws {
        let analyzer = try AppBundleAnalyzer(bundlePath: bundleURL.path)
        XCTAssertFalse(analyzer.executableMatchesCodeDirectory())
    }
}
