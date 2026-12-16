//
//  AttestationKeyStoreTests.swift
//  DeviceSecurityKitTests
//
//  Created by Petar Lemajic on 16/12/2026.
//

import XCTest
@testable import DeviceSecurityKit

final class AttestationKeyStoreTests: XCTestCase {

    override func tearDown() {
        AttestationKeyStore.shared.clear()
        super.tearDown()
    }

    func testLoad_whenEmpty_returnsNil() {
        AttestationKeyStore.shared.clear()
        XCTAssertNil(AttestationKeyStore.shared.load())
    }

    func testSaveAndLoad_roundTrips() throws {
        try XCTSkipUnless(AttestationKeyStore.shared.isKeychainAvailable(), "Keychain unavailable in this test environment (missing entitlement)")

        AttestationKeyStore.shared.save(.init(keyId: "key-1", attested: false))
        XCTAssertEqual(AttestationKeyStore.shared.load(), .init(keyId: "key-1", attested: false))

        AttestationKeyStore.shared.save(.init(keyId: "key-1", attested: true))
        XCTAssertEqual(AttestationKeyStore.shared.load(), .init(keyId: "key-1", attested: true))
    }

    func testClear_removesKey() throws {
        try XCTSkipUnless(AttestationKeyStore.shared.isKeychainAvailable(), "Keychain unavailable in this test environment (missing entitlement)")

        AttestationKeyStore.shared.save(.init(keyId: "key-2", attested: true))
        AttestationDetector.resetKey()
        XCTAssertNil(AttestationKeyStore.shared.load())
    }

    func testGenerateAssertion_withoutAttestedKey_failsWithoutCrashing() {
        let exp = expectation(description: "completion")
        AttestationDetector.generateAssertion(clientDataHash: Data(repeating: 1, count: 32)) { result in
            if case .success = result { XCTFail("Expected failure without an attested key") }
            exp.fulfill()
        }
        wait(for: [exp], timeout: 2.0)
    }
}
