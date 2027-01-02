//
//  DeviceIdentityTests.swift
//  DeviceSecurityKitTests
//
//  Created by Petar Lemajic on 29/12/2026.
//

import XCTest
@testable import DeviceSecurityKit

final class DeviceIdentityTests: XCTestCase {

    private var store: InstallIdentityStore!
    private var keychain: String?
    private var keychainUnavailable = false
    private var marker: String?
    private var rotations = 0
    private var keyBytes = Data([1, 2, 3])

    override func setUp() {
        keychain = nil
        keychainUnavailable = false
        marker = nil
        rotations = 0
        store = InstallIdentityStore(
            keychainID: { [unowned self] in keychainUnavailable ? .unavailable : keychain.map { .found($0) } ?? .missing },
            saveKeychainID: { [unowned self] in keychain = $0; return true },
            clearKeychain: { [unowned self] in keychain = nil },
            marker: { [unowned self] in marker },
            setMarker: { [unowned self] in marker = $0 },
            clearMarker: { [unowned self] in marker = nil }
        )
    }

    private func makeIdentity() -> DeviceIdentity {
        DeviceIdentity(store: store, publicKey: { [unowned self] in keyBytes }, onRotate: { [unowned self] in rotations += 1 })
    }

    func testFreshInstall_createsIDWithoutRotation() throws {
        let binding = try makeIdentity().binding()
        XCTAssertFalse(binding.installID.isEmpty)
        XCTAssertEqual(rotations, 0)
        XCTAssertTrue(binding.isDigestValid)
    }

    func testBinding_isStableAcrossCalls() throws {
        let identity = makeIdentity()
        XCTAssertEqual(try identity.binding(), try identity.binding())
        XCTAssertEqual(rotations, 0)
    }

    func testReinstall_markerLostButKeychainSurvives_rotates() throws {
        let first = try makeIdentity().binding()
        marker = nil
        let second = try makeIdentity().binding()
        XCTAssertNotEqual(first.installID, second.installID)
        XCTAssertEqual(rotations, 1)
    }

    func testRestoredToNewDevice_markerWithoutKeychain_rotates() throws {
        let first = try makeIdentity().binding()
        keychain = nil
        let second = try makeIdentity().binding()
        XCTAssertNotEqual(first.installID, second.installID)
        XCTAssertEqual(rotations, 1)
    }

    func testLockedKeychain_throwsWithoutRotating() throws {
        let identity = makeIdentity()
        let first = try identity.binding()
        keychainUnavailable = true
        XCTAssertThrowsError(try makeIdentity().binding()) { XCTAssertEqual($0 as? DeviceIdentityError, .storageUnavailable) }
        keychainUnavailable = false
        XCTAssertEqual(try identity.binding().installID, first.installID)
        XCTAssertEqual(try makeIdentity().binding().installID, first.installID)
        XCTAssertEqual(rotations, 0)
    }

    func testBinding_isCachedUntilReset() throws {
        let identity = makeIdentity()
        let first = try identity.binding()
        keyBytes = Data([9, 9, 9])
        XCTAssertEqual(try identity.binding().secureEnclavePublicKey, first.secureEnclavePublicKey)
        identity.reset()
        XCTAssertNotEqual(try identity.binding().secureEnclavePublicKey, first.secureEnclavePublicKey)
    }

    func testReset_rotatesAndIssuesNewID() throws {
        let identity = makeIdentity()
        let first = try identity.binding()
        identity.reset()
        XCTAssertEqual(rotations, 1)
        XCTAssertNotEqual(first.installID, try identity.binding().installID)
    }

    func testDigest_changesWithInstallIDOrKey() {
        let a = DeviceIdentityBinding(installID: "a", secureEnclavePublicKey: Data([1]), isHardwareBacked: false)
        let b = DeviceIdentityBinding(installID: "b", secureEnclavePublicKey: Data([1]), isHardwareBacked: false)
        let c = DeviceIdentityBinding(installID: "a", secureEnclavePublicKey: Data([2]), isHardwareBacked: false)
        XCTAssertNotEqual(a.digest, b.digest)
        XCTAssertNotEqual(a.digest, c.digest)
    }

    func testAttestationChallenge_dependsOnNonceAndBinding() {
        let a = DeviceIdentityBinding(installID: "a", secureEnclavePublicKey: Data([1]), isHardwareBacked: false)
        let b = DeviceIdentityBinding(installID: "b", secureEnclavePublicKey: Data([1]), isHardwareBacked: false)
        XCTAssertNotEqual(a.attestationChallenge(serverNonce: Data([9])), a.attestationChallenge(serverNonce: Data([8])))
        XCTAssertNotEqual(a.attestationChallenge(serverNonce: Data([9])), b.attestationChallenge(serverNonce: Data([9])))
        XCTAssertEqual(a.attestationChallenge(serverNonce: Data([9])).count, 32)
    }

    func testTamperedBinding_failsDigestCheck() throws {
        let good = DeviceIdentityBinding(installID: "a", secureEnclavePublicKey: Data([1]), isHardwareBacked: false)
        var json = try XCTUnwrap(try JSONSerialization.jsonObject(with: JSONEncoder().encode(good)) as? [String: Any])
        json["installID"] = "evil"
        let tampered = try JSONDecoder().decode(DeviceIdentityBinding.self, from: JSONSerialization.data(withJSONObject: json))
        XCTAssertFalse(tampered.isDigestValid)
    }

    func testSignedReport_embedsConsistentIdentity() throws {
        let signer = try? DSKU12.shared.publicKeyData()
        try XCTSkipIf(signer == nil, "Keychain unavailable in this test environment (missing entitlement)")
        let identity = DeviceIdentity(store: store,
                                      publicKey: { try DSKU12.shared.publicKeyData() },
                                      onRotate: {})
        let report = try identity.sign(.secure, nonce: "n1")
        XCTAssertTrue(report.isIdentityConsistent())
        XCTAssertEqual(try report.nonce(), "n1")
        XCTAssertEqual(try report.identity()?.secureEnclavePublicKey, report.publicKey)
    }

    func testUnboundReport_isNotIdentityConsistent() throws {
        try XCTSkipIf((try? DSKU12.shared.publicKeyData()) == nil, "Keychain unavailable in this test environment (missing entitlement)")
        let report = try DSKU12.shared.sign(.secure, nonce: "n2")
        XCTAssertNil(try report.identity())
        XCTAssertFalse(report.isIdentityConsistent())
    }

    func testInstallChange_firstLaunchIsNotADeviceChange() throws {
        let identity = makeIdentity()
        XCTAssertEqual(try identity.installChange(), .firstLaunch)
        XCTAssertNil(DeviceChangeDetector.collectEvidence(identity: identity))
    }

    func testInstallChange_consistentRelaunchReportsNone() throws {
        _ = try makeIdentity().binding()
        let relaunched = makeIdentity()
        XCTAssertEqual(try relaunched.installChange(), .none)
        XCTAssertEqual(rotations, 0)
    }

    func testInstallChange_markerWithoutKeychainMeansMovedToNewDevice() throws {
        marker = "restored-from-backup"
        let identity = makeIdentity()
        XCTAssertEqual(try identity.installChange(), .movedToNewDevice)
        XCTAssertEqual(DeviceChangeDetector.collectEvidence(identity: identity), ["installMovedToNewDevice"])
        XCTAssertEqual(rotations, 1)
        XCTAssertEqual(try identity.installChange(), .movedToNewDevice)
        XCTAssertEqual(rotations, 1)
    }

    func testInstallChange_keychainWithoutMarkerIsAReinstallNotADeviceChange() throws {
        keychain = "left-over-from-previous-install"
        let identity = makeIdentity()
        XCTAssertEqual(try identity.installChange(), .reinstalled)
        XCTAssertNil(DeviceChangeDetector.collectEvidence(identity: identity))
    }

    func testInstallChange_differentMarkerAndKeychainIsInconsistent() throws {
        marker = "a"
        keychain = "b"
        let identity = makeIdentity()
        XCTAssertEqual(DeviceChangeDetector.collectEvidence(identity: identity), ["installIdentityInconsistent"])
    }

    func testInstallChange_unavailableKeychainReportsNothing() {
        keychainUnavailable = true
        XCTAssertNil(DeviceChangeDetector.collectEvidence(identity: makeIdentity()))
    }

    func testSecureEnclaveDetector_reportsOnlyWhenUnavailableOnDevice() {
#if targetEnvironment(simulator)
        XCTAssertNil(SecureEnclaveDetector.collectEvidence(isAvailable: false))
#else
        XCTAssertEqual(SecureEnclaveDetector.collectEvidence(isAvailable: false), ["secureEnclaveUnavailable"])
        XCTAssertNil(SecureEnclaveDetector.collectEvidence(isAvailable: true))
#endif
    }

    func testNewSignals_areOffByDefaultAndOnInAll() {
        XCTAssertFalse(DeviceSecurityConfiguration.default.isEnabled(.deviceChanged))
        XCTAssertFalse(DeviceSecurityConfiguration.default.isEnabled(.missingSecureEnclave))
        XCTAssertTrue(DeviceSecurityConfiguration.all.isEnabled(.deviceChanged))
        XCTAssertTrue(DeviceSecurityConfiguration.all.isEnabled(.missingSecureEnclave))
        XCTAssertEqual(SecurityThreat.missingSecureEnclave.severity, .medium)
        XCTAssertEqual(SecurityThreat.deviceChanged.severity, .low)
    }
}
