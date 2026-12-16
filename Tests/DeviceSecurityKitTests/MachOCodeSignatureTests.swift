//
//  MachOCodeSignatureTests.swift
//  DeviceSecurityKitTests
//
//  Created by Petar Lemajic on 16/12/2026.
//

import XCTest
import DSKStaticAnalysis

final class MachOCodeSignatureTests: XCTestCase {

    private func der(_ tag: UInt8, _ content: Data) -> Data {
        var out = Data([tag])
        if content.count < 0x80 {
            out.append(UInt8(content.count))
        } else {
            out.append(contentsOf: [0x82, UInt8(content.count >> 8), UInt8(content.count & 0xFF)])
        }
        return out + content
    }

    private func name(_ label: String) -> Data {
        der(0x30, der(0x04, Data(label.utf8)))
    }

    private func certificate(subject: String, issuer: String) -> Data {
        let tbs = der(0x30,
                      der(0xA0, der(0x02, Data([2])))
                      + der(0x02, Data([1]))
                      + der(0x30, der(0x06, Data([1])))
                      + name(issuer)
                      + der(0x30, Data())
                      + name(subject))
        return der(0x30, tbs + der(0x30, Data()) + der(0x03, Data([0])))
    }

    private func cms(certificates: [Data]) -> Data {
        let signedData = der(0x30,
                             der(0x02, Data([1]))
                             + der(0x31, Data())
                             + der(0x30, der(0x06, Data([1])))
                             + der(0xA0, certificates.reduce(Data(), +)))
        return der(0x30, der(0x06, Data([1])) + der(0xA0, signedData))
    }

    func testLeafCertificate_isChosenByChainNotByPosition() {
        let root = certificate(subject: "root", issuer: "root")
        let intermediate = certificate(subject: "intermediate", issuer: "root")
        let leaf = certificate(subject: "leaf", issuer: "intermediate")

        XCTAssertEqual(MachOCodeSignature.leafCertificate(fromCMS: cms(certificates: [root, intermediate, leaf])), leaf)
        XCTAssertEqual(MachOCodeSignature.leafCertificate(fromCMS: cms(certificates: [leaf, intermediate, root])), leaf)
    }

    func testLeafCertificate_singleCertificate() {
        let only = certificate(subject: "only", issuer: "only")
        XCTAssertEqual(MachOCodeSignature.leafCertificate(fromCMS: cms(certificates: [only])), only)
    }

    func testLeafCertificate_garbageReturnsNil() {
        XCTAssertNil(MachOCodeSignature.leafCertificate(fromCMS: Data([0x30, 0x02, 0x01])))
    }

    func testReadDER_rejectsLengthPastEnd() {
        var pos = 0
        XCTAssertNil(MachOCodeSignature.readDER(Data([0x04, 0x05, 0x01]), at: &pos))
    }

    func testFindCodeSignature_fatBinaryOffsetIsRelativeToFile() {
        func be32(_ value: UInt32) -> [UInt8] { withUnsafeBytes(of: value.bigEndian, Array.init) }
        func le32(_ value: UInt32) -> [UInt8] { withUnsafeBytes(of: value.littleEndian, Array.init) }

        let sliceStart = 0x4000
        var bytes = [UInt8](repeating: 0, count: sliceStart + 0x200)
        let fatHeader = be32(0xCAFEBABE) + be32(1) + be32(0x0100000C) + be32(0) + be32(UInt32(sliceStart)) + be32(0x200) + be32(14)
        bytes.replaceSubrange(0..<fatHeader.count, with: fatHeader)

        let machHeader = le32(0xFEEDFACF) + le32(0x0100000C) + le32(0) + le32(2) + le32(1) + le32(16) + le32(0) + le32(0)
        let command = le32(0x1D) + le32(16) + le32(0x100) + le32(0x40)
        bytes.replaceSubrange(sliceStart..<(sliceStart + machHeader.count), with: machHeader)
        bytes.replaceSubrange((sliceStart + machHeader.count)..<(sliceStart + machHeader.count + command.count), with: command)

        let location = MachOCodeSignature.findCodeSignature(in: Data(bytes))
        XCTAssertEqual(location?.offset, sliceStart + 0x100)
        XCTAssertEqual(location?.sliceStart, sliceStart)
        XCTAssertEqual(location?.size, 0x40)
    }
}
