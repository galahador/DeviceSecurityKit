//
//  MachOCodeSignature.swift
//  DSKStaticAnalysis
//

import Foundation
import CommonCrypto
import MachO

public enum MachOCodeSignature {
    
    private static let csMagicEmbeddedSignature: UInt32 = 0xFADE0CC0
    private static let csMagicBlobWrapper: UInt32 = 0xFADE0B01
    private static let csMagicCodeDirectory: UInt32 = 0xFADE0C02
    
    public struct CSLocation {
        public let offset: Int
        public let size: Int
        public let sliceStart: Int
    }
    
    public static func hasCodeSignatureLoadCommand(_ data: Data) -> Bool {
        return findCodeSignature(in: data) != nil
    }
    
    public static func findCodeSignature(in data: Data) -> CSLocation? {
        return data.withUnsafeBytes { rawBuffer -> CSLocation? in
            guard rawBuffer.count >= MemoryLayout<mach_header_64>.size else { return nil }
            
            var machOStart = 0
            
            let fatMagic = rawBuffer.loadUnaligned(as: UInt32.self)
            if fatMagic == FAT_MAGIC || fatMagic == FAT_CIGAM {
                let nArch = UInt32(bigEndian: rawBuffer.loadUnaligned(fromByteOffset: 4, as: UInt32.self))
                for i in 0..<Int(nArch) {
                    let archOff = 8 + i * MemoryLayout<fat_arch>.size
                    guard archOff + MemoryLayout<fat_arch>.size <= rawBuffer.count else { return nil }
                    let cputype = Int32(bigEndian: rawBuffer.loadUnaligned(fromByteOffset: archOff, as: Int32.self))
                    if cputype == CPU_TYPE_ARM64 {
                        machOStart = Int(UInt32(bigEndian: rawBuffer.loadUnaligned(fromByteOffset: archOff + 8, as: UInt32.self)))
                        break
                    }
                }
            }
            
            guard machOStart + MemoryLayout<mach_header_64>.size <= rawBuffer.count else { return nil }
            
            let magic = rawBuffer.loadUnaligned(fromByteOffset: machOStart, as: UInt32.self)
            guard magic == MH_MAGIC_64 else { return nil }
            
            let ncmds = rawBuffer.loadUnaligned(fromByteOffset: machOStart + 16, as: UInt32.self)
            var cmdOffset = machOStart + MemoryLayout<mach_header_64>.size
            
            for _ in 0..<ncmds {
                guard cmdOffset + 8 <= rawBuffer.count else { return nil }
                let cmd = rawBuffer.loadUnaligned(fromByteOffset: cmdOffset, as: UInt32.self)
                let cmdsize = rawBuffer.loadUnaligned(fromByteOffset: cmdOffset + 4, as: UInt32.self)
                guard cmdsize >= 8 else { return nil }
                
                if cmd == UInt32(LC_CODE_SIGNATURE) {
                    guard cmdOffset + 16 <= rawBuffer.count else { return nil }
                    let dataoff = rawBuffer.loadUnaligned(fromByteOffset: cmdOffset + 8, as: UInt32.self)
                    let datasize = rawBuffer.loadUnaligned(fromByteOffset: cmdOffset + 12, as: UInt32.self)
                    return CSLocation(offset: machOStart + Int(dataoff), size: Int(datasize), sliceStart: machOStart)
                }
                
                cmdOffset += Int(cmdsize)
            }
            
            return nil
        }
    }
    
    public static func findCMSBlob(in data: Data, csOffset: Int, csSize: Int) -> Data? {
        return data.withUnsafeBytes { rawBuffer -> Data? in
            let csEnd = csOffset + csSize
            guard csEnd <= rawBuffer.count, csOffset + 12 <= rawBuffer.count else { return nil }
            
            let magic = UInt32(bigEndian: rawBuffer.loadUnaligned(fromByteOffset: csOffset, as: UInt32.self))
            guard magic == csMagicEmbeddedSignature else { return nil }
            
            let count = UInt32(bigEndian: rawBuffer.loadUnaligned(fromByteOffset: csOffset + 8, as: UInt32.self))
            
            for i in 0..<Int(count) {
                let indexOffset = csOffset + 12 + i * 8
                guard indexOffset + 8 <= rawBuffer.count else { return nil }
                
                let blobRelOffset = Int(UInt32(bigEndian: rawBuffer.loadUnaligned(fromByteOffset: indexOffset + 4, as: UInt32.self)))
                let blobAbs = csOffset + blobRelOffset
                guard blobAbs + 8 <= rawBuffer.count else { continue }
                
                let blobMagic = UInt32(bigEndian: rawBuffer.loadUnaligned(fromByteOffset: blobAbs, as: UInt32.self))
                let blobLength = Int(UInt32(bigEndian: rawBuffer.loadUnaligned(fromByteOffset: blobAbs + 4, as: UInt32.self)))
                
                if blobMagic == csMagicBlobWrapper {
                    let cmsStart = blobAbs + 8
                    let cmsEnd = blobAbs + blobLength
                    guard cmsEnd <= rawBuffer.count, cmsStart < cmsEnd,
                          let base = rawBuffer.baseAddress else { return nil }
                    return Data(bytes: base.advanced(by: cmsStart), count: cmsEnd - cmsStart)
                }
            }
            
            return nil
        }
    }
    
    public static func executableMatchesCodeDirectory(_ data: Data) -> Bool {
        guard let cs = findCodeSignature(in: data) else { return false }
        return data.withUnsafeBytes { raw -> Bool in
            func be32(_ offset: Int) -> Int? {
                guard offset >= 0, offset + 4 <= raw.count else { return nil }
                return Int(UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self)))
            }
            guard be32(cs.offset) == Int(csMagicEmbeddedSignature), let blobCount = be32(cs.offset + 8) else { return false }
            var directory: Int?
            for i in 0..<min(blobCount, 64) {
                let index = cs.offset + 12 + i * 8
                if be32(index) == 0, let relative = be32(index + 4) {
                    directory = cs.offset + relative
                    break
                }
            }
            guard let cd = directory, be32(cd) == Int(csMagicCodeDirectory),
                  let hashOffset = be32(cd + 16), let slotCount = be32(cd + 28), let codeLimit = be32(cd + 32),
                  cd + 40 <= raw.count else { return false }
            let hashSize = Int(raw[cd + 36])
            let hashType = Int(raw[cd + 37])
            let pageShift = Int(raw[cd + 39])
            guard hashType == 2, hashSize == Int(CC_SHA256_DIGEST_LENGTH), pageShift < 31,
                  cs.sliceStart + codeLimit <= raw.count else { return false }
            let pageSize = pageShift == 0 ? codeLimit : 1 << pageShift
            guard pageSize > 0, (codeLimit + pageSize - 1) / pageSize == slotCount,
                  cd + hashOffset + slotCount * hashSize <= raw.count else { return false }
            for page in 0..<slotCount {
                let start = cs.sliceStart + page * pageSize
                let end = min(start + pageSize, cs.sliceStart + codeLimit)
                let expected = Data(raw[(cd + hashOffset + page * hashSize)..<(cd + hashOffset + (page + 1) * hashSize)])
                if sha256(Data(raw[start..<end])) != expected { return false }
            }
            return true
        }
    }

    public static func leafCertificate(fromCMS cms: Data) -> Data? {
        var pos = 0
        
        guard let _ = readDER(cms, at: &pos, expectTag: 0x30) else { return nil } // ContentInfo SEQUENCE
        guard let _ = readDER(cms, at: &pos, expectTag: 0x06) else { return nil } // OID
        guard let _ = readDER(cms, at: &pos, expectTag: 0xA0) else { return nil } // [0] EXPLICIT
        guard let _ = readDER(cms, at: &pos, expectTag: 0x30) else { return nil } // SignedData SEQUENCE
        guard let _ = readDER(cms, at: &pos, expectTag: 0x02) else { return nil } // version INTEGER
        
        guard let digestAlgs = readDER(cms, at: &pos, expectTag: 0x31) else { return nil } // digestAlgorithms SET
        pos = digestAlgs.elementEnd
        
        guard let contentInfo = readDER(cms, at: &pos, expectTag: 0x30) else { return nil } // encapContentInfo
        pos = contentInfo.elementEnd

        guard let certificates = readDER(cms, at: &pos, expectTag: 0xA0) else { return nil }

        var candidates: [(der: Data, subject: Data, issuer: Data)] = []
        while pos < certificates.contentEnd {
            let certStart = pos
            guard let cert = readDER(cms, at: &pos, expectTag: 0x30) else { break }
            pos = cert.elementEnd
            let der = cms.subdata(in: certStart..<cert.elementEnd)
            if let names = subjectAndIssuer(ofCertificate: der) {
                candidates.append((der, names.subject, names.issuer))
            }
        }

        let leaf = candidates.first { candidate in
            !candidates.contains { $0.issuer == candidate.subject && $0.der != candidate.der }
        } ?? candidates.first
        return leaf?.der
    }

    static func subjectAndIssuer(ofCertificate der: Data) -> (subject: Data, issuer: Data)? {
        var pos = 0
        guard readDER(der, at: &pos, expectTag: 0x30) != nil,
              readDER(der, at: &pos, expectTag: 0x30) != nil else { return nil }
        if pos < der.count, der[pos] == 0xA0 {
            guard let version = readDER(der, at: &pos, expectTag: 0xA0) else { return nil }
            pos = version.elementEnd
        }
        guard readDER(der, at: &pos, expectTag: 0x02) != nil,
              let algorithm = readDER(der, at: &pos, expectTag: 0x30) else { return nil }
        pos = algorithm.elementEnd
        let issuerStart = pos
        guard let issuer = readDER(der, at: &pos, expectTag: 0x30) else { return nil }
        pos = issuer.elementEnd
        guard let validity = readDER(der, at: &pos, expectTag: 0x30) else { return nil }
        pos = validity.elementEnd
        let subjectStart = pos
        guard let subject = readDER(der, at: &pos, expectTag: 0x30) else { return nil }
        return (der.subdata(in: subjectStart..<subject.elementEnd), der.subdata(in: issuerStart..<issuer.elementEnd))
    }
    
    public static func leafCertificateSHA256Hex(executableData data: Data) -> String? {
        guard let cs = findCodeSignature(in: data) else { return nil }
        guard let cmsBytes = findCMSBlob(in: data, csOffset: cs.offset, csSize: cs.size) else { return nil }
        guard let leafCertBytes = leafCertificate(fromCMS: cmsBytes) else { return nil }
        return sha256Hex(leafCertBytes)
    }
    
    // MARK: - Minimal DER Reader
    
    public struct DERElement {
        public let tag: UInt8
        public let contentStart: Int
        public let contentLength: Int
        public var contentEnd: Int { contentStart + contentLength }
        public var elementEnd: Int { contentStart + contentLength }
    }
    
    public static func readDER(_ data: Data, at pos: inout Int, expectTag: UInt8? = nil) -> DERElement? {
        guard pos < data.count else { return nil }
        let tag = data[pos]
        if let expected = expectTag, tag != expected { return nil }
        pos += 1
        
        guard pos < data.count else { return nil }
        let firstLenByte = data[pos]
        pos += 1
        
        var length: Int
        if firstLenByte & 0x80 == 0 {
            length = Int(firstLenByte)
        } else {
            let numBytes = Int(firstLenByte & 0x7F)
            guard numBytes > 0, numBytes <= 4, pos + numBytes <= data.count else { return nil }
            length = 0
            for _ in 0..<numBytes {
                length = (length << 8) | Int(data[pos])
                pos += 1
            }
        }
        
        let contentStart = pos
        guard contentStart + length <= data.count else { return nil }
        
        let isConstructed = (tag & 0x20) != 0
        if !isConstructed {
            pos = contentStart + length
        }
        
        return DERElement(tag: tag, contentStart: contentStart, contentLength: length)
    }
    
    // MARK: - Hashing
    public static func sha256Hex(_ data: Data) -> String {
        var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { buffer in
            _ = CC_SHA256(buffer.baseAddress, CC_LONG(buffer.count), &hash)
        }
        return hash.map { String(format: "%02x", $0) }.joined()
    }
    
    public static func sha256(_ data: Data) -> Data {
        var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { buffer in
            _ = CC_SHA256(buffer.baseAddress, CC_LONG(buffer.count), &hash)
        }
        return Data(hash)
    }
}
