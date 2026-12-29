//
//  SignatureUpdateManager.swift
//  DeviceSecurityKit
//
//  Created by Petar Lemajic on 08/06/2026.
//

import Foundation
import CryptoKit

public enum SignatureCategory: String, Codable, CaseIterable, Sendable {
    case jailbreakPaths
    case jailbreakEnvVars
    case jailbreakURLSchemes
    case jailbreakTestPaths
    case jailbreakAntiDetectionMarkers
    case debuggerProcessNames
    case debuggerEnvVars
    case emulatorPaths
    case emulatorEnvVars
    case reverseEngineeringLibraries
    case reverseEngineeringEnvVars
}

public struct SignatureManifest: Codable, Equatable, Sendable {
    public let version: Int
    public let entries: [SignatureCategory: [String]]
    
    public init(version: Int, entries: [SignatureCategory: [String]]) {
        self.version = version
        self.entries = entries
    }
}

public enum SignatureUpdateError: Error, Sendable, Equatable {
    case notConfigured
    case invalidSignature
    case badResponse
    case staleManifest
}

public final class SignatureUpdateManager: @unchecked Sendable {
    
    public static let shared = SignatureUpdateManager()
    
    private struct Envelope: Codable {
        let payload: Data
        let signature: Data
    }
    
    private let stateQueue = DispatchQueue(
        label: "com.devicesecuritykit.signatureupdate",
        attributes: .concurrent
    )
    
    private var _publicKeyRaw: Data?
    private var _manifest: SignatureManifest?
    
    private let cacheURL: URL? = {
        guard let dir = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first else {
            return nil
        }
        return dir.appendingPathComponent("com.devicesecuritykit.signature-manifest.json")
    }()
    
    private static let maxManifestBytes = 1_048_576

    private init() {}
    
    public var currentManifest: SignatureManifest? {
        stateQueue.sync { _manifest }
    }
    
    public func entries(for category: SignatureCategory) -> [String] {
        stateQueue.sync { _manifest?.entries[category] ?? [] }
    }
    
    @discardableResult
    public func configure(publicKey: Curve25519.Signing.PublicKey) -> Self {
        let rawKey = publicKey.rawRepresentation
        stateQueue.sync(flags: .barrier) {
            _publicKeyRaw = rawKey
        }
        loadCachedManifestIfValid(publicKey: publicKey)
        return self
    }
    
    @discardableResult
    public func update(from url: URL, urlSession: URLSession = .shared) async throws -> SignatureManifest {
        guard let publicKey = currentPublicKey() else {
            throw SignatureUpdateError.notConfigured
        }
        
        let (data, response) = try await urlSession.data(from: url)
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            throw SignatureUpdateError.badResponse
        }
        guard data.count <= Self.maxManifestBytes else { throw SignatureUpdateError.badResponse }
        let manifest = try verifyAndDecode(data, publicKey: publicKey)

        let accepted = stateQueue.sync(flags: .barrier) { () -> Bool in
            if let current = _manifest, manifest.version < current.version { return false }
            _manifest = manifest
            return true
        }
        guard accepted else { throw SignatureUpdateError.staleManifest }
        cache(rawEnvelope: data)
        
        return manifest
    }
    
    // MARK: - Private
    private func currentPublicKey() -> Curve25519.Signing.PublicKey? {
        guard let raw = stateQueue.sync(execute: { _publicKeyRaw }) else { return nil }
        return try? Curve25519.Signing.PublicKey(rawRepresentation: raw)
    }
    
    private func verifyAndDecode(_ envelopeData: Data, publicKey: Curve25519.Signing.PublicKey) throws -> SignatureManifest {
        let envelope = try JSONDecoder().decode(Envelope.self, from: envelopeData)
        
        guard publicKey.isValidSignature(envelope.signature, for: envelope.payload) else {
            throw SignatureUpdateError.invalidSignature
        }
        
        return try JSONDecoder().decode(SignatureManifest.self, from: envelope.payload)
    }
    
    private func loadCachedManifestIfValid(publicKey: Curve25519.Signing.PublicKey) {
        guard let cacheURL, let data = try? Data(contentsOf: cacheURL) else { return }
        guard let manifest = try? verifyAndDecode(data, publicKey: publicKey) else { return }
        
        stateQueue.sync(flags: .barrier) {
            if let current = _manifest, manifest.version < current.version { return }
            _manifest = manifest
        }
    }
    
    private func cache(rawEnvelope data: Data) {
        guard let cacheURL else { return }
        try? data.write(to: cacheURL, options: .atomic)
    }
}
