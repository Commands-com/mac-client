import CryptoKit
import Foundation

public enum GatewayError: LocalizedError {
    case invalidResponse(String)
    case http(Int, String)
    case signedOut
    case security(String)
    case timeout

    public var errorDescription: String? {
        switch self {
        case .invalidResponse(let message), .security(let message): return message
        case .http(let status, let message): return "Commands.com (\(status)): \(message)"
        case .signedOut: return "Sign in to Commands.com to continue."
        case .timeout: return "The agent did not respond in time."
        }
    }
}

/// The existing gateway's wire contract; all keys remain in native process memory.
public enum RelayCrypto {
    public static let pqSuite = "mlkem768-mldsa65-ed25519-aes256gcm-v2"

    public struct Keys: Sendable {
        public let clientToAgent: SymmetricKey
        public let agentToClient: SymmetricKey
        public let control: SymmetricKey
    }

    /// The representation stays in process memory and never enters a relay frame.
    /// Storing opaque bytes keeps the surrounding runtime usable on macOS 14;
    /// only the guarded operations reference CryptoKit's macOS 26 types.
    public struct PQPrivateKey: Sendable {
        public let publicRaw: Data
        private let privateRepresentation: Data

        public init() throws {
            guard #available(macOS 26.0, *) else { throw unavailablePostQuantum() }
            let key = try MLKEM768.PrivateKey()
            publicRaw = key.publicKey.rawRepresentation
            privateRepresentation = key.integrityCheckedRepresentation
        }

        public func decapsulate(ciphertext: String) throws -> SymmetricKey {
            guard #available(macOS 26.0, *) else { throw unavailablePostQuantum() }
            let bytes = try decodeCanonicalBase64(ciphertext, count: 1088, label: "ML-KEM ciphertext")
            let key = try MLKEM768.PrivateKey(integrityCheckedRepresentation: privateRepresentation)
            return try key.decapsulate(bytes)
        }
    }

    public struct PQEncapsulation: Sendable {
        public let ciphertext: String
        public let sharedSecret: SymmetricKey
    }

    public static func requirePostQuantumSupport() throws {
        guard #available(macOS 26.0, *) else { throw unavailablePostQuantum() }
    }

    private static func unavailablePostQuantum() -> GatewayError {
        .security("Post-quantum relay encryption requires macOS 26 or later. This connection cannot fall back to legacy encryption.")
    }

    public static func decodeCanonicalBase64(_ text: String, count: Int, label: String) throws -> Data {
        // Check encoded size before allocating or invoking cryptography. Exact
        // re-encoding rejects whitespace, alternate padding and nonzero pad bits.
        guard text.utf8.count == ((count + 2) / 3) * 4,
              let bytes = Data(base64Encoded: text), bytes.count == count,
              bytes.base64EncodedString() == text else {
            throw GatewayError.security("Invalid \(label).")
        }
        return bytes
    }

    public static func encapsulatePQ(publicKey: String) throws -> PQEncapsulation {
        guard #available(macOS 26.0, *) else { throw unavailablePostQuantum() }
        let bytes = try decodeCanonicalBase64(publicKey, count: 1184, label: "ML-KEM public key")
        let key = try MLKEM768.PublicKey(rawRepresentation: bytes)
        let result = try key.encapsulate()
        return PQEncapsulation(ciphertext: result.encapsulated.base64EncodedString(), sharedSecret: result.sharedSecret)
    }

    /// Length prefixes make every identity and context field unambiguous. The
    /// fixed suite is signed too, so a v2 handshake cannot be relabeled as v1.
    public static func transcriptV2(sessionID: String, handshakeID: String, deviceID: String,
                                    conversationID: String?, clientKey: String, nonce: String,
                                    kemCiphertext: String, edIdentity: String, pqIdentity: String) throws -> Data {
        _ = try decodeCanonicalBase64(clientKey, count: 1184, label: "ML-KEM public key")
        _ = try decodeCanonicalBase64(nonce, count: 16, label: "client nonce")
        _ = try decodeCanonicalBase64(kemCiphertext, count: 1088, label: "ML-KEM ciphertext")
        _ = try decodeCanonicalBase64(edIdentity, count: 32, label: "Ed25519 identity")
        _ = try decodeCanonicalBase64(pqIdentity, count: 1952, label: "ML-DSA identity")
        let fields = ["commands.com/gateway/handshake/v2", pqSuite, sessionID, handshakeID,
                      deviceID, conversationID ?? "", clientKey, nonce, kemCiphertext, edIdentity, pqIdentity]
        var transcript = Data()
        for field in fields {
            let bytes = Data(field.utf8)
            guard let count = UInt32(exactly: bytes.count) else { throw GatewayError.security("Handshake field is too large.") }
            var size = count.bigEndian
            withUnsafeBytes(of: &size) { transcript.append(contentsOf: $0) }
            transcript.append(bytes)
        }
        return Data(SHA512.hash(data: transcript))
    }

    public static func keysV2(sharedSecret: SymmetricKey, transcript: Data) throws -> Keys {
        guard sharedSecret.bitCount == 256, transcript.count == 64 else { throw GatewayError.security("Invalid post-quantum key schedule input.") }
        let material = HKDF<SHA256>.deriveKey(inputKeyMaterial: sharedSecret, salt: transcript,
            info: Data(("commands.com/gateway/v2/e2ee/" + pqSuite).utf8), outputByteCount: 96)
        let bytes = material.withUnsafeBytes { Data($0) }
        return Keys(clientToAgent: SymmetricKey(data: bytes[0..<32]),
                    agentToClient: SymmetricKey(data: bytes[32..<64]),
                    control: SymmetricKey(data: bytes[64..<96]))
    }

    public static func verifyPQ(identity: String, signature: String, transcript: Data) throws {
        guard #available(macOS 26.0, *) else { throw unavailablePostQuantum() }
        let keyBytes = try decodeCanonicalBase64(identity, count: 1952, label: "ML-DSA identity")
        let signatureBytes = try decodeCanonicalBase64(signature, count: 3309, label: "ML-DSA signature")
        guard transcript.count == 64 else { throw GatewayError.security("Invalid post-quantum transcript.") }
        let key = try MLDSA65.PublicKey(rawRepresentation: keyBytes)
        guard key.isValidSignature(signatureBytes, for: transcript) else {
            throw GatewayError.security("Post-quantum agent identity verification failed.")
        }
    }

    public static func transcript(sessionID: String, handshakeID: String, clientKey: String,
                                  nonce: String, agentKey: String) -> Data {
        Data(SHA256.hash(data: Data("\(sessionID)|\(handshakeID)|\(clientKey)|\(nonce)|\(agentKey)".utf8)))
    }

    public static func keys(privateKey: Curve25519.KeyAgreement.PrivateKey,
                            peerKey: String, transcript: Data) throws -> Keys {
        guard let raw = Data(base64Encoded: peerKey), raw.count == 32 else {
            throw GatewayError.security("Invalid agent exchange key.")
        }
        let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: raw)
        let secret = try privateKey.sharedSecretFromKeyAgreement(with: peer)
        let material = secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: transcript,
            sharedInfo: Data("commands.com/gateway/v1/e2ee".utf8), outputByteCount: 96)
        let bytes = material.withUnsafeBytes { Data($0) }
        return Keys(clientToAgent: SymmetricKey(data: bytes[0..<32]),
                    agentToClient: SymmetricKey(data: bytes[32..<64]),
                    control: SymmetricKey(data: bytes[64..<96]))
    }

    public static func verify(identity: String, signature: String, transcript: Data) throws {
        guard let publicBytes = Data(base64Encoded: identity), publicBytes.count == 32,
              let signatureBytes = Data(base64Encoded: signature), signatureBytes.count == 64 else {
            throw GatewayError.security("Invalid agent identity signature.")
        }
        let key = try Curve25519.Signing.PublicKey(rawRepresentation: publicBytes)
        guard key.isValidSignature(signatureBytes, for: transcript) else {
            throw GatewayError.security("Agent identity verification failed.")
        }
    }

    public static func nonce(direction: String, sequence: UInt64) throws -> Data {
        guard sequence > 0, sequence < 9_007_199_254_740_991,
              direction == "client_to_agent" || direction == "agent_to_client" else {
            throw GatewayError.security("Invalid relay sequence or direction.")
        }
        var value = sequence.bigEndian
        var result = Data((direction == "client_to_agent" ? "c2a\0" : "a2c\0").utf8)
        withUnsafeBytes(of: &value) { result.append(contentsOf: $0) }
        return result
    }

    public static func encrypt(_ plaintext: Data, key: SymmetricKey, sessionID: String,
                               messageID: String, sequence: UInt64,
                               direction: String = "client_to_agent") throws -> [String: Any] {
        let iv = try nonce(direction: direction, sequence: sequence)
        let aad = Data("\(sessionID)|\(messageID)|\(sequence)|\(direction)".utf8)
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(data: iv), authenticating: aad)
        return ["alg": "aes-256-gcm", "direction": direction, "seq": sequence,
                "nonce": iv.base64EncodedString(), "aad": aad.base64EncodedString(),
                "ciphertext": sealed.ciphertext.base64EncodedString(), "tag": sealed.tag.base64EncodedString()]
    }

    public static func decrypt(_ frame: [String: Any], key: SymmetricKey, sessionID: String,
                               messageID: String, expectedSequence: UInt64,
                               direction: String = "agent_to_client") throws -> Data {
        guard frame["alg"] as? String == "aes-256-gcm",
              frame["direction"] as? String == direction,
              let number = frame["seq"] as? NSNumber,
              CFGetTypeID(number) != CFBooleanGetTypeID(),
              number.doubleValue == Double(expectedSequence),
              let nonceString = frame["nonce"] as? String,
              let iv = Data(base64Encoded: nonceString),
              let cipherString = frame["ciphertext"] as? String,
              let cipher = Data(base64Encoded: cipherString),
              let tagString = frame["tag"] as? String,
              let tag = Data(base64Encoded: tagString), tag.count == 16 else {
            throw GatewayError.security("Invalid encrypted relay frame or sequence.")
        }
        let expectedNonce = try nonce(direction: direction, sequence: expectedSequence)
        let aad = Data("\(sessionID)|\(messageID)|\(expectedSequence)|\(direction)".utf8)
        guard iv == expectedNonce else { throw GatewayError.security("Relay nonce mismatch.") }
        if let supplied = frame["aad"] as? String, supplied != aad.base64EncodedString() {
            throw GatewayError.security("Relay authentication context mismatch.")
        }
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: cipher, tag: tag)
        return try AES.GCM.open(box, using: key, authenticating: aad)
    }
}
