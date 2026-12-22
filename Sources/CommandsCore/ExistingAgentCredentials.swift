import CommonCrypto
import CryptoKit
import Darwin
import Foundation
import Security

/// Reads an existing desktop identity without changing its credential store.
/// OAuth continues to use the native account; only the signing key is reused.
enum ExistingAgentCredentials {
    struct Context {
        let identity: RuntimeIdentity
        let previousAuditURL: URL
        let previousConversationsURL: URL
    }

    static func load(agent: LocalAgent, gatewayURL: URL, allowInteraction: Bool = false,
                     passwords: (() throws -> [Data])? = nil) throws -> Context {
        guard !agent.sourceProfilePath.isEmpty else { throw CommandsError("The original agent profile is missing.") }
        let profileURL = URL(fileURLWithPath: (agent.sourceProfilePath as NSString).expandingTildeInPath).standardizedFileURL
        let root = profileURL.deletingLastPathComponent()
        let configDirectory = root.appendingPathComponent(".commands-com")
        let profile = try NativeFileIO.readObject(profileURL, maxBytes: 1_048_576)
        let config = try NativeFileIO.readObject(configDirectory.appendingPathComponent("config.json"), maxBytes: 1_048_576)
        guard let expectedGateway = normalizedGateway(gatewayURL.absoluteString),
              config["deviceId"] as? String == agent.id,
              normalizedGateway(config["gatewayUrl"] as? String) == expectedGateway else {
            throw CommandsError("The original profile no longer matches this agent and gateway. Refresh the agent list before starting it.")
        }
        if let sourceID = profile["deviceId"] as? String, !sourceID.isEmpty, sourceID != agent.id {
            throw CommandsError("The original profile and runtime configuration identify different agents.")
        }
        if let sourceGateway = profile["gatewayUrl"] as? String, !sourceGateway.isEmpty,
           normalizedGateway(sourceGateway) != normalizedGateway(gatewayURL.absoluteString) {
            throw CommandsError("The original profile belongs to a different gateway.")
        }
        if try ExistingAgentProcess.isRunning(agent: agent) {
            throw CommandsError("This agent is still running in the original app. Stop it before starting it here.")
        }
        try requireInactiveWriter(root: root)
        guard let identity = config["identity"] as? [String: Any],
              identity["algorithm"] as? String == "ed25519",
              let publicText = identity["publicKeyRawBase64"] as? String,
              let publicKey = Data(base64Encoded: publicText), publicKey.count == 32 else {
            throw CommandsError("The original agent signing identity is invalid. Its identity has not been changed.")
        }
        var privateText = identity["privateKeyDerBase64"] as? String
        if config["_credentialsSecured"] as? Bool == true || privateText == "[secured-by-desktop-app]" || privateText?.isEmpty != false {
            let encryptedURL = configDirectory.appendingPathComponent("credentials.enc")
            let data = try readData(encryptedURL, maxBytes: 1_048_576)
            func validatedIdentity(_ password: Data) -> String? {
                guard let decrypted = try? decrypt(data, password: password),
                      let secrets = try? NativeJSON.parse(decrypted) as? [String: Any],
                      let candidate = (secrets["identity"] as? [String: Any])?["privateKeyDerBase64"] as? String,
                      (try? signingKey(pkcs8: candidate, expectedPublicKey: publicKey)) != nil else { return nil }
                return candidate
            }
            privateText = nil
            if let passwords {
                for password in try passwords() {
                    if let value = validatedIdentity(password) { privateText = value; break }
                }
            } else {
                privateText = try resolveDesktopValue(allowInteraction: allowInteraction, decode: validatedIdentity)
            }
        }
        guard let privateText else {
            throw CommandsError("Unable to unlock this agent’s original identity. Allow Commands Menu to read Commands’ Safe Storage entry in Keychain, then retry. Its identity has not been changed.")
        }
        let signing = try signingKey(pkcs8: privateText, expectedPublicKey: publicKey)
        let audit = try ExistingAgentProfiles.auditLogURL(agent: agent)
        return Context(identity: RuntimeIdentity(key: signing), previousAuditURL: audit.standardizedFileURL,
                       previousConversationsURL: configDirectory.appendingPathComponent("conversations"))
    }

    static func providerConfiguration(_ raw: Any?, allowInteraction: Bool = false,
                                      passwords: (() throws -> [Data])? = nil) throws -> [String: String] {
        guard let raw else { return [:] }
        guard let values = raw as? [String: Any] else { throw CommandsError("Invalid provider settings in the original profile.") }
        var result: [String: String] = [:]
        var keys: [Data] = []
        var loadedInjectedPasswords = false
        for (name, value) in values {
            if let value = value as? String { result[name] = value; continue }
            guard let encrypted = value as? [String: Any], encrypted["__encrypted"] as? Bool == true,
                  let encoded = encrypted["data"] as? String, let bytes = Data(base64Encoded: encoded) else {
                throw CommandsError("Invalid provider setting '\(name)' in the original profile.")
            }
            if bytes.isEmpty { result[name] = ""; continue }
            if let passwords, !loadedInjectedPasswords {
                keys = try passwords(); loadedInjectedPasswords = true
            }
            func decode(_ key: Data) -> String? {
                guard let data = try? decrypt(bytes, password: key) else { return nil }
                return String(data: data, encoding: .utf8)
            }
            var plaintext: String?
            for key in keys {
                if let text = decode(key) { plaintext = text; break }
            }
            if plaintext == nil, passwords == nil {
                let resolved = try resolveDesktopValue(allowInteraction: allowInteraction) { key in
                    decode(key).map { (key, $0) }
                }
                if let (key, text) = resolved { keys.append(key); plaintext = text }
            }
            guard let plaintext else { throw CommandsError("Unable to unlock provider setting '\(name)' from Commands’ Safe Storage in Keychain.") }
            result[name] = plaintext
        }
        return result
    }

    static func signingKey(pkcs8: String, expectedPublicKey: Data) throws -> Curve25519.Signing.PrivateKey {
        // Node's ed25519 PKCS#8 export is RFC 8410: this prefix + 32-byte seed.
        let prefix = Data([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20])
        guard let der = Data(base64Encoded: pkcs8), der.count == 48, der.starts(with: prefix) else {
            throw CommandsError("The original agent private key is not a supported Ed25519 key. Its identity has not been changed.")
        }
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: der.suffix(32))
        guard key.publicKey.rawRepresentation == expectedPublicKey else {
            throw CommandsError("The original agent’s public and private signing keys do not match. Its identity has not been changed.")
        }
        return key
    }

    // Electron 41.10.7 safeStorage delegates to Chromium's macOS OSCrypt v10.
    // https://raw.githubusercontent.com/chromium/chromium/146.0.7680.0/components/os_crypt/sync/os_crypt_mac.mm
    // https://raw.githubusercontent.com/electron/electron/v41.10.7/shell/browser/electron_browser_main_parts.cc
    static func decrypt(_ ciphertext: Data, password: Data) throws -> Data {
        guard ciphertext.count >= 19, ciphertext.count <= 1_048_576,
              ciphertext.starts(with: Data("v10".utf8)), (ciphertext.count - 3) % kCCBlockSizeAES128 == 0,
              !password.isEmpty, password.count <= 16_384 else {
            throw CommandsError("Unsupported or invalid encrypted Commands credential.")
        }
        let salt = Data("saltysalt".utf8)
        var key = Data(count: kCCKeySizeAES128)
        let derivation = key.withUnsafeMutableBytes { output in
            password.withUnsafeBytes { input in
                salt.withUnsafeBytes { salt in
                    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), input.bindMemory(to: Int8.self).baseAddress,
                        password.count, salt.bindMemory(to: UInt8.self).baseAddress, salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1), 1003,
                        output.bindMemory(to: UInt8.self).baseAddress, kCCKeySizeAES128)
                }
            }
        }
        guard derivation == kCCSuccess else { throw CommandsError("Unable to derive the Commands credential key.") }
        defer { key.resetBytes(in: 0..<key.count) }
        let iv = Data(repeating: 0x20, count: kCCBlockSizeAES128)
        let payload = Data(ciphertext.dropFirst(3))
        var output = Data(count: payload.count + kCCBlockSizeAES128), written = 0
        let capacity = output.count
        let status = output.withUnsafeMutableBytes { out in
            payload.withUnsafeBytes { input in
                key.withUnsafeBytes { key in
                    iv.withUnsafeBytes { iv in
                        CCCrypt(CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
                            key.baseAddress, kCCKeySizeAES128, iv.baseAddress, input.baseAddress, input.count,
                            out.baseAddress, capacity, &written)
                    }
                }
            }
        }
        guard status == kCCSuccess else { throw CommandsError("Unable to unlock the original Commands credential.") }
        output.removeSubrange(written..<output.count)
        // safeStorage encrypts UTF-8 strings. CBC padding alone is not enough
        // to reject a wrong password, so callers also receive valid text only.
        guard String(data: output, encoding: .utf8) != nil else { throw CommandsError("The original Commands credential could not be decoded.") }
        return output
    }

    static func normalizedGateway(_ value: String?) -> String? {
        guard let value, var parts = URLComponents(string: value.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = parts.scheme?.lowercased(), ["https", "http"].contains(scheme),
              let host = parts.host?.lowercased(), !host.isEmpty,
              parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil else { return nil }
        parts.scheme = scheme; parts.host = host
        if (scheme == "https" && parts.port == 443) || (scheme == "http" && parts.port == 80) { parts.port = nil }
        while parts.path.hasSuffix("/") { parts.path.removeLast() }
        return parts.string
    }

    static func requireInactiveWriter(root: URL,
        host: String = currentHostName(),
        alive: (pid_t) -> Bool = isAlive,
        bootIdentity: () -> String? = currentBootIdentity) throws {
        let writerURL = root.appendingPathComponent(".commands-com/conversations/.writer.lock")
        if FileManager.default.fileExists(atPath: writerURL.path) {
            let writer = try NativeFileIO.readObject(writerURL, maxBytes: 65_536)
            guard let pid = validPID(writer["pid"]) else { throw CommandsError("The original agent’s conversation writer could not be verified. Stop it in the original app first.") }
            // Preserve fail-closed behavior unless host, boot, or dead-PID
            // evidence proves that the recorded writer cannot still be active.
            if let previousHost = writer["host"] as? String, !previousHost.isEmpty, previousHost != host { return }
            guard alive(pid) else { return }
            if let expected = writer["boot_id"] as? String, let expected = canonicalBootIdentity(expected),
               let observed = bootIdentity(), expected != observed { return }
            // Legacy ps lstart text has neither locale nor timezone metadata.
            // A different date can reflect a timezone/locale change rather
            // than PID reuse, so it never authorizes bypassing a live lock.
            throw CommandsError("The original agent still has an active conversation writer. Stop it before starting this agent here.")
        }
    }

    static func currentHostName() -> String {
        var bytes = [CChar](repeating: 0, count: 256)
        guard gethostname(&bytes, bytes.count) == 0 else { return ProcessInfo.processInfo.hostName }
        bytes[bytes.count - 1] = 0
        return String(cString: bytes)
    }

    private static func canonicalBootIdentity(_ value: String) -> String? {
        // The desktop saves `/usr/sbin/sysctl -n kern.boottime`, whose date
        // suffix varies with locale. Compare the stable timeval members only.
        guard let expression = try? NSRegularExpression(pattern: #"sec\s*=\s*(\d+)\s*,\s*usec\s*=\s*(\d+)"#),
              let match = expression.firstMatch(in: value, range: NSRange(value.startIndex..., in: value)),
              let seconds = Range(match.range(at: 1), in: value), let micros = Range(match.range(at: 2), in: value),
              let sec = Int64(value[seconds]), let usec = Int64(value[micros]) else { return nil }
        return "\(sec):\(usec)"
    }

    private static func currentBootIdentity() -> String? {
        var boot = timeval(), size = MemoryLayout<timeval>.size
        guard sysctlbyname("kern.boottime", &boot, &size, nil, 0) == 0, size == MemoryLayout<timeval>.size else { return nil }
        return "\(boot.tv_sec):\(boot.tv_usec)"
    }

    private static func validPID(_ value: Any?) -> pid_t? {
        guard let number = value as? NSNumber, number.doubleValue.rounded() == number.doubleValue,
              number.doubleValue > 1, number.doubleValue <= Double(Int32.max) else { return nil }
        return pid_t(number.int32Value)
    }
    private static func isAlive(_ pid: pid_t) -> Bool { Darwin.kill(pid, 0) == 0 || errno == EPERM }
    private static func readData(_ url: URL, maxBytes: Int) throws -> Data {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw CommandsError("The original agent’s encrypted credentials are missing or unreadable.") }
        defer { Darwin.close(fd) }
        return try NativeFileIO.read(fd: fd, maxBytes: maxBytes)
    }
    private static func desktopPassword(service: String, account: String, allowInteraction: Bool) -> (OSStatus, Data?) {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account,
            kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        let (status, value) = NativeKeychain.copyMatching(query, allowInteraction: allowInteraction)
        return (status, value as? Data)
    }

    /// Try already-authorized entries before any interactive lookup and stop as
    /// soon as a candidate decrypts the requested value. Identity callers also
    /// require the decrypted signing key to match the original public key.
    static func resolveDesktopValue<Value>(allowInteraction: Bool = false,
        lookup: (String, String, Bool) -> (OSStatus, Data?) = desktopPassword,
        decode: (Data) -> Value?) throws -> Value? {
        var deferred: [(String, String)] = []
        var unavailable = 0
        var readPassword = false
        // Known product names only; never enumerate Keychain. A silent legacy
        // lookup is safe even when the suffixed item is inaccessible: it must
        // still decrypt/validate successfully before it can be selected.
        for name in ["Commands.com", "Commands", "commands-com-desktop"] {
            for account in [name + " Key", name] {
                let service = name + " Safe Storage"
                let (status, password) = lookup(service, account, false)
                if status == errSecSuccess {
                    if let password, !password.isEmpty {
                        readPassword = true
                        if let result = decode(password) { return result }
                    }
                } else if status != errSecItemNotFound {
                    unavailable += 1
                    if status == errSecInteractionNotAllowed || status == errSecAuthFailed { deferred.append((service, account)) }
                }
            }
        }
        if allowInteraction {
            for (service, account) in deferred {
                let (status, password) = lookup(service, account, true)
                if status == errSecSuccess || status == errSecItemNotFound { unavailable -= 1 }
                if status == errSecSuccess {
                    if let password, !password.isEmpty {
                        readPassword = true
                        if let result = decode(password) { return result }
                    }
                } else if status == errSecUserCanceled || status == errSecAuthFailed {
                    throw CommandsError("Keychain access was not authorized. Use Start agent to authorize access to Commands’ Safe Storage.")
                }
            }
        }
        if unavailable > 0 {
            throw CommandsError("Commands’ Safe Storage needs Keychain access. Use Start agent to authorize access, then retry.")
        }
        guard readPassword else { throw CommandsError("Commands’ Safe Storage key was not found in this Mac’s Keychain.") }
        return nil
    }
}
