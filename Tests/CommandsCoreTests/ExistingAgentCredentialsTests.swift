import CryptoKit
import Darwin
import Foundation
import Security
import XCTest
@testable import CommandsCore

final class ExistingAgentCredentialsTests: XCTestCase {
    // Generated independently with Python PBKDF2-HMAC-SHA1 and OpenSSL AES-CBC,
    // using the documented Chromium macOS v10 parameters. No real credentials.
    private let encryptedIdentity = "djEw/uSkS8CEAG33fVgY4xVwsxF/KV0mIBtl79ZWHgPmZA9kBEXmRTlsUkStKmNP0JUe4k4KEz3ZBvWK5bRNyL008vHHmFPAsNUeKnylz5J68tm1XbAOduZK8/AtIPC4zdAMeDOs1Xv/rIvo5H3r2tjjqA=="
    private let encryptedProvider = "djEwQKF918kNsRWQ7WLNCcPu8EMHs3pFsQuYtfP5EMuKx3U="
    private let password = Data("native-fixture-password".utf8)

    func testSafeStorageStopsAfterFirstValidatedAuthorizedIdentity() throws {
        let fixture = try ExistingCredentialFixture(); defer { fixture.remove() }
        let encrypted = try XCTUnwrap(Data(base64Encoded: encryptedIdentity))
        var calls: [(String, String, Bool)] = []
        let result = try ExistingAgentCredentials.resolveDesktopValue(allowInteraction: true, lookup: { service, account, interactive in
            calls.append((service, account, interactive))
            return (errSecSuccess, self.password)
        }) { password -> String? in
            guard let decrypted = try? ExistingAgentCredentials.decrypt(encrypted, password: password),
                  let object = try? NativeJSON.parse(decrypted) as? [String: Any],
                  let value = (object["identity"] as? [String: Any])?["privateKeyDerBase64"] as? String,
                  (try? ExistingAgentCredentials.signingKey(pkcs8: value, expectedPublicKey: fixture.key.publicKey.rawRepresentation)) != nil else { return nil }
            return value
        }
        XCTAssertEqual(result, fixture.pkcs8)
        XCTAssertEqual(calls.count, 1, "A matching identity must not probe unrelated product aliases.")
        XCTAssertEqual(calls.first?.0, "Commands.com Safe Storage")
        XCTAssertEqual(calls.first?.1, "Commands.com Key")
        XCTAssertEqual(calls.first?.2, false)
    }

    func testSilentLegacyKeyCanSatisfyAnInaccessiblePreferredAccount() throws {
        for missingStatus in [errSecItemNotFound, errSecInteractionNotAllowed] {
            var calls: [(String, Bool)] = []
            let encrypted = try XCTUnwrap(Data(base64Encoded: encryptedProvider))
            let result = try ExistingAgentCredentials.resolveDesktopValue(allowInteraction: true, lookup: { _, account, interactive in
                calls.append((account, interactive))
                return account == "Commands.com Key" ? (missingStatus, nil) : (errSecSuccess, self.password)
            }) { password in
                (try? ExistingAgentCredentials.decrypt(encrypted, password: password)).flatMap { String(data: $0, encoding: .utf8) }
            }
            XCTAssertEqual(result, "fixture-api-token")
            XCTAssertEqual(calls.map { $0.0 }, ["Commands.com Key", "Commands.com"])
            XCTAssertTrue(calls.allSatisfy { !$0.1 })
        }
    }

    func testAuthorizedAliasIsValidatedBeforeAnyInteractivePrompt() throws {
        var calls: [(String, Bool)] = []
        let result = try ExistingAgentCredentials.resolveDesktopValue(allowInteraction: true, lookup: { service, account, interactive in
            calls.append((service + ":" + account, interactive))
            if account == "Commands.com Key" { return (errSecInteractionNotAllowed, nil) }
            if account == "Commands Key" { return (errSecSuccess, self.password) }
            return (errSecItemNotFound, nil)
        }, decode: { $0 == self.password ? "validated" : nil })
        XCTAssertEqual(result, "validated")
        XCTAssertEqual(calls.count, 3)
        XCTAssertTrue(calls.allSatisfy { !$0.1 })
    }

    func testAutomaticSafeStorageLookupNeverPromptsWhenAccessIsUnavailable() {
        var interactions: [Bool] = []
        XCTAssertThrowsError(try ExistingAgentCredentials.resolveDesktopValue(lookup: { _, _, interactive in
            interactions.append(interactive); return (errSecInteractionNotAllowed, nil)
        }, decode: { _ -> String? in nil })) {
            XCTAssertTrue($0.localizedDescription.contains("Use Start agent"))
        }
        XCTAssertEqual(interactions, Array(repeating: false, count: 6))
    }

    func testExplicitSafeStorageLookupPromptsOnlyAfterSilentPassAndStopsAfterMatch() throws {
        var calls: [(String, Bool)] = []
        let result = try ExistingAgentCredentials.resolveDesktopValue(allowInteraction: true, lookup: { _, account, interactive in
            calls.append((account, interactive))
            if account == "Commands.com Key" { return interactive ? (errSecSuccess, self.password) : (errSecInteractionNotAllowed, nil) }
            return (errSecItemNotFound, nil)
        }, decode: { $0 == self.password ? "validated" : nil })
        XCTAssertEqual(result, "validated")
        XCTAssertEqual(calls.count, 7)
        XCTAssertTrue(calls.prefix(6).allSatisfy { !$0.1 })
        XCTAssertEqual(calls.last?.0, "Commands.com Key"); XCTAssertEqual(calls.last?.1, true)
    }

    func testInteractiveSafeStorageCancellationDoesNotPromptAnotherAlias() {
        var interactions = 0
        XCTAssertThrowsError(try ExistingAgentCredentials.resolveDesktopValue(allowInteraction: true, lookup: { _, _, interactive in
            if interactive { interactions += 1; return (errSecUserCanceled, nil) }
            return (errSecInteractionNotAllowed, nil)
        }, decode: { _ -> String? in nil }))
        XCTAssertEqual(interactions, 1)
    }

    func testWrongAuthorizedKeyDoesNotPreventTryingValidatedLegacyKey() throws {
        var calls = 0
        let encrypted = try XCTUnwrap(Data(base64Encoded: encryptedProvider))
        let result = try ExistingAgentCredentials.resolveDesktopValue(lookup: { _, account, interactive in
            XCTAssertFalse(interactive); calls += 1
            return (errSecSuccess, account == "Commands.com Key" ? Data("wrong-key".utf8) : self.password)
        }) { password in
            (try? ExistingAgentCredentials.decrypt(encrypted, password: password)).flatMap { String(data: $0, encoding: .utf8) }
        }
        XCTAssertEqual(result, "fixture-api-token"); XCTAssertEqual(calls, 2)
    }

    func testUnknownProcessStartLocaleRemainsAnActiveWriter() throws {
        let fixture = try ExistingCredentialFixture(); defer { fixture.remove() }
        let writer = fixture.root.appendingPathComponent(".commands-com/conversations/.writer.lock")
        try NativeFileIO.writeObject(["pid": getpid(), "host": "fixture-host", "process_start_id": "unrecognized localized timestamp"], to: writer)
        XCTAssertThrowsError(try ExistingAgentCredentials.requireInactiveWriter(root: fixture.root, host: "fixture-host",
            alive: { _ in true }, bootIdentity: { nil }))
    }

    func testChromiumV10FixtureAndMalformedCiphertexts() throws {
        let bytes = try XCTUnwrap(Data(base64Encoded: encryptedProvider))
        XCTAssertEqual(String(data: try ExistingAgentCredentials.decrypt(bytes, password: password), encoding: .utf8), "fixture-api-token")
        for invalid in [Data(), Data("plaintext".utf8), Data("v11".utf8) + bytes.dropFirst(3), bytes.dropLast()] {
            XCTAssertThrowsError(try ExistingAgentCredentials.decrypt(invalid, password: password))
        }
        XCTAssertThrowsError(try ExistingAgentCredentials.decrypt(bytes, password: Data("wrong-password".utf8)))
    }

    func testPlaintextIdentityIsReusedWithoutKeychainOrSourceWrites() throws {
        let fixture = try ExistingCredentialFixture(); defer { fixture.remove() }
        let before = try fixture.originalBytes()
        let context = try ExistingAgentCredentials.load(agent: fixture.agent, gatewayURL: fixture.gateway) {
            XCTFail("Plaintext identities must not access Keychain"); return []
        }
        XCTAssertEqual(context.identity.publicRaw, fixture.key.publicKey.rawRepresentation)
        let challenge = Data("existing-agent-signature".utf8)
        XCTAssertTrue(fixture.key.publicKey.isValidSignature(try context.identity.sign(challenge), for: challenge))
        XCTAssertEqual(context.previousAuditURL, fixture.root.appendingPathComponent("audit.log").standardizedFileURL)
        XCTAssertEqual(context.previousConversationsURL.standardizedFileURL, fixture.root.appendingPathComponent(".commands-com/conversations").standardizedFileURL)
        XCTAssertEqual(try fixture.originalBytes(), before)
    }

    func testEncryptedOriginalIdentityMatchesPublicKeyAndNeverRotates() throws {
        let fixture = try ExistingCredentialFixture(); defer { fixture.remove() }
        var config = try NativeFileIO.readObject(fixture.config)
        var identity = try XCTUnwrap(config["identity"] as? [String: Any])
        identity["privateKeyDerBase64"] = "[secured-by-desktop-app]"
        config["identity"] = identity; config["_credentialsSecured"] = true
        try NativeFileIO.writeObject(config, to: fixture.config)
        try Data(base64Encoded: encryptedIdentity)!.write(to: fixture.config.deletingLastPathComponent().appendingPathComponent("credentials.enc"))
        let context = try ExistingAgentCredentials.load(agent: fixture.agent, gatewayURL: fixture.gateway) { [Data("wrong".utf8), self.password] }
        XCTAssertEqual(context.identity.publicRaw, fixture.key.publicKey.rawRepresentation)
        identity["publicKeyRawBase64"] = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation.base64EncodedString()
        config["identity"] = identity
        try NativeFileIO.writeObject(config, to: fixture.config)
        XCTAssertThrowsError(try ExistingAgentCredentials.load(agent: fixture.agent, gatewayURL: fixture.gateway) { [self.password] })
    }

    func testDeviceGatewayAndKeyMismatchFailBeforeHosting() throws {
        let fixture = try ExistingCredentialFixture(); defer { fixture.remove() }
        XCTAssertThrowsError(try ExistingAgentCredentials.load(agent: fixture.agent, gatewayURL: URL(string: "https://other.example")!))
        var wrongAgent = fixture.agent; wrongAgent.id = "different-device"
        XCTAssertThrowsError(try ExistingAgentCredentials.load(agent: wrongAgent, gatewayURL: fixture.gateway))
        XCTAssertThrowsError(try ExistingAgentCredentials.signingKey(pkcs8: fixture.pkcs8, expectedPublicKey: Data(repeating: 0, count: 32)))
        XCTAssertThrowsError(try ExistingAgentCredentials.signingKey(pkcs8: Data(repeating: 1, count: 48).base64EncodedString(), expectedPublicKey: fixture.key.publicKey.rawRepresentation))
        XCTAssertEqual(ExistingAgentCredentials.normalizedGateway("https://Gateway.example:443/root/"), "https://gateway.example/root")
        XCTAssertNil(ExistingAgentCredentials.normalizedGateway("https://user:password@gateway.example"))
    }

    func testFIFOCredentialsFailPromptlyBeforeReadingKeychain() async throws {
        let fixture = try ExistingCredentialFixture(); defer { fixture.remove() }
        var config = try NativeFileIO.readObject(fixture.config)
        config["_credentialsSecured"] = true
        try NativeFileIO.writeObject(config, to: fixture.config)
        let before = try fixture.originalBytes()
        let path = fixture.config.deletingLastPathComponent().appendingPathComponent("credentials.enc").path
        XCTAssertEqual(mkfifo(path, 0o600), 0)
        let rescue = Task.detached {
            do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
            let fd = open(path, O_WRONLY | O_NONBLOCK | O_CLOEXEC)
            if fd >= 0 { close(fd) }
        }
        defer { rescue.cancel() }
        let start = ContinuousClock.now
        XCTAssertThrowsError(try ExistingAgentCredentials.load(agent: fixture.agent, gatewayURL: fixture.gateway) {
            XCTFail("A nonregular credential file must fail before a Keychain lookup"); return []
        })
        XCTAssertLessThan(start.duration(to: .now), .milliseconds(400))
        XCTAssertEqual(try fixture.originalBytes(), before)
        var info = stat()
        XCTAssertEqual(lstat(path, &info), 0)
        XCTAssertEqual(info.st_mode & S_IFMT, S_IFIFO)
    }

    func testProviderEncryptedValuesResolveInMemoryWithoutChangingSource() throws {
        let values: [String: Any] = ["model": "fixture-model", "apiKey": ["__encrypted": true, "data": encryptedProvider]]
        let bytes = try JSONSerialization.data(withJSONObject: values, options: [.sortedKeys])
        let resolved = try ExistingAgentCredentials.providerConfiguration(values) { [self.password] }
        XCTAssertEqual(resolved, ["model": "fixture-model", "apiKey": "fixture-api-token"])
        XCTAssertEqual(try JSONSerialization.data(withJSONObject: values, options: [.sortedKeys]), bytes)
        XCTAssertThrowsError(try ExistingAgentCredentials.providerConfiguration(["bad": ["__encrypted": true, "data": "invalid"]]) { [self.password] })
        XCTAssertThrowsError(try ExistingAgentCredentials.providerConfiguration(["bad": 17]))
    }

    func testLiveOriginalConversationWriterBlocksAndSourceIsPreserved() throws {
        let fixture = try ExistingCredentialFixture(); defer { fixture.remove() }
        let writer = fixture.root.appendingPathComponent(".commands-com/conversations/.writer.lock")
        try NativeFileIO.writeObject(["pid": getpid(), "host": ExistingAgentCredentials.currentHostName()], to: writer)
        let bytes = try Data(contentsOf: writer)
        XCTAssertThrowsError(try ExistingAgentCredentials.load(agent: fixture.agent, gatewayURL: fixture.gateway))
        XCTAssertEqual(try Data(contentsOf: writer), bytes)
    }

    func testWriterLockChecksHostAndBootWithoutChangingSource() throws {
        let fixture = try ExistingCredentialFixture(); defer { fixture.remove() }
        let writer = fixture.root.appendingPathComponent(".commands-com/conversations/.writer.lock")
        let original: [String: Any] = ["pid": getpid(), "host": "fixture-host",
            "boot_id": "{ sec = 123, usec = 456 } fixture date", "process_start_id": "Fri Nov  6 12:00:00 2026"]
        for (key, staleValue) in [("host", "previous-host"), ("boot_id", "{ sec = 122, usec = 456 } older boot")] {
            var stale = original; stale[key] = staleValue
            try NativeFileIO.writeObject(stale, to: writer)
            let before = try Data(contentsOf: writer)
            XCTAssertNoThrow(try ExistingAgentCredentials.requireInactiveWriter(root: fixture.root, host: "fixture-host",
                alive: { _ in true }, bootIdentity: { "123:456" }))
            XCTAssertEqual(try Data(contentsOf: writer), before)
        }
        try NativeFileIO.writeObject(original, to: writer)
        XCTAssertThrowsError(try ExistingAgentCredentials.requireInactiveWriter(root: fixture.root, host: "fixture-host",
            alive: { _ in true }, bootIdentity: { "123:456" }))
        // An unavailable probe or a legacy PID-only marker is ambiguous, not stale.
        XCTAssertThrowsError(try ExistingAgentCredentials.requireInactiveWriter(root: fixture.root, host: "fixture-host",
            alive: { _ in true }, bootIdentity: { nil }))
        try NativeFileIO.writeObject(["pid": getpid()], to: writer)
        XCTAssertThrowsError(try ExistingAgentCredentials.requireInactiveWriter(root: fixture.root, host: "fixture-host",
            alive: { _ in true }, bootIdentity: { "123:456" }))
        XCTAssertNoThrow(try ExistingAgentCredentials.requireInactiveWriter(root: fixture.root, alive: { _ in false }))
    }

    func testDifferentLegacyStartDatesNeverBypassLiveSameHostWriter() throws {
        let fixture = try ExistingCredentialFixture(); defer { fixture.remove() }
        let writer = fixture.root.appendingPathComponent(".commands-com/conversations/.writer.lock")
        for start in ["Fri Nov 6 12:00:00 2026", "Thu Nov 5 12:00:00 2026", "Fri Nov 6 03:00:00 2026", "unknown localized date"] {
            try NativeFileIO.writeObject(["pid": getpid(), "host": "fixture-host", "boot_id": "{ sec = 123, usec = 456 }", "process_start_id": start], to: writer)
            let before = try Data(contentsOf: writer)
            XCTAssertThrowsError(try ExistingAgentCredentials.requireInactiveWriter(root: fixture.root, host: "fixture-host",
                alive: { _ in true }, bootIdentity: { "123:456" }))
            XCTAssertEqual(try Data(contentsOf: writer), before)
            XCTAssertNoThrow(try ExistingAgentCredentials.requireInactiveWriter(root: fixture.root, host: "fixture-host",
                alive: { _ in false }, bootIdentity: { "123:456" }))
        }
    }

    func testHostPublishesOriginalKeyAndLinksPriorAuditWithoutChangingLegacyState() async throws {
        guard #available(macOS 26.0, *) else { throw XCTSkip("Native post-quantum relay requires macOS 26.") }
        let fixture = try ExistingCredentialFixture(); defer { fixture.remove() }
        let before = try fixture.originalBytes()
        let socket = ExistingCredentialSocket(), recorder = ExistingCredentialGateway()
        let nativeRoot = fixture.root.appendingPathComponent("native-runtime")
        let audit = AuditStore(fileURL: fixture.root.appendingPathComponent("native-audit.jsonl"))
        let host = CommandsRuntimeHost(gatewayURL: fixture.gateway, audit: audit, rootDirectory: nativeRoot,
            tokenProvider: { _ in "fixture-native-token" }, http: { await recorder.request($0, $1, $2) },
            socketFactory: { _ in socket }, execute: { _,_,_,_ in throw CommandsError("Unexpected provider execution") },
            identityProvider: { _,_ in XCTFail("Existing agent must not generate or retrieve a replacement identity"); return RuntimeIdentity(key: fixture.key) })
        var existingAgent = fixture.agent
        existingAgent.name = "Current gateway display name"
        try await host.start(agent: existingAgent)
        let calls = await recorder.calls
        XCTAssertEqual(calls.first?.0, "/gateway/v1/devices/original-device/identity-key")
        XCTAssertEqual(calls.first?.1?["public_key"] as? String, fixture.key.publicKey.rawRepresentation.base64EncodedString())
        XCTAssertEqual(calls.first?.1?["display_name"] as? String, "Current gateway display name")
        await host.stopAll()
        XCTAssertEqual(try fixture.originalBytes(), before)
        let events = try String(contentsOf: host.runtimeAuditURL(agentID: fixture.agent.id))
        XCTAssertTrue(events.contains("runtime.existing_agent_attached"))
        XCTAssertTrue(events.contains(fixture.root.appendingPathComponent("audit.log").standardizedFileURL.path))
        XCTAssertFalse(events.contains(fixture.pkcs8))
        XCTAssertFalse(events.contains("fixture-native-token"))
    }
}

private struct ExistingCredentialFixture: @unchecked Sendable {
    let root: URL
    let config: URL
    let profile: URL
    let agent: LocalAgent
    let key: Curve25519.Signing.PrivateKey
    let gateway = URL(string: "https://gateway.example")!
    var pkcs8: String { (Data([0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x04,0x22,0x04,0x20]) + key.rawRepresentation).base64EncodedString() }
    init() throws {
        root = URL(fileURLWithPath: "/private/tmp/existing-native-\(UUID().uuidString)")
        profile = root.appendingPathComponent("profile.json")
        config = root.appendingPathComponent(".commands-com/config.json")
        key = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(0..<32))
        agent = LocalAgent(id: "original-device", name: "Existing agent", provider: .claude,
                           workingDirectory: root.path, sourceProfilePath: profile.path, usesExistingIdentity: true)
        try NativeFileIO.writeObject(["id": root.lastPathComponent, "deviceId": agent.id, "gatewayUrl": gateway.absoluteString,
            "provider": "claude", "workspace": root.path, "permissions": "read-only", "name": agent.name], to: profile)
        try NativeFileIO.writeObject(["deviceId": agent.id, "gatewayUrl": gateway.absoluteString,
            "identity": ["algorithm": "ed25519", "publicKeyRawBase64": key.publicKey.rawRepresentation.base64EncodedString(), "privateKeyDerBase64": pkcs8]], to: config)
        try NativeFileIO.write(Data("{\"event\":\"original.audit\"}\n".utf8), to: root.appendingPathComponent("audit.log"))
        try NativeFileIO.writeObject(["legacy": "untouched"], to: root.appendingPathComponent(".commands-com/conversations/old-conversation/record.json"))
    }
    func originalBytes() throws -> [Data] {
        try [profile, config, root.appendingPathComponent("audit.log"), root.appendingPathComponent(".commands-com/conversations/old-conversation/record.json")].map { try Data(contentsOf: $0) }
    }
    func remove() { try? FileManager.default.removeItem(at: root) }
}

private actor ExistingCredentialGateway {
    var calls: [(String, [String: Any]?)] = []
    func request(_ path: String, _ method: String, _ body: [String: Any]?) -> Data {
        calls.append((path, body)); return Data("{}".utf8)
    }
}

private actor ExistingCredentialSocket: NativeRelaySocket {
    private var closed = false
    private var waiter: CheckedContinuation<Data, Error>?
    func send(_ data: Data) throws { if closed { throw CancellationError() } }
    func receive() async throws -> Data {
        guard !closed else { throw CancellationError() }
        return try await withCheckedThrowingContinuation { waiter = $0 }
    }
    func close() { closed = true; waiter?.resume(throwing: CancellationError()); waiter = nil }
}
