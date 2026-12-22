import XCTest
@testable import CommandsCore

final class ExistingAgentProfilesTests: XCTestCase {
    private let gateway = URL(string: "https://api.commands.com")!

    func testDiscoveryRetainsExistingDeviceAndPolicyWithoutCopyingSecrets() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let path = try profile(root: root, folder: "original", deviceID: "dev_existing", extra: [
            "name": "Original agent", "provider": "codex_cli", "model": "custom-model",
            "permissionProfileId": "custom-permissions", "permissions": "full", "workspace": "/owner/workspace",
            "systemPrompt": "Original instructions", "mcpServers": "original MCP configuration",
            "providerConfig": ["API_KEY": "provider-secret"]], config: [
                "deviceId": "dev_existing", "gatewayUrl": gateway.absoluteString,
                "deviceToken": "device-secret", "identity": ["privateKeyDerBase64": "key-secret"]])
        let original = try Data(contentsOf: path)
        let agent = try XCTUnwrap(ExistingAgentProfiles.discover(gatewayURL: gateway, workspaceRoot: root).first)
        XCTAssertEqual(agent.id, "dev_existing")
        XCTAssertTrue(agent.usesExistingIdentity)
        XCTAssertEqual(agent.name, "Original agent")
        XCTAssertEqual(agent.provider, .codex)
        XCTAssertEqual(agent.providerTitle, "Codex CLI")
        XCTAssertEqual(agent.model, "custom-model")
        XCTAssertEqual(agent.permissionProfileID, "custom-permissions")
        XCTAssertEqual(agent.workingDirectory, "/owner/workspace")
        XCTAssertEqual(URL(fileURLWithPath: agent.sourceProfilePath).resolvingSymlinksInPath(), path.resolvingSymlinksInPath())
        XCTAssertTrue(agent.providerConfig.isEmpty)
        XCTAssertTrue(agent.systemPrompt.isEmpty)
        let encoded = String(decoding: try JSONEncoder().encode(agent), as: UTF8.self)
        for secret in ["provider-secret", "device-secret", "key-secret", "Original instructions", "original MCP configuration"] {
            XCTAssertFalse(encoded.contains(secret))
        }
        XCTAssertEqual(try Data(contentsOf: path), original)
    }

    func testDeviceIDsMatchExactlyAndNamesNeverDetermineBinding() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let first = try profile(root: root, folder: "first", deviceID: "dev_first", extra: ["name": "Same name"])
        _ = try profile(root: root, folder: "second", deviceID: "dev_second", extra: ["name": "Same name"])
        XCTAssertEqual(Set(try ExistingAgentProfiles.discover(gatewayURL: gateway, workspaceRoot: root).map(\.id)), ["dev_first", "dev_second"])
        XCTAssertThrowsError(try ExistingAgentProfiles.bind(path: first.path, deviceID: "dev_second", gatewayURL: gateway)) {
            XCTAssertTrue($0.localizedDescription.contains("different agent"))
        }
        XCTAssertEqual(try ExistingAgentProfiles.bind(path: first.path, deviceID: "dev_first", gatewayURL: gateway).id, "dev_first")
    }

    func testRegisteredGatewayTakesPrecedenceOverCurrentDesktopDefault() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        try NativeFileIO.writeObject(["defaultGatewayUrl": gateway.absoluteString], to: root.appendingPathComponent("desktop-settings.json"))
        let local = URL(string: "http://localhost:8091")!
        let path = try profile(root: root, folder: "other", deviceID: "dev_other", extra: ["gatewayUrl": ""],
            config: ["deviceId": "dev_other", "gatewayUrl": local.absoluteString])
        XCTAssertTrue(try ExistingAgentProfiles.discover(gatewayURL: gateway, workspaceRoot: root).isEmpty)
        XCTAssertEqual(try ExistingAgentProfiles.discover(gatewayURL: local, workspaceRoot: root).map(\.id), ["dev_other"])
        XCTAssertThrowsError(try ExistingAgentProfiles.bind(path: path.path, deviceID: "dev_other", gatewayURL: gateway)) {
            XCTAssertTrue($0.localizedDescription.contains("different gateway"))
        }
    }

    func testConflictingProfileAndRegisteredIdentifiersFailClosed() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let path = try profile(root: root, folder: "conflict", deviceID: "dev_profile",
            config: ["deviceId": "dev_config", "gatewayUrl": gateway.absoluteString])
        XCTAssertTrue(try ExistingAgentProfiles.discover(gatewayURL: gateway, workspaceRoot: root).isEmpty)
        XCTAssertThrowsError(try ExistingAgentProfiles.bind(path: path.path, deviceID: "dev_profile", gatewayURL: gateway)) {
            XCTAssertTrue($0.localizedDescription.contains("different device IDs"))
        }
    }

    func testConflictingExplicitGatewayFailsClosed() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let path = try profile(root: root, folder: "conflict", deviceID: "dev_conflict", extra: ["gatewayUrl": "https://other.example"],
            config: ["deviceId": "dev_conflict", "gatewayUrl": gateway.absoluteString])
        XCTAssertTrue(try ExistingAgentProfiles.discover(gatewayURL: gateway, workspaceRoot: root).isEmpty)
        XCTAssertThrowsError(try ExistingAgentProfiles.bind(path: path.path, deviceID: "dev_conflict", gatewayURL: gateway)) {
            XCTAssertTrue($0.localizedDescription.contains("different gateways"))
        }
    }

    func testDuplicateDeviceIDsDoNotChooseFirstProfile() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        _ = try profile(root: root, folder: "first", deviceID: "dev_duplicate", extra: ["permissionProfileId": "read-only"])
        _ = try profile(root: root, folder: "second", deviceID: "dev_duplicate", extra: ["permissionProfileId": "full"])
        _ = try profile(root: root, folder: "healthy", deviceID: "dev_healthy")
        XCTAssertEqual(try ExistingAgentProfiles.discover(gatewayURL: gateway, workspaceRoot: root).map(\.id), ["dev_healthy"])
    }

    func testMalformedUnrelatedProfilesDoNotHideHealthyMatches() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        _ = try profile(root: root, folder: "valid", deviceID: "dev_valid")
        let malformed = try profile(root: root, folder: "malformed", deviceID: "dev_malformed")
        try Data("{broken".utf8).write(to: malformed)
        let invalidConfig = try profile(root: root, folder: "invalid_config", deviceID: "dev_config")
        try Data("{broken".utf8).write(to: invalidConfig.deletingLastPathComponent().appendingPathComponent(".commands-com/config.json"))
        XCTAssertEqual(try ExistingAgentProfiles.discover(gatewayURL: gateway, workspaceRoot: root).map(\.id), ["dev_valid"])
        XCTAssertThrowsError(try ExistingAgentProfiles.bind(path: malformed.path, deviceID: "dev_malformed", gatewayURL: gateway)) {
            XCTAssertTrue($0.localizedDescription.contains("Invalid JSON"))
        }
    }

    func testUnsupportedAndEncryptedProfilesRemainDiscoverableAsMetadata() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        _ = try profile(root: root, folder: "plugin", deviceID: "dev_plugin", extra: ["provider": "echo_sample",
            "providerConfig": ["secret": ["__encrypted": true, "data": "sensitive-ciphertext"]]])
        let agent = try XCTUnwrap(ExistingAgentProfiles.discover(gatewayURL: gateway, workspaceRoot: root).first)
        XCTAssertEqual(agent.sourceProviderID, "echo_sample")
        XCTAssertEqual(agent.providerTitle, "echo_sample")
        XCTAssertEqual(agent.id, "dev_plugin")
        XCTAssertTrue(agent.usesExistingIdentity)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(agent), as: UTF8.self).contains("sensitive-ciphertext"))
    }

    func testLocalOnlyProfilesCannotBecomeGatewayHostsByDiscovery() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let path = try profile(root: root, folder: "local", deviceID: "dev_local", extra: ["connectionMode": "local-only"])
        XCTAssertTrue(try ExistingAgentProfiles.discover(gatewayURL: gateway, workspaceRoot: root).isEmpty)
        XCTAssertThrowsError(try ExistingAgentProfiles.bind(path: path.path, deviceID: "dev_local", gatewayURL: gateway)) {
            XCTAssertTrue($0.localizedDescription.contains("local-only"))
        }
    }

    func testDefaultGatewayAndBasePathNormalization() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        try NativeFileIO.writeObject(["defaultGatewayUrl": "https://CUSTOM.example:443/team/"], to: root.appendingPathComponent("desktop-settings.json"))
        let path = try profile(root: root, folder: "custom", deviceID: "dev_custom")
        let custom = URL(string: "https://custom.example/team")!
        XCTAssertEqual(try ExistingAgentProfiles.discover(gatewayURL: custom, workspaceRoot: root).map(\.id), ["dev_custom"])
        XCTAssertTrue(try ExistingAgentProfiles.discover(gatewayURL: URL(string: "https://custom.example")!, workspaceRoot: root).isEmpty)
        XCTAssertEqual(try ExistingAgentProfiles.bind(path: path.path, deviceID: "dev_custom", gatewayURL: custom).id, "dev_custom")
    }

    func testExplicitGatewayBindingsDoNotReadDamagedDesktopDefaults() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let explicit = try profile(root: root, folder: "explicit", deviceID: "dev_explicit", extra: ["gatewayUrl": gateway.absoluteString])
        let registered = try profile(root: root, folder: "registered", deviceID: "dev_registered",
            config: ["deviceId": "dev_registered", "gatewayUrl": gateway.absoluteString])
        let agreed = try profile(root: root, folder: "agreed", deviceID: "dev_agreed", extra: ["gatewayUrl": gateway.absoluteString],
            config: ["deviceId": "dev_agreed", "gatewayUrl": gateway.absoluteString])
        let unbound = try profile(root: root, folder: "unbound", deviceID: "dev_unbound")
        let conflict = try profile(root: root, folder: "conflict", deviceID: "dev_conflict", extra: ["gatewayUrl": "https://other.example"],
            config: ["deviceId": "dev_conflict", "gatewayUrl": gateway.absoluteString])
        let settings = root.appendingPathComponent("desktop-settings.json")
        for damaged in [Data("{broken".utf8), try JSONSerialization.data(withJSONObject: ["defaultGatewayUrl": "invalid-default"])] {
            try damaged.write(to: settings)
            for (path, device) in [(explicit, "dev_explicit"), (registered, "dev_registered"), (agreed, "dev_agreed")] {
                XCTAssertEqual(try ExistingAgentProfiles.bind(path: path.path, deviceID: device, gatewayURL: gateway).id, device)
                XCTAssertThrowsError(try ExistingAgentProfiles.bind(path: path.path, deviceID: device,
                    gatewayURL: URL(string: "https://other.example")!))
            }
            XCTAssertEqual(Set(try ExistingAgentProfiles.discover(gatewayURL: gateway, workspaceRoot: root).map(\.id)),
                           ["dev_explicit", "dev_registered", "dev_agreed"])
            XCTAssertThrowsError(try ExistingAgentProfiles.bind(path: unbound.path, deviceID: "dev_unbound", gatewayURL: gateway))
            XCTAssertThrowsError(try ExistingAgentProfiles.bind(path: conflict.path, deviceID: "dev_conflict", gatewayURL: gateway))
            XCTAssertEqual(try Data(contentsOf: settings), damaged)
        }
    }

    func testSymlinkProfileFilesAreNotFollowed() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let path = try profile(root: root, folder: "link", deviceID: "dev_link")
        let outside = root.appendingPathComponent("other.json")
        try FileManager.default.moveItem(at: path, to: outside)
        try FileManager.default.createSymbolicLink(at: path, withDestinationURL: outside)
        XCTAssertTrue(try ExistingAgentProfiles.discover(gatewayURL: gateway, workspaceRoot: root).isEmpty)
        XCTAssertThrowsError(try ExistingAgentProfiles.bind(path: path.path, deviceID: "dev_link", gatewayURL: gateway))
    }

    func testExistingIdentityMetadataRoundTripsAndLegacyDefaultsRemainSeparate() throws {
        let original = LocalAgent(id: "dev_existing", name: "Original", provider: .claude, sourceProfilePath: "/original/profile.json",
            usesExistingIdentity: true, sourceProviderID: "custom_provider")
        let restored = try JSONDecoder().decode(LocalAgent.self, from: JSONEncoder().encode(original))
        XCTAssertTrue(restored.usesExistingIdentity)
        XCTAssertEqual(restored.sourceProviderID, "custom_provider")
        let legacy = try JSONDecoder().decode(LocalAgent.self, from: Data("{\"id\":\"old\",\"name\":\"Old\",\"provider\":\"codex\"}".utf8))
        XCTAssertFalse(legacy.usesExistingIdentity)
        XCTAssertNil(legacy.sourceProviderID)
    }

    func testAuditLocationPreservesExplicitPathAndExpandsHome() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let path = try profile(root: root, folder: "audit", deviceID: "dev_audit", extra: ["auditLogPath": "~/agent-audit.log"])
        let agent = try ExistingAgentProfiles.bind(path: path.path, deviceID: "dev_audit", gatewayURL: gateway)
        let audit = try ExistingAgentProfiles.auditLogURL(agent: agent)
        XCTAssertEqual(audit, FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("agent-audit.log").standardizedFileURL)
        var object = try NativeFileIO.readObject(path)
        object["auditLogPath"] = "relative/audit.log"
        try NativeFileIO.writeObject(object, to: path)
        XCTAssertThrowsError(try ExistingAgentProfiles.auditLogURL(agent: agent))
    }

    func testAuditLocationFallsBackToLegacyOnlyWhenStandardIsMissing() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let path = try profile(root: root, folder: "audit", deviceID: "dev_audit")
        let agent = try ExistingAgentProfiles.bind(path: path.path, deviceID: "dev_audit", gatewayURL: gateway)
        let originalRoot = URL(fileURLWithPath: agent.sourceProfilePath).deletingLastPathComponent()
        XCTAssertEqual(try ExistingAgentProfiles.auditLogURL(agent: agent), originalRoot.appendingPathComponent("audit.log"))
        let legacy = originalRoot.appendingPathComponent(".commands-com/audit.log")
        try Data("legacy audit\n".utf8).write(to: legacy)
        XCTAssertEqual(try ExistingAgentProfiles.auditLogURL(agent: agent), legacy)
        let standard = originalRoot.appendingPathComponent("audit.log")
        try Data("standard audit\n".utf8).write(to: standard)
        XCTAssertEqual(try ExistingAgentProfiles.auditLogURL(agent: agent), standard)
        XCTAssertEqual(try String(contentsOf: legacy), "legacy audit\n")
        XCTAssertEqual(try String(contentsOf: standard), "standard audit\n")
    }

    private func temporary() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("existing-profiles-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return root
    }

    private func profile(root: URL, folder: String, deviceID: String, extra: [String: Any] = [:], config: [String: Any]? = nil) throws -> URL {
        let path = root.appendingPathComponent("profiles/\(folder)/profile.json")
        var object: [String: Any] = ["id": folder, "deviceId": deviceID, "name": folder, "provider": "claude", "gatewayUrl": ""]
        object.merge(extra) { _, new in new }
        try NativeFileIO.writeObject(object, to: path)
        if let config { try NativeFileIO.writeObject(config, to: path.deletingLastPathComponent().appendingPathComponent(".commands-com/config.json")) }
        else { try NativeFileIO.privateDirectory(path.deletingLastPathComponent().appendingPathComponent(".commands-com")) }
        return path
    }
}
