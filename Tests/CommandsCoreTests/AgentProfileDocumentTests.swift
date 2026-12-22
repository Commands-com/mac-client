import Foundation
import XCTest
@testable import CommandsCore

final class AgentProfileDocumentTests: XCTestCase {
    private let gateway = URL(string: "https://gateway.example/team")!

    func testDisplaysOriginalProfileAndCustomPermissionsWithoutWriting() async throws {
        let fixture = try Fixture(gateway: gateway, extra: [
            "name": "Research agent", "model": "model-fixture", "workspace": "/tmp/research-workspace",
            "provider": "codex_cli", "permissionProfileId": "research",
            "systemPrompt": "Read the project and explain your findings.",
            "providerConfig": ["command": "/opt/homebrew/bin/codex", "reasoning": "high"],
            "sandboxPaths": ["/tmp/reference"], "conversationSettings": ["uploads": ["enabled": false]]
        ])
        defer { fixture.remove() }
        try fixture.write(["id": "research", "name": "Research access", "basedOn": "dev-safe", "decisionMode": "block",
            "allowedCwdRoots": ["/tmp/reference"], "blockedPathRoots": ["/tmp/private"],
            "shell": ["allowPrefixes": [["git", "status"]], "denyPrefixes": [["rm"]]],
            "mcp": ["allowServers": ["docs"], "allowTools": ["docs__search"], "denyTools": ["docs__write"]]],
            relative: "permission-profiles/research.json")
        let before = try fixture.snapshot()
        let document = try await AgentProfileDocument.read(agent: fixture.agent, gatewayURL: gateway)
        XCTAssertEqual(document.title, "Research agent")
        XCTAssertEqual(document.subtitle, "Codex CLI")
        XCTAssertEqual(field("Executable", in: document), "/opt/homebrew/bin/codex")
        XCTAssertEqual(field("Permission profile", in: document), "Research access")
        XCTAssertTrue(field("Allowed working directories", in: document).contains("/tmp/reference"))
        XCTAssertTrue(field("Blocked paths", in: document).contains("/tmp/private"))
        XCTAssertTrue(field("Shell rules", in: document).contains("git"))
        XCTAssertEqual(field("Allowed MCP tools", in: document), "docs__search")
        XCTAssertEqual(field("Provider sandbox", in: document), "workspace-write")
        XCTAssertEqual(field("System instructions", in: document), "Read the project and explain your findings.")
        XCTAssertTrue(document.warnings.isEmpty)
        XCTAssertEqual(try fixture.snapshot(), before, "Opening a profile must not rewrite any original file or create runtime artifacts.")
    }

    func testRejectsDifferentAgentGatewayAndRegistrationConflict() async throws {
        let fixture = try Fixture(gateway: gateway)
        defer { fixture.remove() }
        var other = fixture.agent
        other.id = "dev_other"
        await assertReadFails(agent: other, gateway: gateway)
        await assertReadFails(agent: fixture.agent, gateway: URL(string: "https://other.example")!)
        try fixture.write(["deviceId": "dev_other", "gatewayUrl": gateway.absoluteString],
                          relative: "profiles/fixture/.commands-com/config.json")
        await assertReadFails(agent: fixture.agent, gateway: gateway)
    }

    func testRedactsNestedSecretsEncryptedValuesEnvironmentHeadersAndCopies() async throws {
        let secretValues = ["fixture-api-value", "fixture-password-value", "fixture-private-data", "fixture-auth-value",
                            "fixture-env-value", "fixture-ciphertext", "fixture-named-value", "fixture-argument-value",
                            "fixture-registry-token", "fixture-header-value", "fixture-json-value", "fixture-mixed-case-value", "fixture-auth-header"]
        let embeddedJSON = #"{"nested":{"clientSecret":"fixture-json-value","model":"tiny"}}"#
        let fixture = try Fixture(gateway: gateway, extra: [
            "providerConfig": ["apiKey": secretValues[0], "nested": ["password": secretValues[1]],
                "privateKey": secretValues[2], "saved": ["__encrypted": true, "data": secretValues[5]],
                "named": ["name": "API_KEY", "value": secretValues[6]], "encoded": embeddedJSON,
                "nestedCase": ["aPi_KeY": secretValues[11], "authHeader": secretValues[12]], "maxTokens": 8192,
                "maxOutputTokens": 4096, "tokenLimit": 16384],
            "mcpServers": ["docs": ["command": "node", "args": ["server.js", "--token", secretValues[7]],
                "env": ["UNUSUAL_NAME": secretValues[4]], "headers": ["Authorization": "Bearer " + secretValues[3],
                    "X-Unusual-Header": secretValues[9]]]],
            "systemPrompt": "Do useful work. Copied credential: \(secretValues[0])"
        ], configExtra: ["deviceToken": secretValues[8]])
        defer { fixture.remove() }
        let document = try await AgentProfileDocument.read(agent: fixture.agent, gatewayURL: gateway)
        let all = flattened(document)
        for secret in secretValues { XCTAssertFalse(all.contains(secret), "A synthetic secret escaped display redaction.") }
        XCTAssertTrue(all.contains("[REDACTED]"))
        XCTAssertTrue(field("MCP servers", in: document).contains("server.js"))
        XCTAssertTrue(field("Provider settings", in: document).contains("tiny"))
        XCTAssertTrue(field("Provider settings", in: document).contains("8192"))
        XCTAssertTrue(field("Provider settings", in: document).contains("4096"))
        XCTAssertTrue(field("Provider settings", in: document).contains("16384"))
        XCTAssertTrue(field("System instructions", in: document).contains("Do useful work."))
        XCTAssertFalse(all.contains("__encrypted"))
    }

    func testReadsMCPFileAndRedactsURLsPEMAndSecretAssignments() async throws {
        let fixture = try Fixture(gateway: gateway)
        defer { fixture.remove() }
        let mcpURL = fixture.root.appendingPathComponent("mcp.json")
        try fixture.write(["mcpServers": ["docs": ["type": "http", "url": "https://user:fixture-url-password@example.test/?token=fixture-query-token",
            "headers": ["X-Key": "fixture-external-header"]]]], relative: "mcp.json")
        var profile = try NativeFileIO.readObject(fixture.profile)
        profile["mcpConfigPath"] = mcpURL.path
        profile["systemPrompt"] = "Use API_KEY=fixture-inline-key.\n-----BEGIN PRIVATE KEY-----\nfixture-pem-content\n-----END PRIVATE KEY-----\nBearer fixture-bearer-value"
        profile["providerConfig"] = ["args": ["--api-key=fixture-inline-argument"], "commandLine": "tool --client-secret fixture-command-secret"]
        try NativeFileIO.writeObject(profile, to: fixture.profile)
        let before = try fixture.snapshot()
        let document = try await AgentProfileDocument.read(agent: fixture.agent, gatewayURL: gateway)
        for secret in ["fixture-url-password", "fixture-query-token", "fixture-external-header", "fixture-inline-key",
                       "fixture-pem-content", "fixture-bearer-value", "fixture-inline-argument", "fixture-command-secret"] {
            XCTAssertFalse(flattened(document).contains(secret))
        }
        XCTAssertTrue(field("MCP servers", in: document).contains("example.test"))
        XCTAssertEqual(try fixture.snapshot(), before)
    }

    func testMalformedOptionalConfigurationShowsWarningsWithoutReadingCredentials() async throws {
        let fixture = try Fixture(gateway: gateway, extra: ["permissionProfileId": "missing-custom", "mcpServers": "{invalid json"])
        defer { fixture.remove() }
        // Invalid credentials would fail if the display reader tried to load
        // original identity material. The profile inspector must not do so.
        let credentials = fixture.profile.deletingLastPathComponent().appendingPathComponent(".commands-com/identity.json")
        try Data("not a credential file".utf8).write(to: credentials)
        let document = try await AgentProfileDocument.read(agent: fixture.agent, gatewayURL: gateway)
        XCTAssertEqual(document.warnings.count, 2)
        XCTAssertEqual(field("Profile ID", in: document), "missing-custom")
        XCTAssertEqual(try String(contentsOf: credentials), "not a credential file")
    }

    func testBuiltInPermissionsAndUnsupportedProviderRemainReadable() async throws {
        let fixture = try Fixture(gateway: gateway, extra: ["provider": "custom_plugin", "permissionProfileId": "read-only"])
        defer { fixture.remove() }
        let document = try await AgentProfileDocument.read(agent: fixture.agent, gatewayURL: gateway)
        XCTAssertEqual(document.subtitle, "custom_plugin")
        XCTAssertEqual(field("Permission profile", in: document), "Read-Only")
        XCTAssertTrue(field("Shell rules", in: document).contains("/usr/bin/textutil"))
    }

    func testRejectsSymlinkAndOversizedProfile() async throws {
        let fixture = try Fixture(gateway: gateway)
        defer { fixture.remove() }
        let other = fixture.root.appendingPathComponent("other.json")
        try FileManager.default.moveItem(at: fixture.profile, to: other)
        try FileManager.default.createSymbolicLink(at: fixture.profile, withDestinationURL: other)
        await assertReadFails(agent: fixture.agent, gateway: gateway)
        try FileManager.default.removeItem(at: fixture.profile)
        try Data(repeating: 32, count: 1_048_577).write(to: fixture.profile)
        await assertReadFails(agent: fixture.agent, gateway: gateway)
    }

    private func assertReadFails(agent: LocalAgent, gateway: URL, file: StaticString = #filePath, line: UInt = #line) async {
        do {
            _ = try await AgentProfileDocument.read(agent: agent, gatewayURL: gateway)
            XCTFail("Expected profile binding/read failure", file: file, line: line)
        } catch { /* Expected: no content returned. */ }
    }

    private func field(_ label: String, in document: AgentProfileDocument) -> String {
        document.sections.flatMap(\.fields).first(where: { $0.label == label })?.value ?? ""
    }

    private func flattened(_ document: AgentProfileDocument) -> String {
        ([document.title, document.subtitle, document.sourcePath, document.redactedJSON]
         + document.warnings + document.sections.flatMap { [$0.title] + $0.fields.flatMap { [$0.label, $0.value] } }).joined(separator: "\n")
    }

    private struct Fixture {
        let root: URL
        let profile: URL
        let agent: LocalAgent
        init(gateway: URL, extra: [String: Any] = [:], configExtra: [String: Any] = [:]) throws {
            root = FileManager.default.temporaryDirectory.appendingPathComponent("profile-document-" + UUID().uuidString)
            profile = root.appendingPathComponent("profiles/fixture/profile.json")
            var object: [String: Any] = ["id": "fixture", "deviceId": "dev_fixture", "name": "Fixture agent",
                "gatewayUrl": gateway.absoluteString, "provider": "claude", "permissionProfileId": "read-only"]
            object.merge(extra) { _, new in new }
            try NativeFileIO.writeObject(object, to: profile)
            var config: [String: Any] = ["deviceId": "dev_fixture", "gatewayUrl": gateway.absoluteString]
            config.merge(configExtra) { _, new in new }
            try NativeFileIO.writeObject(config, to: profile.deletingLastPathComponent().appendingPathComponent(".commands-com/config.json"))
            agent = try ExistingAgentProfiles.bind(path: profile.path, deviceID: "dev_fixture", gatewayURL: gateway)
        }
        func write(_ value: [String: Any], relative: String) throws {
            try NativeFileIO.writeObject(value, to: root.appendingPathComponent(relative))
        }
        func snapshot() throws -> [String: Data] {
            var result: [String: Data] = [:]
            let files = FileManager.default.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey])!
            for case let file as URL in files where try file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true {
                result[file.path] = try Data(contentsOf: file)
            }
            return result
        }
        func remove() { try? FileManager.default.removeItem(at: root) }
    }
}
