import XCTest
@testable import CommandsCore

final class LocalProfileImportTests: XCTestCase {
    func testImportPreservesProviderAndPolicyWithoutCopyingCredentials() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        let url = folder.appendingPathComponent("profile.json")
        let source: [String: Any] = ["name": "My agent", "deviceId": "existing-device", "provider": "claude_cli",
            "permissionProfileId": "custom-policy", "permissions": "full", "workspace": "/tmp/work",
            "model": "example", "providerConfig": ["API_KEY": "test-secret"]]
        let bytes = try JSONSerialization.data(withJSONObject: source)
        try bytes.write(to: url)
        let agent = try LocalProfileImport.load(path: url.path)
        XCTAssertEqual(agent.provider, .claudeCLI)
        XCTAssertEqual(agent.provider.runtimeID, "claude_cli")
        XCTAssertEqual(agent.permissionProfileID, "custom-policy")
        XCTAssertEqual(agent.workingDirectory, "/tmp/work")
        XCTAssertEqual(agent.sourceProfilePath, url.path)
        XCTAssertNotEqual(agent.id, "existing-device")
        XCTAssertTrue(agent.providerConfig.isEmpty)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(agent), as: UTF8.self).contains("test-secret"))
        XCTAssertEqual(try Data(contentsOf: url), bytes)
    }

    func testEncryptedProviderConfigurationFailsExplicitly() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".json")
        defer { try? FileManager.default.removeItem(at: url) }
        let bytes = Data("{\"provider\":\"claude\",\"providerConfig\":{\"TOKEN\":{\"__enc__\":true,\"data\":\"ciphertext\"}}}".utf8)
        try bytes.write(to: url)
        XCTAssertThrowsError(try LocalProfileImport.load(path: url.path)) { error in
            XCTAssertTrue(error.localizedDescription.contains("encrypted"))
        }
    }

    func testLegacySavedAgentKeepsCLIIdentityAndGainsEditablePolicy() throws {
        let data = Data("{\"id\":\"old\",\"name\":\"Claude Code\",\"provider\":\"claude\",\"model\":\"\",\"executable\":\"\",\"workingDirectory\":\"\"}".utf8)
        var agent = try JSONDecoder().decode(LocalAgent.self, from: data)
        XCTAssertEqual(agent.provider.runtimeID, "claude_cli")
        XCTAssertEqual(agent.permissionProfileID, "read-only")
        agent.permissionProfileID = "full"
        let restored = try JSONDecoder().decode(LocalAgent.self, from: JSONEncoder().encode(agent))
        XCTAssertEqual(restored.permissionProfileID, "full")
        XCTAssertEqual(restored.provider, .claudeCLI)
    }
}
