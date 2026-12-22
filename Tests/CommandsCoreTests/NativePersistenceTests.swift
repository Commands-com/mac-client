import XCTest
@testable import CommandsCore

final class NativePersistenceTests: XCTestCase {
    func testConfigurationPreflightPreservesExistingPolicyAndCreatesNoRuntimeState() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let runtime = root.appendingPathComponent("runtime")
        var agent = LocalAgent(name: "Running", provider: .claude, workingDirectory: root.path, permissionProfileID: "full")
        _ = try NativeAgentProfile.load(agent: agent, profileRoot: runtime)
        let policyURL = runtime.appendingPathComponent("runtime-policy.json")
        let originalPolicy = try Data(contentsOf: policyURL)

        agent.permissionProfileID = "read-only"
        try CommandsRuntimeHost.validateConfiguration(agent: agent)
        let proposed = try NativeAgentProfile.load(agent: agent, profileRoot: runtime, persistPolicy: false)
        XCTAssertFalse(proposed.policy.modeNone)
        XCTAssertEqual(try Data(contentsOf: policyURL), originalPolicy)
        let unused = root.appendingPathComponent("unstarted-runtime")
        _ = try NativeAgentProfile.load(agent: agent, profileRoot: unused, persistPolicy: false)
        XCTAssertFalse(FileManager.default.fileExists(atPath: unused.path))

        agent.workingDirectory = root.appendingPathComponent("missing-workspace").path
        XCTAssertThrowsError(try CommandsRuntimeHost.validateConfiguration(agent: agent))
        XCTAssertEqual(try Data(contentsOf: policyURL), originalPolicy)
    }

    func testNativeProfileLoadsWithoutAnyCommandsInstallationAndPreservesFullAccess() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let agent = LocalAgent(name: "Native", provider: .codex, executable: "/custom/codex", workingDirectory: root.path,
            permissionProfileID: "full", providerConfig: ["timeoutMs": "12345", "enableGlobalMcp": "true"], sandboxPaths: [root.path])
        let profile = try NativeAgentProfile.load(agent: agent, profileRoot: root.appendingPathComponent("native"))
        XCTAssertTrue(profile.policy.modeNone)
        XCTAssertEqual(profile.executable, "/custom/codex")
        XCTAssertEqual(profile.providerConfig["enableGlobalMcp"], "true")
        XCTAssertEqual(profile.sandboxPaths, [root.path])
        XCTAssertEqual(profile.model, "gpt-6.2-sol")
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("native/.commands-com/config.json").path))
    }

    func testImportedConfigurationRemainsAuthorityAndSourceIsUntouched() throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let sourceURL = root.appendingPathComponent("original/profiles/example/profile.json")
        let definitionURL = root.appendingPathComponent("original/permission-profiles/team.json")
        try NativeFileIO.writeObject(["id": "team", "basedOn": "dev-safe", "shell": ["allowPrefixes": [["git", "status"]]], "mcp": ["allowServers": ["docs"]]], to: definitionURL)
        try NativeFileIO.writeObject(["provider": "claude", "workspace": root.path, "model": "custom-model", "permissionProfileId": "team",
            "systemPrompt": "Keep these instructions", "effort": "high", "sandboxPaths": [root.path],
            "providerConfig": ["command": "/source/claude", "timeoutMs": "10000"],
            "mcpServers": ["docs": ["command": "docs-mcp", "args": ["--read"]]],
            "conversationSettings": ["uploads": ["maxFileBytes": 1024, "enabled": false]]], to: sourceURL)
        let before = try Data(contentsOf: sourceURL)
        let agent = LocalAgent(name: "New identity", provider: .gemini, executable: "/ignored", sourceProfilePath: sourceURL.path, permissionProfileID: "full")
        let profile = try NativeAgentProfile.load(agent: agent, profileRoot: root.appendingPathComponent("native"))
        XCTAssertEqual(profile.provider, .claude); XCTAssertEqual(profile.model, "custom-model")
        XCTAssertEqual(profile.permissionProfileID, "team"); XCTAssertFalse(profile.policy.modeNone)
        XCTAssertEqual(profile.executable, "/source/claude"); XCTAssertEqual(profile.effort, "high")
        XCTAssertEqual((profile.mcpServers["docs"] as? [String: Any])?["command"] as? String, "docs-mcp")
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("native/mcp-servers.json").path))
        XCTAssertEqual((profile.conversationSettings["uploads"] as? [String: Any])?["enabled"] as? Bool, false)
        XCTAssertEqual(try Data(contentsOf: sourceURL), before)
    }

    func testSafeEnvironmentPreservesPathOrderAndRemovesGatewayCredentials() {
        let env = NativeAgentProfile.safeEnvironment(["PATH": "/owner/bin:/usr/bin", "DEVICE_TOKEN": "secret", "DESKTOP_REFRESH_TOKEN": "secret", "COMMANDS_AGENT_HOME": "old", "PROVIDER_CODEX_CLI_COMMAND": "old", "ANTHROPIC_API_KEY": "provider-owned"])
        XCTAssertTrue(env["PATH"]!.hasPrefix("/owner/bin:/usr/bin:"))
        XCTAssertNil(env["DEVICE_TOKEN"]); XCTAssertNil(env["DESKTOP_REFRESH_TOKEN"])
        XCTAssertNil(env["COMMANDS_AGENT_HOME"]); XCTAssertNil(env["PROVIDER_CODEX_CLI_COMMAND"])
        XCTAssertEqual(env["ANTHROPIC_API_KEY"], "provider-owned")
    }

    func testSettingsUseOriginalDefaultsBoundsAndCamelCaseAliases() {
        let value = NativeConversationSettings.normalize(["sessionIdleTtlMs": 1, "uploads": ["maxFileBytes": 999_999_999, "maxProfileBytes": 100 * 1_048_576, "maxRequesterBytes": 999_999_999, "allowedDeclaredMime": "text/*,application/pdf"]])
        XCTAssertEqual(value["session_idle_ttl_ms"] as? Int, 900_000)
        let uploads = value["uploads"] as! [String: Any]
        XCTAssertEqual(uploads["enabled"] as? Bool, true)
        XCTAssertEqual(uploads["expose_in_workspace"] as? Bool, false)
        XCTAssertEqual(uploads["max_file_bytes"] as? Int, 100 * 1_048_576)
        XCTAssertEqual(uploads["max_requester_bytes"] as? Int, 100 * 1_048_576)
        XCTAssertEqual(uploads["allowed_declared_mime"] as? [String], ["text/*", "application/pdf"])
    }

    func testAuditPreservesOriginalJSONLAndRecoversTornTailIdempotently() async throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("audit.log"), journal = NativeRuntimeAudit(url: root.appendingPathComponent("audit.log"))
        try await journal.append(["event_id": "1", "event": "session.message.received", "prompt": "original"])
        let handle = try FileHandle(forWritingTo: url); try handle.seekToEnd(); try handle.write(contentsOf: Data("{torn".utf8)); try handle.close()
        try await journal.append(["event_id": "1", "event": "session.message.received", "prompt": "original"])
        try await journal.append(["event_id": "2", "event": "session.result", "result": "done"])
        let lines = try String(contentsOf: url).split(separator: "\n")
        XCTAssertEqual(lines.count, 2)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).contains { $0.hasSuffix(".fragment") })
        XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? NSNumber)?.intValue, 0o600)
    }

    func testAuditCacheAvoidsRescanningAndNoticesOtherWriters() async throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("audit.log")
        let first = NativeRuntimeAudit(url: url), second = NativeRuntimeAudit(url: url)
        for index in 0..<20 { try await first.append(["event_id": String(index), "event": "test"]) }
        let initialLoads = await first.reloadCount
        XCTAssertEqual(initialLoads, 1)
        try await second.append(["event_id": "external", "event": "test"])
        try await first.append(["event_id": "external", "event": "test"])
        let changedLoads = await first.reloadCount
        XCTAssertEqual(changedLoads, 2)
        XCTAssertEqual(try String(contentsOf: url).split(separator: "\n").count, 21)
    }

    func testDurableAdmissionReplayAndRequestOwnership() async throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let audit = NativeRuntimeAudit(url: root.appendingPathComponent("audit.log"))
        let store = NativeConversationStore(root: root.appendingPathComponent("conversations"), audit: audit)
        _ = try await store.bind(id: "conv_one", requesterID: "alice", deviceID: "device", cwd: root.path, provider: "claude", model: "opus")
        let fingerprint = String(repeating: "a", count: 64)
        guard case .new = try await store.begin(conversationID: "conv_one", messageID: "one", fingerprint: fingerprint, prompt: "hello") else { return XCTFail("expected admission") }
        guard case .pending = try await store.begin(conversationID: "conv_one", messageID: "one", fingerprint: fingerprint, prompt: "hello") else { return XCTFail("must not rerun unknown effects") }
        try await store.commit(conversationID: "conv_one", messageID: "one", result: NativeRunResult(text: "response", sessionID: "session", model: "opus", usage: [:]))
        guard case .replay(let replay) = try await store.begin(conversationID: "conv_one", messageID: "one", fingerprint: fingerprint, prompt: "hello") else { return XCTFail("expected replay") }
        XCTAssertEqual(replay.text, "response")
        let history = try await store.history(conversationID: "conv_one")
        XCTAssertEqual(history.map { $0["role"] as? String }, ["user", "assistant"])
        do { _ = try await store.bind(id: "conv_one", requesterID: "bob", deviceID: "device", cwd: root.path, provider: "claude", model: "opus"); XCTFail("must bind requester") } catch {}
        do { _ = try await store.begin(conversationID: "conv_one", messageID: "one", fingerprint: String(repeating: "b", count: 64), prompt: "different"); XCTFail("must bind content") } catch {}
        let second = NativeConversationStore(root: root.appendingPathComponent("conversations"))
        do { _ = try await second.bind(id: "conv_two", requesterID: "alice", deviceID: "device", cwd: root.path, provider: "claude", model: "opus"); XCTFail("single writer required") } catch {}
    }

    func testAuditFailureRetainsOutcomeForRecoveryAndCompactionIsIdempotent() async throws {
        let root = try temporary(); defer { try? FileManager.default.removeItem(at: root) }
        let fullAudit = NativeRuntimeAudit(url: root.appendingPathComponent("audit.log"), maxBytes: 1)
        let store = NativeConversationStore(root: root.appendingPathComponent("conversations"), audit: fullAudit)
        _ = try await store.bind(id: "conv_one", requesterID: "alice", deviceID: "device", cwd: root.path, provider: "claude", model: "opus")
        _ = try await store.begin(conversationID: "conv_one", messageID: "one", fingerprint: String(repeating: "a", count: 64), prompt: "hello")
        do { try await store.commit(conversationID: "conv_one", messageID: "one", result: NativeRunResult(text: "saved output", sessionID: "session", model: "opus", usage: [:])); XCTFail("must withhold result") } catch {}
        let record = try NativeFileIO.readObject(root.appendingPathComponent("conversations/conv_one/record.json"))
        let turn = (record["prompt_turns"] as! [String: [String: Any]])["one"]!
        let reference = try XCTUnwrap(turn["outcome_ref"] as? String)
        let envelope = try NativeFileIO.readObject(root.appendingPathComponent("conversations/conv_one/" + reference))
        XCTAssertEqual((envelope["outcome"] as? [String: Any])?["result"] as? String, "saved output")
        XCTAssertFalse((record["pending_audits"] as! [String: Any]).isEmpty)
        let other = NativeConversationStore(root: root.appendingPathComponent("other"))
        _ = try await other.bind(id: "conv_two", requesterID: "alice", deviceID: "device", cwd: root.path, provider: "claude", model: "opus")
        try await other.compact(conversationID: "conv_two", summary: "summary", messageID: "compact-one")
        try await other.compact(conversationID: "conv_two", summary: "summary", messageID: "compact-one")
        let current = try await other.bind(id: "conv_two", requesterID: "alice", deviceID: "device", cwd: root.path, provider: "claude", model: "opus")
        XCTAssertNil(current.providerSessionID); XCTAssertEqual(current.contextSummary, "summary")
        let compactHistory = try await other.history(conversationID: "conv_two")
        XCTAssertEqual(compactHistory.count, 1)
    }

    private func temporary() throws -> URL {
        // The desktop deliberately rejects /var workspaces. Use the canonical
        // writable test root rather than Foundation's /var/folders temp alias.
        let url = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("native-persistence-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }
}
