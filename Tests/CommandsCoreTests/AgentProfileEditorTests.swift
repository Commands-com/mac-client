import Darwin
import Foundation
import XCTest
@testable import CommandsCore

final class AgentProfileEditorTests: XCTestCase {
    private let gateway = URL(string: "https://gateway.example/team")!

    func testDenyAllRuleRoundTripsIntoAnIsolatedPolicyWithoutChangingSharedDefinition() async throws {
        let definition: [String: Any] = ["id": "shared", "name": "Shared rules", "basedOn": "dev-safe", "decisionMode": "block",
            "shell": ["allowPrefixes": [["*"]], "futureRule": "preserved"], "blockedPathRoots": ["/private/fixture-blocked"]]
        let fixture = try Fixture(gateway: gateway, extra: ["permissionProfileId": "shared"], definition: definition)
        defer { fixture.remove() }
        let originalURL = fixture.root.appendingPathComponent("permission-profiles/shared.json")
        let originalBytes = try Data(contentsOf: originalURL)
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        var draft = session.draft
        draft.permissionRules?.shellDenyPrefixes = [["*"]]
        let saved = try await AgentProfileEditor.save(session: session, draft: draft)
        XCTAssertNotEqual(saved.agent.permissionProfileID, "shared")
        XCTAssertEqual(try Data(contentsOf: originalURL), originalBytes)
        let reloaded = try await AgentProfileEditor.load(agent: saved.agent, gatewayURL: gateway)
        XCTAssertEqual(reloaded.draft.permissionRules?.shellAllowPrefixes, [["*"]])
        XCTAssertEqual(reloaded.draft.permissionRules?.shellDenyPrefixes, [["*"]])
        XCTAssertEqual(reloaded.draft.permissionRules?.blockedPathRoots, ["/private/fixture-blocked"])
        let runtime = try NativeAgentProfile.load(agent: saved.agent, profileRoot: fixture.root.appendingPathComponent("unused"), persistPolicy: false)
        XCTAssertEqual(runtime.policy.toolViolation(name: "Bash", input: ["command": "echo fixture"], cwd: runtime.workingDirectory), "shell_command_denied_*")
        let copied = try NativeFileIO.readObject(fixture.root.appendingPathComponent("permission-profiles/\(saved.agent.permissionProfileID).json"))
        XCTAssertEqual((copied["shell"] as? [String: Any])?["futureRule"] as? String, "preserved")
        await AgentProfileEditor.discard(session: reloaded)
    }

    func testUnsupportedProviderSettingsRejectNewValuesAndPreserveExistingOnRename() async throws {
        for provider in [LocalProvider.codex, .gemini, .ollama] {
            let fixture = try Fixture(gateway: gateway, extra: ["provider": provider.runtimeID,
                "effort": "previously-saved-effort", "mcpConfigPath": "/previously/saved/mcp.json"])
            defer { fixture.remove() }
            let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
            let before = try fixture.snapshot()
            var effort = session.draft; effort.effort = "high"
            await expectFailure { _ = try await AgentProfileEditor.save(session: session, draft: effort) }
            var mcp = session.draft; mcp.mcpConfigPath = "/new/mcp.json"
            await expectFailure { _ = try await AgentProfileEditor.save(session: session, draft: mcp) }
            XCTAssertEqual(try fixture.snapshot(), before)
            var renamed = session.draft; renamed.name = "Renamed fixture"
            _ = try await AgentProfileEditor.save(session: session, draft: renamed)
            let saved = try fixture.object()
            XCTAssertEqual(saved["effort"] as? String, "previously-saved-effort")
            XCTAssertEqual(saved["mcpConfigPath"] as? String, "/previously/saved/mcp.json")
        }
    }

    func testClaudeCLIEffortSavesAndReachesRuntimeArguments() async throws {
        let fixture = try Fixture(gateway: gateway, extra: ["provider": "claude_cli", "providerConfig": ["command": "/usr/bin/true"]])
        defer { fixture.remove() }
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        var draft = session.draft; draft.effort = "high"
        let saved = try await AgentProfileEditor.save(session: session, draft: draft)
        let runtime = try NativeAgentProfile.load(agent: saved.agent, profileRoot: fixture.root.appendingPathComponent("unused"), persistPolicy: false)
        let invocation = try NativeProviderRunner.cliInvocation(profile: runtime,
            request: NativeRunRequest(prompt: "Fixture", cwd: runtime.workingDirectory, requestID: "effort-test"), model: runtime.model)
        let index = try XCTUnwrap(invocation.arguments.firstIndex(of: "--effort"))
        XCTAssertEqual(invocation.arguments[index + 1], "high")
    }

    func testOllamaPreservesPreviouslyIgnoredMCPSettingsWithoutEnablingServers() throws {
        let fixture = try Fixture(gateway: gateway, extra: ["provider": "ollama",
            "mcpServers": ["fixture": ["command": "unused-mcp-command"]]])
        defer { fixture.remove() }
        let before = try fixture.snapshot()
        let runtime = try NativeAgentProfile.load(agent: fixture.agent, profileRoot: fixture.root.appendingPathComponent("unused"), persistPolicy: false)
        XCTAssertTrue(runtime.mcpServers.isEmpty)
        XCTAssertEqual(try fixture.snapshot(), before)
    }

    func testSwitchingToOllamaValidatesItsPreviouslySavedEndpoint() async throws {
        let fixture = try Fixture(gateway: gateway, extra: ["providerConfig": ["baseUrl": "https://remote.example.invalid"]])
        defer { fixture.remove() }
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        let before = try fixture.snapshot()
        var switched = session.draft; switched.providerID = "ollama"
        await expectFailure { try await AgentProfileEditor.validate(session: session, draft: switched) }
        await expectFailure { _ = try await AgentProfileEditor.save(session: session, draft: switched) }
        XCTAssertEqual(try fixture.snapshot(), before)
        var renamed = session.draft; renamed.name = "Unrelated edit"
        try await AgentProfileEditor.validate(session: session, draft: renamed)
        _ = try await AgentProfileEditor.save(session: session, draft: renamed)
        XCTAssertEqual((try fixture.object()["providerConfig"] as? [String: Any])?["baseUrl"] as? String, "https://remote.example.invalid")
    }

    func testOllamaEditorRejectsEndpointsTheRuntimeCannotUseBeforeWriting() async throws {
        let fixture = try Fixture(gateway: gateway, extra: ["provider": "ollama", "providerConfig": ["baseUrl": "http://localhost:11434"]])
        defer { fixture.remove() }
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        let before = try fixture.snapshot()
        for invalid in ["https://ollama.example.invalid", "http://192.168.1.10:11434", "file:///tmp/ollama",
                        "http://name:secret@localhost:11434", "http://localhost:11434?token=secret",
                        "http://localhost:11434#fragment", "http://localhost:0", "http://localhost:65536"] {
            var draft = session.draft; draft.ollamaBaseURL = invalid
            await expectFailure { try await AgentProfileEditor.validate(session: session, draft: draft) }
            await expectFailure { _ = try await AgentProfileEditor.save(session: session, draft: draft) }
            XCTAssertThrowsError(try NativeProviderRunner.ollamaEndpoint(baseURL: invalid))
            XCTAssertEqual(try fixture.snapshot(), before)
        }
        for valid in ["http://127.0.0.1:11435", "https://LOCALHOST:11434", "http://[::1]:11434"] {
            let current = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
            var draft = current.draft; draft.ollamaBaseURL = valid
            try await AgentProfileEditor.validate(session: current, draft: draft)
            let saved = try await AgentProfileEditor.save(session: current, draft: draft)
            let profile = try fixture.object()
            XCTAssertEqual(profile["ollamaBaseUrl"] as? String, valid)
            XCTAssertEqual((profile["providerConfig"] as? [String: Any])?["baseUrl"] as? String, valid)
            let runtime = try NativeAgentProfile.load(agent: saved.agent, profileRoot: fixture.root.appendingPathComponent("test-runtime"))
            XCTAssertEqual(try NativeProviderRunner.ollamaEndpoint(baseURL: runtime.ollamaBaseURL),
                           try NativeProviderRunner.ollamaEndpoint(baseURL: valid))
        }
        let current = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        var cleared = current.draft; cleared.ollamaBaseURL = ""
        let saved = try await AgentProfileEditor.save(session: current, draft: cleared)
        let runtime = try NativeAgentProfile.load(agent: saved.agent, profileRoot: fixture.root.appendingPathComponent("test-runtime"))
        XCTAssertEqual(runtime.ollamaBaseURL, "http://127.0.0.1:11434")
    }

    func testEditsOnlyChangedFieldsPreservingSecretsIdentityAndUnknownConfiguration() async throws {
        let fixture = try Fixture(gateway: gateway, extra: [
            "providerConfig": ["apiKey": ["__encrypted": true, "data": "fixture-ciphertext"], "command": "/bin/old-cli", "unknown": ["nested": 42]],
            "deviceName": "stable-registration-name", "auditLogPath": "/fixture/original-audit.log", "allowSharedAgentCalls": true,
            "interfaces": [["routeId": "fixture-route", "providerSecretRefs": ["secret": "fixture-ref"]]],
            "conversationSettings": ["uploads": ["max_profile_bytes": 123456]], "futureConfig": ["nested": [1, 2, 3]]
        ])
        defer { fixture.remove() }
        let before = try fixture.object(), registration = try Data(contentsOf: fixture.config)
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        var draft = session.draft
        draft.name = "Updated fixture"; draft.model = "model-test"; draft.executable = "/bin/new-cli"
        draft.systemPrompt = "Explain the source code."; draft.effort = "high"
        XCTAssertEqual(Set(AgentProfileEditor.changedFieldNames(session: session, draft: draft)), ["name", "model", "executable", "systemPrompt", "effort"])
        try await AgentProfileEditor.validate(session: session, draft: draft)
        let saved = try await AgentProfileEditor.save(session: session, draft: draft)
        XCTAssertEqual(saved.agent.id, fixture.agent.id)
        XCTAssertEqual(saved.agent.name, "Updated fixture")
        let after = try fixture.object()
        for key in ["id", "deviceId", "deviceName", "gatewayUrl", "connectionMode", "auditLogPath", "allowSharedAgentCalls", "interfaces", "conversationSettings", "futureConfig"] {
            XCTAssertTrue(equal(before[key], after[key]), "An unrelated configuration field changed: \(key)")
        }
        let oldConfig = before["providerConfig"] as! [String: Any], newConfig = after["providerConfig"] as! [String: Any]
        XCTAssertTrue(equal(oldConfig["apiKey"], newConfig["apiKey"]))
        XCTAssertTrue(equal(oldConfig["unknown"], newConfig["unknown"]))
        XCTAssertEqual(newConfig["command"] as? String, "/bin/new-cli")
        XCTAssertEqual(try Data(contentsOf: fixture.config), registration)
        XCTAssertFalse(String(decoding: try Data(contentsOf: fixture.profile), as: UTF8.self).contains("[REDACTED]"))
    }

    func testNativePreflightRejectsUnusableProviderConfigurationWithoutWrites() throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("native-preflight-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let mcp = root.appendingPathComponent("mcp.json")
        try NativeFileIO.writeObject(["mcpServers": ["docs": ["command": "fixture-mcp"]]], to: mcp)
        for provider in [LocalProvider.codex, .gemini] {
            let agent = LocalAgent(name: "Fixture", provider: provider, workingDirectory: root.path, mcpConfigPath: mcp.path)
            XCTAssertThrowsError(try CommandsRuntimeHost.validateConfiguration(agent: agent)) {
                XCTAssertTrue($0.localizedDescription.contains("MCP"))
            }
        }
        let remote = LocalAgent(name: "Fixture", provider: .ollama, workingDirectory: root.path, ollamaBaseURL: "https://remote.example.test")
        XCTAssertThrowsError(try CommandsRuntimeHost.validateConfiguration(agent: remote))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: root.path), ["mcp.json"])
    }

    func testNativeSandboxPathsExpandTildeConsistentlyWithEditor() throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("native-tilde-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let agent = LocalAgent(name: "Fixture", provider: .claude, workingDirectory: root.path,
            permissionProfileID: "full", sandboxPaths: ["~/fixture-extra", root.path])
        let profile = try NativeAgentProfile.load(agent: agent, profileRoot: root.appendingPathComponent("unused"), persistPolicy: false)
        XCTAssertEqual(profile.sandboxPaths, [("~/fixture-extra" as NSString).expandingTildeInPath, root.path])
        XCTAssertFalse(FileManager.default.fileExists(atPath: profile.profileRoot.path))
    }

    func testOrdinaryEnvironmentValuesDoNotLockUnrelatedFieldsOrBuiltInRules() async throws {
        let fixture = try Fixture(gateway: gateway, extra: ["workspace": "/tmp/plain-workspace", "systemPrompt": "Use stdout for output",
            "mcpServers": ["docs": ["command": "node", "env": ["OUTPUT": "stdout", "HOME": "/tmp/plain-workspace"],
                                     "headers": ["Accept": "application/json"]]]])
        defer { fixture.remove() }
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        XCTAssertFalse(session.lockedFields.contains("workingDirectory"))
        XCTAssertFalse(session.lockedFields.contains("systemPrompt"))
        XCTAssertEqual(session.draft.systemPrompt, "Use stdout for output")
        XCTAssertNotNil(session.permissionOptions.first { $0.id == "read-only" }?.rules)
        var draft = session.draft; draft.systemPrompt = "Typed [REDACTED] temporarily"
        XCTAssertFalse(session.lockedFields.contains("systemPrompt"), "Typing placeholder text cannot dynamically lock the field.")
        draft.systemPrompt = "Corrected input"
        try await AgentProfileEditor.validate(session: session, draft: draft)
    }

    func testLargePermissionDirectoryKeepsSelectedProfileEditable() async throws {
        let fixture = try Fixture(gateway: gateway, extra: ["permissionProfileId": "zz-selected"])
        defer { fixture.remove() }
        for index in 0..<513 {
            let id = String(format: "copy-%03d", index)
            try NativeFileIO.writeObject(["id": id, "basedOn": "read-only", "decisionMode": "block"], to: fixture.root.appendingPathComponent("permission-profiles/\(id).json"))
        }
        try NativeFileIO.writeObject(["id": "zz-selected", "basedOn": "read-only", "decisionMode": "block", "name": "Current rules"],
            to: fixture.root.appendingPathComponent("permission-profiles/zz-selected.json"))
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        XCTAssertEqual(session.draft.permissionProfileID, "zz-selected")
        XCTAssertNotNil(session.draft.permissionRules)
        XCTAssertEqual(session.permissionOptions.count, 515)
        XCTAssertFalse(session.warnings.isEmpty)
        var draft = session.draft; draft.name = "Still editable"
        _ = try await AgentProfileEditor.save(session: session, draft: draft)
        XCTAssertEqual(try fixture.object()["name"] as? String, "Still editable")
    }

    func testNoOpSaveAndValidationDoNotWriteAnyFiles() async throws {
        let fixture = try Fixture(gateway: gateway)
        defer { fixture.remove() }
        let before = try fixture.snapshot()
        let modified = try fixture.profile.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        try await AgentProfileEditor.validate(session: session, draft: session.draft)
        _ = try await AgentProfileEditor.save(session: session, draft: session.draft)
        XCTAssertEqual(try fixture.snapshot(), before)
        XCTAssertEqual(try fixture.profile.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate, modified)
    }

    func testProtectedFieldsNeverBecomeEditableOrOverwriteOriginalValues() async throws {
        let fixture = try Fixture(gateway: gateway, extra: [
            "name": "Agent fixture-api-secret", "systemPrompt": "Credential fixture-api-secret",
            "providerConfig": ["apiKey": "fixture-api-secret", "command": ["__encrypted": true, "data": "fixture-command-cipher"]]
        ])
        defer { fixture.remove() }
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        XCTAssertTrue(session.lockedFields.isSuperset(of: ["name", "systemPrompt", "executable"]))
        XCTAssertFalse(session.draft.name.contains("fixture-api-secret"))
        XCTAssertFalse(session.agent.name.contains("fixture-api-secret"))
        var invalid = session.draft; invalid.executable = "/bin/replace"
        await expectFailure { try await AgentProfileEditor.validate(session: session, draft: invalid) }
        var draft = session.draft
        draft.permissionRules?.blockedPathRoots = ["/tmp/blocked-fixture"]
        let saved = try await AgentProfileEditor.save(session: session, draft: draft)
        let profile = try fixture.object()
        XCTAssertEqual(profile["name"] as? String, "Agent fixture-api-secret")
        XCTAssertEqual(profile["systemPrompt"] as? String, "Credential fixture-api-secret")
        let definition = try NativeFileIO.readObject(fixture.root.appendingPathComponent("permission-profiles/\(saved.agent.permissionProfileID).json"))
        XCTAssertEqual(definition["name"] as? String, "Agent custom access")
        XCTAssertFalse(String(decoding: try JSONSerialization.data(withJSONObject: definition), as: UTF8.self).contains("[REDACTED]"))
    }

    func testClonesCustomRulesPreservingSharedOriginalUnknownKeysAndOmissions() async throws {
        let definition: [String: Any] = ["id": "shared", "name": "Shared rules", "basedOn": "dev-safe", "decisionMode": "block", "builtIn": false,
            "shell": ["futureRule": ["enabled": true]], "mcp": ["allowTools": ["docs__read"], "futureMCP": 7],
            "futurePolicy": ["nested": true]]
        let fixture = try Fixture(gateway: gateway, extra: ["permissionProfileId": "shared"], definition: definition)
        defer { fixture.remove() }
        let originalPath = fixture.root.appendingPathComponent("permission-profiles/shared.json")
        let original = try Data(contentsOf: originalPath)
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        XCTAssertEqual(session.draft.permissionRules?.shellAllowPrefixesEnabled, false)
        XCTAssertEqual(session.draft.permissionRules?.mcpAllowServersEnabled, false)
        var draft = session.draft
        draft.permissionRules?.allowedCwdRoots = ["/tmp/additional-fixture"]
        let saved = try await AgentProfileEditor.save(session: session, draft: draft)
        XCTAssertNotEqual(saved.agent.permissionProfileID, "shared")
        XCTAssertEqual(try Data(contentsOf: originalPath), original)
        let copy = try NativeFileIO.readObject(fixture.root.appendingPathComponent("permission-profiles/\(saved.agent.permissionProfileID).json"))
        XCTAssertTrue(equal(copy["futurePolicy"], definition["futurePolicy"]))
        let shell = copy["shell"] as! [String: Any], mcp = copy["mcp"] as! [String: Any]
        XCTAssertNil(shell["allowPrefixes"])
        XCTAssertNil(mcp["allowServers"])
        XCTAssertTrue(equal(shell["futureRule"], (definition["shell"] as! [String: Any])["futureRule"]))
        XCTAssertEqual(mcp["futureMCP"] as? Int, 7)
        XCTAssertEqual(copy["allowedCwdRoots"] as? [String], ["/tmp/additional-fixture"])
        XCTAssertEqual(copy["builtIn"] as? Bool, false)
    }

    func testExplicitEmptyRestrictionsRemainDifferentFromMissingAndWildcard() async throws {
        let fixture = try Fixture(gateway: gateway, extra: ["permissions": "dev-safe"])
        defer { fixture.remove() }
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        var draft = session.draft
        XCTAssertEqual(draft.permissionRules?.shellAllowPrefixes, [["*"]])
        draft.permissionRules?.shellAllowPrefixes = []
        draft.permissionRules?.mcpAllowServers = []
        let saved = try await AgentProfileEditor.save(session: session, draft: draft)
        let copy = try NativeFileIO.readObject(fixture.root.appendingPathComponent("permission-profiles/\(saved.agent.permissionProfileID).json"))
        XCTAssertEqual((copy["shell"] as? [String: Any])?["allowPrefixes"] as? [[String]], [])
        XCTAssertEqual((copy["mcp"] as? [String: Any])?["allowServers"] as? [String], [])
    }

    func testSelectingBuiltInClearsCustomOverrideWithoutMutatingCustomFile() async throws {
        let fixture = try Fixture(gateway: gateway, extra: ["permissionProfileId": "shared"], definition: [
            "id": "shared", "name": "Shared", "basedOn": "dev-safe", "decisionMode": "block"])
        defer { fixture.remove() }
        let original = try Data(contentsOf: fixture.root.appendingPathComponent("permission-profiles/shared.json"))
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        var draft = session.draft
        let selected = try XCTUnwrap(session.permissionOptions.first { $0.id == "read-only" })
        draft.permissionProfileID = selected.id; draft.permissionRules = selected.rules
        let saved = try await AgentProfileEditor.save(session: session, draft: draft)
        XCTAssertEqual(saved.agent.permissionProfileID, "read-only")
        XCTAssertNil(try fixture.object()["permissionProfileId"])
        XCTAssertEqual(try fixture.object()["permissions"] as? String, "read-only")
        XCTAssertEqual(try Data(contentsOf: fixture.root.appendingPathComponent("permission-profiles/shared.json")), original)
    }

    func testOptimisticConflictsRejectProfileRegistrationAndPermissionChanges() async throws {
        for target in ["profile", "registration", "permission"] {
            let fixture = try Fixture(gateway: gateway, extra: ["permissionProfileId": "shared"], definition: [
                "id": "shared", "name": "Shared", "basedOn": "dev-safe", "decisionMode": "block"])
            defer { fixture.remove() }
            let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
            var draft = session.draft; draft.name = "Our change"
            let url = target == "profile" ? fixture.profile : target == "registration" ? fixture.config : fixture.root.appendingPathComponent("permission-profiles/shared.json")
            var object = try NativeFileIO.readObject(url); object["externalChange"] = true
            try NativeFileIO.writeObject(object, to: url)
            let before = try fixture.snapshot()
            await expectFailure { try await AgentProfileEditor.validate(session: session, draft: draft) }
            await expectFailure { _ = try await AgentProfileEditor.save(session: session, draft: draft) }
            XCTAssertEqual(try fixture.snapshot(), before)
        }
    }

    func testValidationRejectsUnsafeOrMaskedInputsWithoutWriting() async throws {
        let fixture = try Fixture(gateway: gateway)
        defer { fixture.remove() }
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        let before = try fixture.snapshot()
        var cases: [AgentProfileDraft] = []
        var invalid = session.draft; invalid.name = ""; cases.append(invalid)
        invalid = session.draft; invalid.model = "[REDACTED]"; cases.append(invalid)
        invalid = session.draft; invalid.workingDirectory = "/etc"; cases.append(invalid)
        invalid = session.draft; invalid.sandboxPaths = ["relative-path"]; cases.append(invalid)
        invalid = session.draft; invalid.ollamaBaseURL = "https://user:password@example.test"; cases.append(invalid)
        invalid = session.draft; invalid.permissionRules?.basedOn = "unknown"; cases.append(invalid)
        invalid = session.draft; invalid.permissionRules?.shellAllowPrefixes = [[]]; cases.append(invalid)
        invalid = session.draft; invalid.permissionRules?.mcpAllowServers = [""]; cases.append(invalid)
        invalid = session.draft; invalid.permissionProfileID = "../escape"; cases.append(invalid)
        for draft in cases { await expectFailure { try await AgentProfileEditor.validate(session: session, draft: draft) } }
        XCTAssertEqual(try fixture.snapshot(), before)
    }

    func testAuthoritySymlinkAndExpiredSessionsFailClosed() async throws {
        let fixture = try Fixture(gateway: gateway)
        defer { fixture.remove() }
        var wrong = fixture.agent; wrong.id = "other_device"
        await expectFailure { _ = try await AgentProfileEditor.load(agent: wrong, gatewayURL: self.gateway) }
        await expectFailure { _ = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: URL(string: "https://other.example")!) }
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        await AgentProfileEditor.discard(session: session)
        await expectFailure { _ = try await AgentProfileEditor.save(session: session, draft: session.draft) }
        let outside = fixture.root.appendingPathComponent("outside.json")
        try FileManager.default.moveItem(at: fixture.profile, to: outside)
        try FileManager.default.createSymbolicLink(at: fixture.profile, withDestinationURL: outside)
        let before = try Data(contentsOf: outside)
        await expectFailure { _ = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: self.gateway) }
        XCTAssertEqual(try Data(contentsOf: outside), before)
    }

    func testRenamingUpdatesOnlyMatchingDesktopIndexEntryAndWarnsAfterCommittedFailure() async throws {
        let fixture = try Fixture(gateway: gateway)
        defer { fixture.remove() }
        let indexURL = fixture.root.appendingPathComponent("profiles/profiles.json")
        let other: [String: Any] = ["id": "other", "name": "Other agent", "unknown": ["data": true]]
        try NativeFileIO.writeObject(["activeProfileId": "other", "futureIndex": [1, 2], "profiles": [
            ["id": "fixture", "name": "Fixture", "unrelated": "preserved"], other]], to: indexURL)
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        var draft = session.draft; draft.name = "Renamed"
        let saved = try await AgentProfileEditor.save(session: session, draft: draft)
        XCTAssertTrue(saved.warnings.isEmpty)
        let index = try NativeFileIO.readObject(indexURL), entries = index["profiles"] as! [[String: Any]]
        XCTAssertEqual(entries[0]["name"] as? String, "Renamed")
        XCTAssertEqual(entries[0]["unrelated"] as? String, "preserved")
        XCTAssertEqual(entries[0]["updatedAt"] as? Int, try fixture.object()["updatedAt"] as? Int)
        XCTAssertTrue(equal(entries[1], other))
        XCTAssertEqual(index["activeProfileId"] as? String, "other")
        let second = try await AgentProfileEditor.load(agent: saved.agent, gatewayURL: gateway)
        var next = second.draft; next.name = "Saved despite index error"
        try Data("not json".utf8).write(to: indexURL)
        let committed = try await AgentProfileEditor.save(session: second, draft: next)
        XCTAssertEqual(committed.agent.name, next.name)
        XCTAssertFalse(committed.warnings.isEmpty)
        XCTAssertTrue(committed.canRestart, "A cosmetic desktop index failure must not prevent restarting the saved profile.")
        XCTAssertEqual(try fixture.object()["name"] as? String, next.name)
        XCTAssertEqual(try String(contentsOf: indexURL), "not json")
    }

    func testFailedProfileWriteLeavesOnlyUnusedPermissionCopy() async throws {
        let fixture = try Fixture(gateway: gateway)
        defer { fixture.remove() }
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        let before = try Data(contentsOf: fixture.profile)
        var draft = session.draft; draft.permissionRules?.blockedPathRoots = ["/tmp/blocked-fixture"]
        let directory = fixture.profile.deletingLastPathComponent()
        XCTAssertEqual(chmod(directory.path, 0o500), 0)
        defer { _ = chmod(directory.path, 0o700) }
        await expectFailure { _ = try await AgentProfileEditor.save(session: session, draft: draft) }
        XCTAssertEqual(try Data(contentsOf: fixture.profile), before)
        let copies = try FileManager.default.contentsOfDirectory(at: fixture.root.appendingPathComponent("permission-profiles"), includingPropertiesForKeys: nil)
        XCTAssertEqual(copies.filter { $0.pathExtension == "json" }.count, 1)
        XCTAssertNil(try fixture.object()["permissionProfileId"])
    }

    func testFIFOProfileAndMCPConfigurationFailPromptlyInsteadOfBlocking() async throws {
        let fixture = try Fixture(gateway: gateway)
        defer { fixture.remove() }
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        let fifo = fixture.root.appendingPathComponent("mcp-fifo")
        XCTAssertEqual(mkfifo(fifo.path, 0o600), 0)
        var draft = session.draft; draft.mcpConfigPath = fifo.path
        try await rejectsFIFOPromptly(path: fifo.path) {
            try await AgentProfileEditor.validate(session: session, draft: draft)
        }
        try FileManager.default.removeItem(at: fixture.profile)
        XCTAssertEqual(mkfifo(fixture.profile.path, 0o600), 0)
        try await rejectsFIFOPromptly(path: fixture.profile.path) {
            _ = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: self.gateway)
        }
    }

    func testChangedMCPPathUsesRuntimeSchemaBeforeAnyWrite() async throws {
        let fixture = try Fixture(gateway: gateway)
        defer { fixture.remove() }
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: gateway)
        let mcp = fixture.root.appendingPathComponent("mcp.json")
        try NativeFileIO.writeObject(["mcpServers": ["fixture": ["type": "unsupported", "url": "https://example.test"]]], to: mcp)
        let before = try fixture.snapshot()
        var draft = session.draft; draft.mcpConfigPath = mcp.path
        await expectFailure { try await AgentProfileEditor.validate(session: session, draft: draft) }
        await expectFailure { _ = try await AgentProfileEditor.save(session: session, draft: draft) }
        XCTAssertEqual(try fixture.snapshot(), before)
        try NativeFileIO.writeObject(["mcpServers": ["fixture": ["type": "stdio", "command": "node", "args": ["fixture.js"]]]], to: mcp)
        try await AgentProfileEditor.validate(session: session, draft: draft)
        let saved = try await AgentProfileEditor.save(session: session, draft: draft)
        XCTAssertEqual(saved.agent.id, fixture.agent.id)
        XCTAssertEqual(try fixture.object()["mcpConfigPath"] as? String, mcp.path)
    }

    private func rejectsFIFOPromptly(path: String, operation: () async throws -> Void) async throws {
        // A delayed writer rescues an accidental blocking open, so a regression
        // fails the timing assertion instead of hanging the test process.
        let rescue = Task.detached {
            do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
            let fd = open(path, O_WRONLY | O_NONBLOCK | O_CLOEXEC)
            if fd >= 0 { close(fd) }
        }
        defer { rescue.cancel() }
        let clock = ContinuousClock(), start = ContinuousClock.now
        await expectFailure(operation)
        XCTAssertLessThan(start.duration(to: clock.now), .milliseconds(400))
    }

    private func expectFailure(_ operation: () async throws -> Void, file: StaticString = #filePath, line: UInt = #line) async {
        do { try await operation(); XCTFail("Expected validation/save failure", file: file, line: line) } catch { }
    }
    private func equal(_ lhs: Any?, _ rhs: Any?) -> Bool {
        if case (nil, nil) = (lhs, rhs) { return true }
        guard let lhs, let rhs else { return false }
        return NSDictionary(dictionary: ["value": lhs]).isEqual(to: ["value": rhs])
    }
    private struct Fixture {
        let root: URL
        let profile: URL
        let config: URL
        let agent: LocalAgent
        init(gateway: URL, extra: [String: Any] = [:], definition: [String: Any]? = nil) throws {
            root = FileManager.default.temporaryDirectory.appendingPathComponent("profile-editor-" + UUID().uuidString).standardizedFileURL
            profile = root.appendingPathComponent("profiles/fixture/profile.json")
            config = root.appendingPathComponent("profiles/fixture/.commands-com/config.json")
            var object: [String: Any] = ["id": "fixture", "deviceId": "dev_fixture", "name": "Fixture", "provider": "claude",
                "gatewayUrl": gateway.absoluteString, "connectionMode": "gateway", "permissions": "read-only"]
            object.merge(extra) { _, new in new }
            try NativeFileIO.writeObject(object, to: profile)
            try NativeFileIO.writeObject(["deviceId": "dev_fixture", "gatewayUrl": gateway.absoluteString, "deviceToken": "fixture-device-token"], to: config)
            if let definition { try NativeFileIO.writeObject(definition, to: root.appendingPathComponent("permission-profiles/\(definition["id"] as! String).json")) }
            agent = try ExistingAgentProfiles.bind(path: profile.path, deviceID: "dev_fixture", gatewayURL: gateway)
        }
        func object() throws -> [String: Any] { try NativeFileIO.readObject(profile) }
        func snapshot() throws -> [String: Data] {
            var result: [String: Data] = [:]
            for case let file as URL in FileManager.default.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey])!
                where try file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true {
                result[file.path] = try Data(contentsOf: file)
            }
            return result
        }
        func remove() { try? FileManager.default.removeItem(at: root) }
    }
}
