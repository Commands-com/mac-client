import Foundation
import XCTest
@testable import CommandsCore

final class ProviderModelDiscoveryTests: XCTestCase {
    private func directory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("commands-model-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }; return url
    }
    /// A stand-in provider CLI, so no test launches an installed one.
    private func tool(_ name: String, _ script: String, in directory: URL) throws -> String {
        let path = directory.appendingPathComponent(name)
        try ("#!/usr/bin/python3\nimport json,sys,os\n" + script).write(to: path, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: path.path); return path.path
    }
    private func profile(directory: URL, command: String, permission: String, model: String = "gemini-4-hydrogen-high") throws -> NativeAgentProfile {
        NativeAgentProfile(id: "agent-test", name: "Test", provider: .gemini, model: model, workingDirectory: directory.path,
            systemPrompt: "Test system instructions", executable: command, providerConfig: [:], sandboxPaths: [], mcpServers: [:], effort: nil,
            ollamaBaseURL: "http://127.0.0.1:11434", policy: try .load(id: permission, workspace: directory.path, provider: .gemini),
            permissionProfileID: permission, conversationSettings: [:], environment: ["PATH": "/usr/bin:/bin", "HOME": directory.path],
            profileRoot: directory)
    }
    private func request(_ directory: URL, resume: String? = nil, tools: Bool? = nil) -> NativeRunRequest {
        NativeRunRequest(prompt: "--model evil; $(touch injected)", cwd: directory.path, resumeSessionID: resume,
            requestID: UUID().uuidString, allowToolUse: tools, timeoutSeconds: 8)
    }

    /// Claude answers on one line; other lines and the account block are ignored.
    private let claudeReply = [
        #"{"type":"system","subtype":"hook","note":"ignored"}"#,
        #"{"type":"control_response","response":{"subtype":"success","request_id":"commands-models","response":{"account":{"email":"owner@example.com"},"models":["# + [
            #"{"value":"default","displayName":"Default (recommended)","description":"Opus 5.5","resolvedModel":"claude-opus-5-5"}"#,
            #"{"value":"opus","displayName":"Opus","description":"Most capable","resolvedModel":"claude-opus-5-5"}"#,
            #"{"value":"claude-fable-5-2","displayName":"Fable 5.2","description":"Newest","resolvedModel":"claude-fable-5-2"}"#,
            #"{"value":"sonnet","displayName":"Sonnet","description":"Everyday","resolvedModel":"claude-sonnet-5-5"}"#,
            #"{"value":"claude-opus-5","displayName":"Opus 5","description":"Earlier Opus","resolvedModel":"claude-opus-5","overflow":true}"#,
            #"{"value":"claude-haiku-4-5-20251001","displayName":"Haiku 4.5","description":"","resolvedModel":"claude-haiku-4-5-20251001","overflow":true}"#,
            #"{"value":"claude-fable-5-1","displayName":"Fable 5.1","description":"Earlier Fable","resolvedModel":"claude-fable-5-1","overflow":true}"#
        ].joined(separator: ",") + "]}}}"
    ].joined(separator: "\n") + "\n"

    func testClaudeHandshakeListsModelsAndRecommendsWhatDefaultResolvesTo() throws {
        let all = try ProviderModelDiscovery.parseClaude(Data(claudeReply.utf8), pinsFamilies: false)
        XCTAssertEqual(all.models.map(\.id), ["opus", "claude-fable-5-2", "sonnet", "claude-opus-5", "claude-haiku-4-5-20251001", "claude-fable-5-1"])
        XCTAssertEqual(all.recommendedID, "opus")
        XCTAssertEqual(all.models.first?.title, "Opus"); XCTAssertEqual(all.models.first?.detail, "Most capable")
        XCTAssertEqual(all.models.filter(\.isOlder).map(\.id), ["claude-opus-5", "claude-haiku-4-5-20251001", "claude-fable-5-1"])
        // Account details in the same reply never reach a model option.
        XCTAssertFalse(all.models.contains { ($0.title + $0.detail + $0.id).contains("owner@example.com") })
    }

    func testClaudePermissionRuntimeOmitsVersionsItWouldReplaceWithAFamilyAlias() throws {
        let pinned = try ProviderModelDiscovery.parseClaude(Data(claudeReply.utf8), pinsFamilies: true)
        XCTAssertEqual(pinned.models.map(\.id), ["opus", "claude-fable-5-2", "sonnet", "claude-fable-5-1"])
        // Every offered value is one the runtime passes through unchanged.
        for option in pinned.models { XCTAssertEqual(NativeClaudeControl.normalizedModel(option.id), option.id) }
    }

    func testClaudeErrorsAreReportedInsteadOfAnEmptyList() {
        let refused = #"{"type":"control_response","response":{"subtype":"error","request_id":"commands-models","error":"Not signed in"}}"#
        XCTAssertThrowsError(try ProviderModelDiscovery.parseClaude(Data(refused.utf8), pinsFamilies: false)) {
            XCTAssertTrue($0.localizedDescription.contains("Not signed in"))
        }
        XCTAssertThrowsError(try ProviderModelDiscovery.parseClaude(Data("not json\n".utf8), pinsFamilies: false)) {
            XCTAssertTrue($0.localizedDescription.contains("didn’t answer"))
        }
    }

    func testCodexCatalogKeepsListedModelsInPriorityOrder() throws {
        let catalog = #"""
        {"models":[
          {"slug":"gpt-5.6-sol","display_name":"GPT-5.6 Sol","description":"Retiring","visibility":"hide","priority":9,"upgrade":{"model":"gpt-6.2-sol"}},
          {"slug":"gpt-6.1-terra","display_name":"GPT-6.1 Terra","description":"Balanced","visibility":"list","priority":3},
          {"slug":"gpt-6.2-sol","display_name":"GPT-6.2 Sol","description":"Frontier","visibility":"list","priority":1},
          {"slug":"gpt-5.6-luna","display_name":"GPT-5.6 Luna","description":"Small","visibility":"list","priority":8,"upgrade":{"model":"gpt-6-luna"}},
          {"slug":"codex-auto-review","display_name":"Auto review","visibility":"hide","priority":2},
          {"slug":"","display_name":"Nameless","visibility":"list","priority":0}
        ]}
        """#
        let models = try ProviderModelDiscovery.parseCodex(Data(catalog.utf8))
        XCTAssertEqual(models.map(\.id), ["gpt-6.2-sol", "gpt-6.1-terra", "gpt-5.6-luna"])
        XCTAssertEqual(models.map(\.title), ["GPT-6.2 Sol", "GPT-6.1 Terra", "GPT-5.6 Luna"])
        XCTAssertEqual(models.map(\.isOlder), [false, false, true])
        XCTAssertThrowsError(try ProviderModelDiscovery.parseCodex(Data("Usage: codex debug".utf8)))
        XCTAssertThrowsError(try ProviderModelDiscovery.parseCodex(Data(#"{"models":[{"slug":"x","visibility":"hide"}]}"#.utf8)))
    }

    func testAntigravityAndOllamaListings() throws {
        let listing = "Fetching available models...\ngemini-4-hydrogen-high\tGemini 4 Hydrogen (High)\n\ngemini-4-hydrogen-low  Gemini 4 Hydrogen (Low)\nbare-slug\ngemini-4-hydrogen-high\tDuplicate\n"
        XCTAssertEqual(ProviderModelDiscovery.parseAntigravity(listing), [
            ProviderModelOption(id: "gemini-4-hydrogen-high", title: "Gemini 4 Hydrogen (High)"),
            ProviderModelOption(id: "gemini-4-hydrogen-low", title: "Gemini 4 Hydrogen (Low)"),
            ProviderModelOption(id: "bare-slug", title: "bare-slug")
        ])
        let tags = #"{"models":[{"name":"llama3.2:latest","details":{"parameter_size":"3.2B","quantization_level":"Q4_K_M"}},{"model":"qwen3:8b"},{"size":4}]}"#
        XCTAssertEqual(try ProviderModelDiscovery.parseOllama(Data(tags.utf8)), [
            ProviderModelOption(id: "llama3.2:latest", title: "llama3.2:latest", detail: "3.2B, Q4_K_M"),
            ProviderModelOption(id: "qwen3:8b", title: "qwen3:8b")
        ])
        XCTAssertThrowsError(try ProviderModelDiscovery.parseOllama(Data("<html>".utf8)))
    }

    func testCustomLocationOnlyLaunchesAfterExplicitModelLookup() async throws {
        let directory = try directory()
        let log = directory.appendingPathComponent("lookup")
        let codex = try tool("codex", "open(\(String(reflecting: log.path)),'a').write('called')\nprint(json.dumps({'models':[{'slug':'fixture','visibility':'list','priority':1}]}))\n", in: directory)
        let request = ProviderCatalogRequest(provider: .codex, executable: codex)
        XCTAssertFalse(ProviderCatalogRequest(provider: .codex).requiresExplicitLookup)
        XCTAssertTrue(request.requiresExplicitLookup)
        for path in [String(codex.dropLast()), codex] {
            let result = try await ProviderCatalogRequest(provider: .codex, executable: path).lookup(userInitiated: false)
            XCTAssertNil(result)
        }
        let server = ProviderCatalogRequest(provider: .ollama, ollamaBaseURL: "http://localhost:12345")
        let ignored = try await server.lookup(userInitiated: false)
        XCTAssertNil(ignored)
        XCTAssertFalse(FileManager.default.fileExists(atPath: log.path))
        let catalog = try await request.lookup(userInitiated: true)
        XCTAssertEqual(catalog?.models.first?.id, "fixture")
        XCTAssertEqual(try String(contentsOf: log, encoding: .utf8), "called")
    }

    func testDiscoveryRunsEachToolWithoutSendingAPrompt() async throws {
        let directory = try directory()
        let log = directory.appendingPathComponent("calls.jsonl").path
        let record = "open(\(String(reflecting: log)),'a').write(json.dumps({'tool':os.path.basename(sys.argv[0]),'argv':sys.argv[1:],'stdin':sys.stdin.read()})+'\\n')\n"
        let claude = try tool("claude", record + "print(json.dumps({'type':'control_response','response':{'subtype':'success','response':{'models':[{'value':'default','resolvedModel':'m-sonnet'},{'value':'sonnet','displayName':'Sonnet','resolvedModel':'m-sonnet'},{'value':'opus','displayName':'Opus','resolvedModel':'m-opus'}]}}}))\n", in: directory)
        let codex = try tool("codex", record + "print(json.dumps({'models':[{'slug':'gpt-6.2-sol','display_name':'GPT-6.2 Sol','visibility':'list','priority':1}]}))\n", in: directory)
        let agy = try tool("agy", record + "sys.stderr.write('Fetching available models...\\n')\nprint('gemini-4-hydrogen-high\\tGemini 4 Hydrogen (High)')\n", in: directory)

        let claudeCatalog = try await ProviderModelDiscovery.discover(provider: .claude, executable: claude)
        XCTAssertEqual(claudeCatalog.models.map(\.id), ["sonnet", "opus"]); XCTAssertEqual(claudeCatalog.recommendedID, "sonnet")
        XCTAssertEqual(claudeCatalog.source, "Claude Code"); XCTAssertEqual(URL(fileURLWithPath: claudeCatalog.executable).lastPathComponent, "claude")
        let codexCatalog = try await ProviderModelDiscovery.discover(provider: .codex, executable: codex)
        XCTAssertEqual(codexCatalog.models.map(\.id), ["gpt-6.2-sol"]); XCTAssertEqual(codexCatalog.recommendedID, "gpt-6.2-sol")
        let geminiCatalog = try await ProviderModelDiscovery.discover(provider: .gemini, executable: agy)
        XCTAssertEqual(geminiCatalog.models.map(\.title), ["Gemini 4 Hydrogen (High)"])
        // Antigravity keeps choosing its own default until the owner picks a model.
        XCTAssertNil(geminiCatalog.recommendedID)

        let calls = try String(contentsOfFile: log, encoding: .utf8).split(separator: "\n").map {
            try XCTUnwrap(NativeJSON.parse(Data($0.utf8)) as? [String: Any])
        }
        XCTAssertEqual(calls.map { $0["tool"] as? String }, ["claude", "codex", "agy"])
        let claudeArguments = try XCTUnwrap(calls[0]["argv"] as? [String])
        // The handshake runs with no tools, settings or MCP servers, and carries no user message.
        XCTAssertTrue(claudeArguments.contains("--setting-sources=")); XCTAssertTrue(claudeArguments.contains("--strict-mcp-config"))
        XCTAssertEqual(claudeArguments.suffix(2), ["--tools", ""])
        let handshake = try XCTUnwrap(NativeJSON.parse(Data((calls[0]["stdin"] as? String ?? "").utf8)) as? [String: Any])
        XCTAssertEqual(handshake["type"] as? String, "control_request")
        XCTAssertEqual((handshake["request"] as? [String: Any])?["subtype"] as? String, "initialize")
        XCTAssertEqual(calls[1]["argv"] as? [String], ["debug", "models"]); XCTAssertEqual(calls[1]["stdin"] as? String, "")
        XCTAssertEqual(calls[2]["argv"] as? [String], ["models"]); XCTAssertEqual(calls[2]["stdin"] as? String, "")
    }

    func testDiscoveryExplainsMissingAndFailingTools() async throws {
        let directory = try directory()
        do { _ = try await ProviderModelDiscovery.discover(provider: .codex, executable: directory.appendingPathComponent("absent").path); XCTFail("expected failure") }
        catch { XCTAssertEqual(error as? ProviderModelDiscoveryError, .notInstalled("Codex CLI")) }
        let offline = try tool("codex", "if '--bundled' in sys.argv: print(json.dumps({'models':[{'slug':'bundled-model','visibility':'list','priority':1}]}))\nelse: sys.stderr.write('network unreachable\\n'); sys.exit(1)\n", in: directory)
        let bundled = try await ProviderModelDiscovery.discover(provider: .codex, executable: offline)
        XCTAssertEqual(bundled.models.map(\.id), ["bundled-model"])
        let signedOut = try tool("agy", "sys.stderr.write('Not signed in. Run agy login.\\n'); sys.exit(2)\n", in: directory)
        do { _ = try await ProviderModelDiscovery.discover(provider: .gemini, executable: signedOut); XCTFail("expected failure") }
        catch { XCTAssertTrue(error.localizedDescription.contains("Not signed in. Run agy login."), error.localizedDescription) }
        let legacy = try tool("gemini", "print('should not run')\n", in: directory)
        do { _ = try await ProviderModelDiscovery.discover(provider: .gemini, executable: legacy); XCTFail("expected failure") }
        catch { XCTAssertTrue(error.localizedDescription.contains("Antigravity"), error.localizedDescription) }
        do { _ = try await ProviderModelDiscovery.discover(provider: .ollama, ollamaBaseURL: "http://example.com:11434"); XCTFail("expected failure") }
        catch { XCTAssertTrue(error.localizedDescription.contains("local"), error.localizedDescription) }
    }

    // MARK: Gemini through Antigravity

    func testAntigravityReadOnlyRunDeniesCommandsWritesAndMCPWithoutSkippingApprovals() throws {
        let directory = try directory()
        let agy = try tool("agy", "sys.exit(0)\n", in: directory)
        let invocation = try NativeProviderRunner.cliInvocation(profile: profile(directory: directory, command: agy, permission: "read-only"),
            request: request(directory, resume: "conversation-1"), model: "gemini-4-hydrogen-high")
        XCTAssertEqual(URL(fileURLWithPath: invocation.executable).lastPathComponent, "agy")
        XCTAssertEqual(Array(invocation.arguments.prefix(4)), ["--input-format", "stream-json", "--output-format", "stream-json"])
        XCTAssertFalse(invocation.arguments.contains("--dangerously-skip-permissions")); XCTAssertFalse(invocation.arguments.contains("--yolo"))
        let settingsIndex = try XCTUnwrap(invocation.arguments.firstIndex(of: "--settings"))
        let settings = try XCTUnwrap(NativeJSON.parse(Data(invocation.arguments[settingsIndex + 1].utf8)) as? [String: Any])
        let denied = Set((settings["permissions"] as? [String: Any])?["deny"] as? [String] ?? [])
        XCTAssertTrue(denied.isSuperset(of: ["command(*)", "write_file(*)", "mcp(*)"]))
        XCTAssertEqual(invocation.arguments[try XCTUnwrap(invocation.arguments.firstIndex(of: "--mode")) + 1], "plan")
        XCTAssertEqual(invocation.arguments[try XCTUnwrap(invocation.arguments.firstIndex(of: "--conversation")) + 1], "conversation-1")
        XCTAssertEqual(invocation.arguments[try XCTUnwrap(invocation.arguments.firstIndex(of: "--model")) + 1], "gemini-4-hydrogen-high")
        // The prompt is one stdin record and never an argument.
        XCTAssertFalse(invocation.arguments.contains { $0.contains("touch injected") })
        XCTAssertTrue(invocation.prompt.hasSuffix("\n")); XCTAssertEqual(invocation.prompt.filter { $0 == "\n" }.count, 1)
        let record = try XCTUnwrap(NativeJSON.parse(Data(invocation.prompt.utf8)) as? [String: Any])
        XCTAssertEqual(record["event"] as? String, "user")
        let content = try XCTUnwrap((record["message"] as? [String: Any])?["content"] as? String)
        XCTAssertTrue(content.contains("--model evil; $(touch injected)")); XCTAssertTrue(content.contains("Test system instructions"))
    }

    func testAntigravityFullAccessAndLegacyDefaultModel() throws {
        let directory = try directory()
        let agy = try tool("agy", "sys.exit(0)\n", in: directory)
        let full = try NativeProviderRunner.cliInvocation(profile: profile(directory: directory, command: agy, permission: "full"),
            request: request(directory), model: "gemini-3.1-pro-preview")
        XCTAssertTrue(full.arguments.contains("--dangerously-skip-permissions")); XCTAssertFalse(full.arguments.contains("--settings"))
        // The retired CLI's default name is not sent; Antigravity uses the owner's default.
        XCTAssertFalse(full.arguments.contains("--model")); XCTAssertFalse(full.arguments.contains("--include-directories"))
        // A summary turn closes tools even for a Full Access agent.
        let summary = try NativeProviderRunner.cliInvocation(profile: profile(directory: directory, command: agy, permission: "full"),
            request: request(directory, tools: false), model: "gemini-4-hydrogen-low")
        XCTAssertFalse(summary.arguments.contains("--dangerously-skip-permissions")); XCTAssertTrue(summary.arguments.contains("--settings"))
    }

    func testLegacyGeminiExecutableKeepsItsOriginalArguments() throws {
        let directory = try directory()
        let gemini = try tool("gemini", "sys.exit(0)\n", in: directory)
        let invocation = try NativeProviderRunner.cliInvocation(profile: profile(directory: directory, command: gemini, permission: "read-only"),
            request: request(directory, resume: "session-1"), model: "gemini-3.1-pro-preview")
        XCTAssertEqual(invocation.arguments, ["--prompt", "", "--output-format", "stream-json", "--model", "gemini-3.1-pro-preview", "--resume", "session-1", "--approval-mode", "plan"])
        XCTAssertFalse(invocation.prompt.hasPrefix("{"))
    }

    func testGeminiPrefersAntigravityWhenNoExecutableIsChosen() throws {
        let directory = try directory(), bin = directory.appendingPathComponent("bin")
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        let environment = ["PATH": bin.path, "HOME": directory.path]
        XCTAssertThrowsError(try NativeProviderRunner.geminiExecutable("", environment: environment)) {
            XCTAssertTrue($0.localizedDescription.contains("Antigravity (agy)"))
        }
        let legacy = try tool("gemini", "sys.exit(0)\n", in: bin)
        XCTAssertEqual(try NativeProviderRunner.geminiExecutable("", environment: environment), URL(fileURLWithPath: legacy).standardizedFileURL.path)
        let antigravity = try tool("agy", "sys.exit(0)\n", in: bin)
        XCTAssertEqual(try NativeProviderRunner.geminiExecutable("", environment: environment), URL(fileURLWithPath: antigravity).standardizedFileURL.path)
        // An explicit choice always wins.
        XCTAssertEqual(try NativeProviderRunner.geminiExecutable(legacy, environment: environment), URL(fileURLWithPath: legacy).standardizedFileURL.path)
    }

    func testAntigravityStreamYieldsTextSessionUsageAndRefusals() async throws {
        let events = Recorder()
        let parser = NativeProviderStream(provider: .gemini, model: "configured") { await events.append($0) }
        let conversation = "b307b037-7f46-4d49-9b82-ac0f035ba5a3"
        for value: [String: Any] in [
            ["event": "init", "conversation_id": conversation, "init": ["model": "gemini-4-hydrogen-low", "permission_mode": "request-review", "tools": ["run_command"]]],
            ["event": "step_update", "step_update": ["conversation_id": conversation, "step_index": 0, "state": "DONE", "step_type": "user_input"]],
            ["event": "step_update", "step_update": ["conversation_id": conversation, "step_index": 2, "state": "ACTIVE", "step_type": "tool", "tool_name": "run_command",
                "tool_info": ["name": "run_command", "parameters": ["CommandLine": "echo hi > probe.txt"]]]],
            ["event": "step_update", "step_update": ["conversation_id": conversation, "step_index": 2, "state": "ERROR", "step_type": "tool", "tool_name": "run_command",
                "tool_info": ["name": "run_command", "error": ["type": "TOOL_ERROR", "message": "permission check failed"]]]],
            ["event": "step_update", "step_update": ["conversation_id": conversation, "step_index": 3, "state": "ACTIVE", "step_type": "agent_response", "text_delta": "BLOCKED"]],
            ["event": "step_update", "step_update": ["conversation_id": conversation, "step_index": 3, "state": "DONE", "step_type": "agent_response", "text_delta": "\n"]],
            ["event": "result", "result": ["conversation_id": conversation, "status": "SUCCESS", "response": "BLOCKED\n", "num_turns": 1,
                "usage": ["input_tokens": 13248, "output_tokens": 217, "thinking_tokens": 166, "total_tokens": 13465]]]
        ] { try await parser.consume(value) }
        let result = try await parser.result()
        XCTAssertEqual(result.text, "BLOCKED\n"); XCTAssertEqual(result.sessionID, conversation)
        XCTAssertEqual(result.model, "gemini-4-hydrogen-low"); XCTAssertEqual(result.turns, 1)
        XCTAssertEqual(result.usage["input_tokens"], 13248); XCTAssertEqual(result.usage["output_tokens"], 217)
        let deltas = await events.deltas(); XCTAssertEqual(deltas, ["BLOCKED", "\n"])
        let activities = await events.activities()
        XCTAssertEqual(activities.map { $0["kind"] as? String }, ["system", "tool_use", "tool_result"])
        XCTAssertEqual(activities[1]["label"] as? String, "run_command")
        XCTAssertEqual(activities[2]["detail"] as? String, "permission check failed")

        let failed = NativeProviderStream(provider: .gemini, model: "configured") { _ in }
        try await failed.consume(["event": "result", "result": ["conversation_id": conversation, "status": "ERROR", "error": "model not found"]])
        do { _ = try await failed.result(); XCTFail("expected failure") } catch { XCTAssertEqual(error.localizedDescription, "model not found") }
        let silent = NativeProviderStream(provider: .gemini, model: "configured") { _ in }
        try await silent.consume(["event": "result", "result": ["status": "SUCCESS", "response": "Only the result"]])
        let only = try await silent.result(); XCTAssertEqual(only.text, "Only the result")
    }

    func testAntigravityRunSendsOneStdinRecordAndReturnsTheConversation() async throws {
        let directory = try directory()
        let agy = try tool("agy", """
        record = json.loads(sys.stdin.readline())
        open('seen.json','w').write(json.dumps({'argv': sys.argv[1:], 'record': record}))
        for value in [
            {'event':'init','conversation_id':'conv-9','init':{'model':'gemini-4-hydrogen-high'}},
            {'event':'step_update','step_update':{'conversation_id':'conv-9','step_index':1,'state':'ACTIVE','step_type':'agent_response','text_delta':'Hello'}},
            {'event':'result','result':{'conversation_id':'conv-9','status':'SUCCESS','response':'Hello','num_turns':1,'usage':{'input_tokens':5,'output_tokens':1}}}]:
            print(json.dumps(value), flush=True)

        """, in: directory)
        let run = request(directory)
        let result = try await NativeProviderRunner().run(profile: profile(directory: directory, command: agy, permission: "read-only"), request: run,
            audit: NativeRuntimeAudit(url: directory.appendingPathComponent("audit.jsonl"))) { _ in }
        XCTAssertEqual(result.text, "Hello"); XCTAssertEqual(result.sessionID, "conv-9"); XCTAssertEqual(result.model, "gemini-4-hydrogen-high")
        let seen = try XCTUnwrap(NativeJSON.parse(Data(contentsOf: directory.appendingPathComponent("seen.json"))) as? [String: Any])
        XCTAssertEqual((seen["record"] as? [String: Any])?["event"] as? String, "user")
        XCTAssertFalse((seen["argv"] as? [String] ?? []).contains { $0.contains("touch injected") })
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("injected").path))
    }
}

private actor Recorder {
    var values: [[String: Any]] = []
    func append(_ value: [String: Any]) { values.append(value) }
    func deltas() -> [String] { values.compactMap { $0["delta"] as? String } }
    func activities() -> [[String: Any]] { values.compactMap { $0["activity"] as? [String: Any] } }
}
