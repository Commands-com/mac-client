import Darwin
import CryptoKit
import Foundation
import Network
import XCTest
@testable import CommandsCore

final class NativeProviderRunnerTests: XCTestCase {
    private func directory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("commands-provider-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }; return url
    }
    private func executable(_ script: String, in directory: URL) throws -> String {
        let path = directory.appendingPathComponent("provider")
        try ("#!/usr/bin/python3\nimport json,sys,os,time,subprocess\n" + script).write(to: path, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: path.path); return path.path
    }
    private func profile(_ provider: LocalProvider, directory: URL, command: String = "", permission: String = "read-only", model: String = "test-model",
                         config: [String: String] = [:], environment: [String: String]? = nil, mcpServers: [String: Any] = [:],
                         ollamaURL: String = "http://127.0.0.1:11434", effort: String? = nil) throws -> NativeAgentProfile {
        NativeAgentProfile(id: "agent-test", name: "Test", provider: provider, model: model, workingDirectory: directory.path,
            systemPrompt: "Test system instructions", executable: command, providerConfig: config, sandboxPaths: [], mcpServers: mcpServers, effort: effort,
            ollamaBaseURL: ollamaURL, policy: try .load(id: permission, workspace: directory.path, provider: provider), permissionProfileID: permission,
            conversationSettings: [:], environment: environment ?? ["PATH": "/usr/bin:/bin", "HOME": directory.path], profileRoot: directory)
    }
    private func request(_ directory: URL, resume: String? = nil, tools: Bool? = nil) -> NativeRunRequest {
        NativeRunRequest(prompt: "--this is a prompt; $(touch injected)", cwd: directory.path, resumeSessionID: resume,
            requestID: UUID().uuidString, allowToolUse: tools, timeoutSeconds: 8)
    }
    private func audit(_ directory: URL) -> NativeRuntimeAudit { NativeRuntimeAudit(url: directory.appendingPathComponent("audit.jsonl")) }

    func testProviderCapabilitiesMatchNativeAdapters() {
        for provider in LocalProvider.allCases {
            XCTAssertEqual(provider.supportsProfileMCP, [.claude, .claudeCLI].contains(provider))
            XCTAssertEqual(provider.supportsReasoningEffort, [.claude, .claudeCLI].contains(provider))
        }
    }

    func testClaudeCLIForwardsConfiguredEffortAndOmitsAnEmptyDefault() async throws {
        let directory = try directory()
        let command = try executable(#"""
sys.stdin.read()
assert sys.argv[sys.argv.index('--effort')+1]=='high'
print(json.dumps({'type':'result','result':'Configured effort reached the CLI'}))
"""#, in: directory)
        let configured = try profile(.claudeCLI, directory: directory, command: command, effort: "high")
        let result = try await NativeProviderRunner().run(profile: configured, request: request(directory), audit: audit(directory)) { _ in }
        XCTAssertEqual(result.text, "Configured effort reached the CLI")
        for effort in [nil, "", "  "] as [String?] {
            let defaults = try profile(.claudeCLI, directory: directory, command: command, effort: effort)
            let invocation = try NativeProviderRunner.cliInvocation(profile: defaults, request: request(directory), model: defaults.model)
            XCTAssertFalse(invocation.arguments.contains("--effort"))
        }
    }

    func testReadOnlyClaudeLaunchesSymlinkedEnvInterpreterWithoutRelaxingToolEnvironment() async throws {
        let directory = try directory(), bin = directory.appendingPathComponent("owner install bin")
        let package = directory.appendingPathComponent("provider package")
        for folder in [bin, package] { try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true) }
        // A synthetic interpreter avoids depending on an installed Node/Claude.
        let interpreter = bin.appendingPathComponent("node")
        try "#!/bin/sh\nexec /usr/bin/python3 \"$@\"\n".write(to: interpreter, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: interpreter.path)
        let source = package.appendingPathComponent("provider script.js")
        try #"""
#!/usr/bin/env node
import json,os,sys
assert os.environ['PATH']=='/usr/bin:/bin'
assert os.environ['SHELL']=='/bin/bash'
assert os.environ['HOME']!=os.getcwd()
assert '--input-format' in sys.argv
initialize=json.loads(sys.stdin.readline())
print(json.dumps({'type':'control_response','response':{'subtype':'success','request_id':initialize['request_id'],'response':{}}}),flush=True)
prompt=json.loads(sys.stdin.readline())
assert prompt['message']['content'].startswith('--this is a prompt')
print(json.dumps({'type':'result','result':'Isolated interpreter completed'}),flush=True)
sys.stdin.read()
"""#.write(to: source, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: source.path)
        let alias = bin.appendingPathComponent("claude")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: source)
        let environment = ["PATH": bin.path + ":/usr/bin:/bin", "HOME": directory.path]
        let result = try await NativeProviderRunner().run(profile: profile(.claude, directory: directory, command: "claude", environment: environment),
            request: request(directory), audit: audit(directory)) { _ in }
        XCTAssertEqual(result.text, "Isolated interpreter completed")
    }

    func testIsolatedClaudeLaunchRejectsUnsupportedEnvFlagsAndSpecialFiles() throws {
        let directory = try directory(), script = directory.appendingPathComponent("provider")
        try "#!/usr/bin/env -S node --some-option\n".write(to: script, atomically: true, encoding: .utf8)
        XCTAssertThrowsError(try NativeClaudeControl.isolatedLaunch(executable: script.path, arguments: [], environment: [:])) {
            XCTAssertTrue($0.localizedDescription.contains("unsupported env interpreter options"))
        }
        let pipe = directory.appendingPathComponent("pipe")
        XCTAssertEqual(mkfifo(pipe.path, 0o700), 0)
        let rescue = DispatchWorkItem {
            let fd = open(pipe.path, O_WRONLY | O_NONBLOCK)
            if fd >= 0 { close(fd) }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 1, execute: rescue)
        defer { rescue.cancel() }
        let start = ContinuousClock.now
        XCTAssertThrowsError(try NativeClaudeControl.isolatedLaunch(executable: pipe.path, arguments: [], environment: [:])) {
            XCTAssertTrue($0.localizedDescription.contains("regular file"))
        }
        XCTAssertLessThan(start.duration(to: .now), .milliseconds(500))
        let native = try NativeClaudeControl.isolatedLaunch(executable: "/bin/echo", arguments: ["native"], environment: [:])
        XCTAssertEqual(native.executable, "/bin/echo"); XCTAssertEqual(native.arguments, ["native"])
    }

    func testReadOnlyResolvesManagerAndLiteralShellShimChainsBeforeIsolation() async throws {
        let directory = try directory(), bin = directory.appendingPathComponent("owner bin"), real = directory.appendingPathComponent("real install")
        for folder in [bin, real] { try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true) }
        func write(_ content: String, at url: URL) throws {
            try content.write(to: url, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
        }
        let provider = real.appendingPathComponent("claude")
        try write(#"#!/usr/bin/env node"# + "\n" + #"print('synthetic provider')"# + "\n", at: provider)
        let node = real.appendingPathComponent("node")
        try write("#!/bin/sh\nexec /usr/bin/python3 \"$@\"\n", at: node)
        let manager = bin.appendingPathComponent("nodenv")
        try write("#!/usr/bin/python3\nimport os,sys\nassert sys.argv[1]=='which'\nassert os.environ['HOME']==" + String(reflecting: directory.path) + "\nprint(" + String(reflecting: real.path) + "+'/'+sys.argv[2])\n", at: manager)
        for name in ["claude", "node"] {
            try write("#!/usr/bin/env bash\nset -e\nprogram=\"${0##*/}\"\nexec \"\(manager.path)\" exec \"$program\" \"$@\"\n", at: bin.appendingPathComponent(name))
        }
        let environment = ["HOME": directory.path, "PATH": bin.path + ":/usr/bin:/bin"]
        let resolved = try await NativeClaudeControl.resolvedIsolatedLaunch(executable: bin.appendingPathComponent("claude").path,
            arguments: ["argument with spaces"], environment: environment, cwd: directory.path)
        XCTAssertEqual(resolved.executable, "/usr/bin/python3")
        XCTAssertEqual(resolved.arguments, [provider.path, "argument with spaces"])
        let unsafe = bin.appendingPathComponent("unsafe")
        try write("#!/bin/sh\nexport PATH=/untrusted\nexec node \"$@\"\n", at: unsafe)
        do {
            _ = try await NativeClaudeControl.resolvedIsolatedLaunch(executable: unsafe.path, arguments: [], environment: environment, cwd: directory.path)
            XCTFail("An arbitrary shell program must not be evaluated to discover its launch target")
        } catch { XCTAssertTrue(error.localizedDescription.contains("could not be resolved safely")) }
    }

    func testExecutableDiscoveryRejectsDirectoriesAndAcceptsRegularSymlink() throws {
        let directory = try directory(), child = directory.appendingPathComponent("provider")
        try FileManager.default.createDirectory(at: child, withIntermediateDirectories: true)
        XCTAssertThrowsError(try NativeProviderRunner.resolveExecutable(child.path, environment: [:]))
        XCTAssertThrowsError(try NativeProviderRunner.resolveExecutable("provider", environment: ["PATH": directory.path]))
        try FileManager.default.removeItem(at: child)
        try FileManager.default.createSymbolicLink(at: child, withDestinationURL: URL(fileURLWithPath: "/bin/echo"))
        XCTAssertEqual(try NativeProviderRunner.resolveExecutable("provider", environment: ["PATH": directory.path]), child.path)
    }

    func testClaudeMirrorsGrowingTranscriptOnlyAfterProcessExitWithoutDelayingHook() async throws {
        let directory = try directory()
        let command = try executable(#"""
import re,select,threading
def emit(value): print(json.dumps(value),flush=True)
initialize=json.loads(sys.stdin.readline())
emit({'type':'control_response','response':{'subtype':'success','request_id':initialize['request_id'],'response':{}}})
sys.stdin.readline()
session='11111111-2222-4333-8444-555555555555'
key=re.sub('[^a-zA-Z0-9]','-',os.path.realpath(os.getcwd()))
project=os.path.join(os.environ['CLAUDE_CONFIG_DIR'],'projects',key)
os.makedirs(project,mode=0o700,exist_ok=True)
transcript=os.path.join(project,session+'.jsonl')
with open(transcript,'w') as stream: stream.write(json.dumps({'uuid':'initial','message':'x'*(4*1024*1024)})+'\n')
os.chmod(transcript,0o600)
emit({'type':'system','subtype':'init','session_id':session})
def append():
    with open(transcript,'a') as stream:
        for index in range(300):
            stream.write('{"uuid":"row-'+str(index)+'","message":"'); stream.flush()
            time.sleep(.001)
            stream.write('completed"}\n'); stream.flush()
writer=threading.Thread(target=append); writer.start()
for index in range(600): emit({'type':'tool_progress','tool_name':'Read'})
emit({'type':'control_request','request_id':'read','request':{'subtype':'hook_callback','callback_id':'commands-pre','input':{'tool_name':'Read','tool_input':{'file_path':'document.txt'}}}})
assert select.select([sys.stdin],[],[],3)[0], 'transcript copying delayed the permission hook'
response=json.loads(sys.stdin.readline())
assert response['response']['response']['hookSpecificOutput']['permissionDecision']=='allow'
writer.join()
emit({'type':'result','result':'Completed with a growing transcript','session_id':session})
sys.stdin.read()
"""#, in: directory)
        let result = try await NativeProviderRunner().run(profile: profile(.claude, directory: directory, command: command),
            request: request(directory), audit: audit(directory)) { _ in }
        XCTAssertEqual(result.text, "Completed with a growing transcript")
        let key = NativeClaudeSessionIsolation.projectKey(NativePermissionPolicy.normalizePath(directory.path))
        let mirrored = directory.appendingPathComponent(".claude/projects/\(key)/11111111-2222-4333-8444-555555555555.jsonl")
        let content = try String(contentsOf: mirrored)
        XCTAssertTrue(content.contains("row-299")); XCTAssertTrue(content.hasSuffix("completed\"}\n"))
    }

    func testProviderStreamBoundsLongAssistantOutputAndContinuesThroughToolRecords() async throws {
        let parser = NativeProviderStream(provider: .gemini, model: "fixture") { _ in }
        let chunk = String(repeating: "a", count: 256 * 1024)
        var hash = SHA256()
        for _ in 0..<48 {
            hash.update(data: Data(chunk.utf8))
            try await parser.consume(["type": "message", "role": "assistant", "delta": chunk])
            try await parser.consume(["type": "tool_use", "tool_name": "Read", "input": ["file_path": "document.txt"]])
        }
        try await parser.consume(["type": "result", "status": "success"])
        let result = try await parser.result(), retained = await parser.retainedTextBytes
        XCTAssertLessThanOrEqual(result.text.utf8.count, 8 * 1024 * 1024)
        XCTAssertTrue(result.text.hasSuffix("[provider output truncated]"))
        XCTAssertEqual(result.outputTruncation?.originalUTF8Bytes, 12 * 1024 * 1024)
        XCTAssertEqual(result.outputTruncation?.originalSHA256, hash.finalize().map { String(format: "%02x", $0) }.joined())
        XCTAssertLessThanOrEqual(retained, 24 * 1024 * 1024)
        let final = NativeProviderStream(provider: .claudeCLI, model: "fixture") { _ in }
        for _ in 0..<200 { try await final.consume(["type": "tool_use_summary", "summary": chunk]) }
        try await final.consume(["type": "result", "result": "Final answer survives long tool output"])
        let answer = try await final.result()
        XCTAssertEqual(answer.text, "Final answer survives long tool output")
        XCTAssertNil(answer.outputTruncation)
    }

    func testOllamaRejects307And308WithoutForwardingConversation() async throws {
        for status in [307, 308] {
            let directory = try directory(), server = try await OllamaRedirectServer.start(status: status)
            defer { server.stop() }
            let configuration = URLSessionConfiguration.ephemeral
            configuration.connectionProxyDictionary = [:]
            let http = URLSession(configuration: configuration)
            defer { http.invalidateAndCancel() }
            XCTAssertThrowsError(try NativeProviderRunner.ollamaEndpoint(baseURL: server.destination.absoluteString))
            do {
                _ = try await NativeProviderRunner(http: http).run(profile: profile(.ollama, directory: directory, ollamaURL: server.origin.absoluteString),
                    request: request(directory), audit: audit(directory)) { _ in }
                XCTFail("An Ollama redirect must fail before the destination receives a conversation")
            } catch { XCTAssertTrue(error.localizedDescription.contains("ollama_redirect_not_allowed"), "Unexpected error: \(error)") }
            XCTAssertEqual(server.paths, ["/api/chat"])
        }
    }

    func testClaudeSDKInitializesHooksAndAuditsBeforeToolDecision() async throws {
        let directory = try directory()
        let command = try executable(#"""
def emit(value): print(json.dumps(value),flush=True)
initialize=json.loads(sys.stdin.readline())
assert initialize['request']['subtype']=='initialize'
assert set(initialize['request']['hooks'])=={'PreToolUse','PostToolUse','PostToolUseFailure'}
assert '--input-format' in sys.argv and '--permission-prompt-tool' in sys.argv
emit({'type':'control_response','response':{'subtype':'success','request_id':initialize['request_id'],'response':{'hooks_applied':True}}})
user=json.loads(sys.stdin.readline())
assert user['message']['content'].startswith('--this is a prompt')
emit({'type':'system','subtype':'init','session_id':'11111111-2222-4333-8444-555555555555'})
def pre(id,name,value):
    emit({'type':'control_request','request_id':id,'request':{'subtype':'hook_callback','callback_id':'commands-pre','tool_use_id':id,'input':{'hook_event_name':'PreToolUse','tool_name':name,'tool_input':value}}})
    response=json.loads(sys.stdin.readline())['response']['response']['hookSpecificOutput']
    logs=[json.loads(line) for line in open('audit.jsonl')]
    assert any(event.get('tool_use_id')==id for event in logs), 'approval must follow durable audit'
    return response['permissionDecision']
assert pre('write','Bash',{'command':'echo bad > executed'})=='deny'
assert pre('read','Read',{'file_path':os.path.join(os.getcwd(),'document.txt')})=='allow'
emit({'type':'stream_event','event':{'type':'content_block_delta','delta':{'type':'text_delta','text':'Hello'}}})
emit({'type':'assistant','message':{'content':[{'type':'text','text':'Hello'}]}})
emit({'type':'result','subtype':'success','result':'Hello','session_id':'11111111-2222-4333-8444-555555555555','num_turns':2,'total_cost_usd':0.01,'usage':{'input_tokens':10,'cache_read_input_tokens':5,'output_tokens':2}})
sys.stdin.read()
"""#, in: directory)
        let events = ProgressRecorder()
        let result = try await NativeProviderRunner().run(profile: profile(.claude, directory: directory, command: command), request: request(directory), audit: audit(directory)) { await events.append($0) }
        XCTAssertEqual(result.text, "Hello"); XCTAssertEqual(result.sessionID, "11111111-2222-4333-8444-555555555555"); XCTAssertEqual(result.turns, 2)
        XCTAssertEqual(result.usage["input_tokens"], 15); XCTAssertEqual(result.costUSD, 0.01)
        let deltas = await events.deltas(); XCTAssertEqual(deltas, ["Hello"])
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("executed").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("injected").path))
        let logs = try String(contentsOf: directory.appendingPathComponent("audit.jsonl"))
        XCTAssertTrue(logs.contains("\"allowed\":false")); XCTAssertTrue(logs.contains("\"at\":")); XCTAssertFalse(logs.contains("\"ts\":"))
    }

    func testClaudeSDKRefusesRejectedHooksAndNeverSendsPrompt() async throws {
        let directory = try directory()
        let command = try executable(#"""
initialize=json.loads(sys.stdin.readline())
print(json.dumps({'type':'control_response','response':{'subtype':'success','request_id':initialize['request_id'],'response':{'hooks_applied':False}}}),flush=True)
line=sys.stdin.readline()
if line: open('prompt-sent','w').write(line)
"""#, in: directory)
        do {
            _ = try await NativeProviderRunner().run(profile: profile(.claude, directory: directory, command: command), request: request(directory), audit: audit(directory)) { _ in }
            XCTFail("Rejected hooks must fail closed")
        } catch { XCTAssertTrue(error.localizedDescription.contains("rejected")) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("prompt-sent").path))
    }

    func testAuditFailureNeverApprovesClaudeTool() async throws {
        let directory = try directory()
        let command = try executable(#"""
i=json.loads(sys.stdin.readline())
print(json.dumps({'type':'control_response','response':{'subtype':'success','request_id':i['request_id'],'response':{}}}),flush=True)
sys.stdin.readline()
print(json.dumps({'type':'control_request','request_id':'read','request':{'subtype':'hook_callback','callback_id':'commands-pre','input':{'tool_name':'Read','tool_input':{'file_path':'document.txt'}}}}),flush=True)
if sys.stdin.readline(): open('approved','w').write('bad')
"""#, in: directory)
        // Enough for provider_start, insufficient for the tool-decision entry.
        let tinyAudit = NativeRuntimeAudit(url: directory.appendingPathComponent("audit.jsonl"), maxBytes: 450)
        do {
            _ = try await NativeProviderRunner().run(profile: profile(.claude, directory: directory, command: command), request: request(directory), audit: tinyAudit) { _ in }
            XCTFail("A full audit log must stop execution")
        } catch { XCTAssertTrue(error.localizedDescription.contains("audit")) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("approved").path))
    }

    func testClaudeCLIUsesStdinAndReadOnlyDisablesTools() async throws {
        let directory = try directory()
        let command = try executable(#"""
prompt=sys.stdin.read()
assert prompt.startswith('--this is a prompt') and prompt not in sys.argv
assert '--input-format' not in sys.argv
assert '--tools=' in sys.argv and 'dontAsk' in sys.argv
assert '--setting-sources=' in sys.argv and '--strict-mcp-config' in sys.argv
print(json.dumps({'type':'result','result':'CLI response','session_id':'cli-session','usage':{'input_tokens':4,'output_tokens':2}}))
"""#, in: directory)
        let result = try await NativeProviderRunner().run(profile: profile(.claudeCLI, directory: directory, command: command), request: request(directory), audit: audit(directory)) { _ in }
        XCTAssertEqual(result.text, "CLI response"); XCTAssertEqual(result.sessionID, "cli-session")
    }

    func testObservedCLIToolsAreAuditedBeforeProgressAndMCPSecretsStayOffArgv() async throws {
        let directory = try directory()
        let command = try executable(#"""
sys.stdin.read()
assert all('private-test-token' not in arg for arg in sys.argv)
path=sys.argv[sys.argv.index('--mcp-config')+1]
assert os.stat(path).st_mode & 0o777==0o600
config=json.load(open(path))
assert config['mcpServers']['fixture']['headers']['Authorization']=='private-test-token'
for value in [
 {'type':'assistant','message':{'content':[{'type':'tool_use','name':'Read','input':{'file_path':'document.txt'}}]}},
 {'type':'tool_use_summary','summary':'Read document.txt'},
 {'type':'result','result':'Done'}]: print(json.dumps(value),flush=True)
"""#, in: directory)
        let mcp: [String: Any] = ["fixture": ["type": "http", "url": "http://127.0.0.1:1", "headers": ["Authorization": "private-test-token"]]]
        let events = ProgressRecorder()
        _ = try await NativeProviderRunner().run(profile: profile(.claudeCLI, directory: directory, command: command, permission: "full", mcpServers: mcp), request: request(directory), audit: audit(directory)) { event in
            if event["type"] as? String == "activity" {
                let logs = try String(contentsOf: directory.appendingPathComponent("audit.jsonl"))
                XCTAssertTrue(logs.contains("tool_activity_observed"), "Observed tool must be durable before forwarding progress")
            }
            await events.append(event)
        }
        let logs = try String(contentsOf: directory.appendingPathComponent("audit.jsonl"))
        XCTAssertEqual(logs.components(separatedBy: "tool_activity_observed").count - 1, 2)
        XCTAssertFalse(logs.contains("private-test-token"))
        XCTAssertFalse(try FileManager.default.contentsOfDirectory(atPath: directory.path).contains { $0.hasPrefix(".provider-config-") })
    }

    func testCompletedProviderResultSurvivesFullTerminalAudit() async throws {
        let directory = try directory()
        let command = try executable(#"""
sys.stdin.read()
print(json.dumps({'type':'assistant','message':{'content':[{'type':'text','text':'Completed'}]}}),flush=True)
print(json.dumps({'type':'result','result':'Completed','session_id':'completed-session'}),flush=True)
"""#, in: directory)
        let boundedAudit = NativeRuntimeAudit(url: directory.appendingPathComponent("audit.jsonl"), maxBytes: 4096)
        let result = try await NativeProviderRunner().run(profile: profile(.claudeCLI, directory: directory, command: command), request: request(directory), audit: boundedAudit) { progress in
            guard progress["delta"] is String else { return }
            for index in 0..<128 {
                do { try await boundedAudit.append(["event_id": "filler:\(index)", "event": "filler", "payload": String(repeating: "x", count: 64)]) }
                catch is NativeAuditFailure { break }
            }
            // Consume the remaining small gap too. This injected write failure
            // is caught locally; execution has already produced its response.
            for index in 0..<128 {
                do { try await boundedAudit.append(["event_id": "gap:\(index)"]) }
                catch is NativeAuditFailure { break }
            }
        }
        XCTAssertEqual(result.text, "Completed")
        XCTAssertEqual(result.sessionID, "completed-session")
        do {
            try await boundedAudit.append(["event": "provider_end", "payload": String(repeating: "x", count: 256)])
            XCTFail("Fixture must leave no room for a terminal audit event")
        } catch is NativeAuditFailure { }
        let contents = try String(contentsOf: directory.appendingPathComponent("audit.jsonl"))
        XCTAssertFalse(contents.contains("provider_error"))
    }

    func testCodexSandboxResumeAndCumulativeStreaming() async throws {
        let directory = try directory()
        let command = try executable(#"""
prompt=sys.stdin.read()
assert prompt.startswith('System instructions:')
assert sys.argv[-3:]==['resume','old-thread','-']
assert '--sandbox' in sys.argv and 'workspace-write' in sys.argv
assert 'mcp_servers={}' in sys.argv
for value in [
 {'type':'thread.started','thread_id':'old-thread'},
 {'type':'item.updated','item':{'id':'a','type':'agent_message','text':'Hel'}},
 {'type':'item.updated','item':{'id':'a','type':'agent_message','text':'Hello'}},
 {'type':'item.completed','item':{'id':'a','type':'agent_message','text':'Hello'}},
 {'type':'turn.completed','usage':{'input_tokens':7,'cached_input_tokens':5,'output_tokens':2}}]: print(json.dumps(value),flush=True)
"""#, in: directory)
        let events = ProgressRecorder()
        let result = try await NativeProviderRunner().run(profile: profile(.codex, directory: directory, command: command, permission: "dev-safe"), request: request(directory, resume: "old-thread"), audit: audit(directory)) { await events.append($0) }
        XCTAssertEqual(result.text, "Hello"); XCTAssertEqual(result.usage["context_tokens"], 7)
        let deltas = await events.deltas(); XCTAssertEqual(deltas, ["Hel", "lo"])
    }

    func testMissingProviderSessionIsNormalized() async throws {
        let directory = try directory()
        let command = try executable("sys.stdin.read()\nprint('No conversation found with session ID: old',file=sys.stderr)\nsys.exit(1)\n", in: directory)
        do {
            _ = try await NativeProviderRunner().run(profile: profile(.claudeCLI, directory: directory, command: command), request: request(directory, resume: "old"), audit: audit(directory)) { _ in }
            XCTFail("Missing resume must fail")
        } catch { XCTAssertEqual((error as? NativeProviderError)?.code, "provider_session_invalid") }
    }

    func testGeminiCapacityFallbackAndUsage() async throws {
        let directory = try directory()
        let command = try executable(#"""
sys.stdin.read()
model=sys.argv[sys.argv.index('--model')+1]
assert '--approval-mode' in sys.argv and 'plan' in sys.argv
if model=='gemini-3.1-pro-preview':
    print('MODEL_CAPACITY_EXHAUSTED',file=sys.stderr,flush=True)
    sys.exit(1)
for value in [{'type':'init','session_id':'gemini-session'},{'type':'message','role':'assistant','content':'Fallback works','delta':True},{'type':'result','status':'success','stats':{'models':{'fallback':{'tokens':{'prompt':11,'candidates':3,'total':14}}}}}]: print(json.dumps(value),flush=True)
"""#, in: directory)
        let result = try await NativeProviderRunner().run(profile: profile(.gemini, directory: directory, command: command, model: "gemini-3.1-pro-preview"), request: request(directory), audit: audit(directory)) { _ in }
        XCTAssertEqual(result.model, "gemini-3-flash-preview"); XCTAssertEqual(result.text, "Fallback works")
        XCTAssertEqual(result.usage["input_tokens"], 11); XCTAssertEqual(result.usage["output_tokens"], 3)
    }

    func testGeminiFallbackStopsAfterAuditProgressOrNonCapacityFailure() async throws {
        for failure in ["audit", "delivery", "provider"] {
            let auditFailure = failure == "audit"
            let directory = try directory()
            let command = try executable(#"""
sys.stdin.read()
model=sys.argv[sys.argv.index('--model')+1]
with open('invocations','a') as f: f.write(model+'\n')
if model=='gemini-3.1-pro-preview':
    print('MODEL_CAPACITY_EXHAUSTED',file=sys.stderr,flush=True)
    sys.exit(1)
with open('effects','a') as f: f.write('effect\n')
if model=='gemini-3-flash-preview':
    if os.path.exists('fail-provider'):
        print('fixture ordinary failure',file=sys.stderr,flush=True)
        sys.exit(1)
    print(json.dumps({'type':'tool_use','tool_name':'Write','input':{'content':'x'*2000}}),flush=True)
else:
    print(json.dumps({'type':'result','response':'Must not retry after callback failure','status':'success'}),flush=True)
"""#, in: directory)
            if failure == "provider" { try Data().write(to: directory.appendingPathComponent("fail-provider")) }
            let journal = NativeRuntimeAudit(url: directory.appendingPathComponent("audit.jsonl"), maxBytes: auditFailure ? 1024 : 64 * 1024)
            do {
                _ = try await NativeProviderRunner().run(profile: profile(.gemini, directory: directory, command: command, model: "gemini-3.1-pro-preview"),
                    request: request(directory), audit: journal) { event in
                    if failure == "delivery", (event["activity"] as? [String: Any])?["kind"] as? String == "tool_use" {
                        throw CommandsError("fixture_delivery_failed")
                    }
                }
                XCTFail("A previous capacity failure must not authorize retries after an audit/delivery failure")
            } catch {
                if auditFailure { XCTAssertTrue(error is NativeAuditFailure, "\(error)") }
                else if failure == "delivery" { XCTAssertEqual(error.localizedDescription, "fixture_delivery_failed") }
                else { XCTAssertTrue(error.localizedDescription.contains("fixture ordinary failure")) }
            }
            let invocations = try String(contentsOf: directory.appendingPathComponent("invocations"), encoding: .utf8).split(separator: "\n")
            XCTAssertEqual(invocations, ["gemini-3.1-pro-preview", "gemini-3-flash-preview"])
            XCTAssertEqual(try String(contentsOf: directory.appendingPathComponent("effects"), encoding: .utf8), "effect\n")
            let log = try String(contentsOf: directory.appendingPathComponent("audit.jsonl"), encoding: .utf8)
            XCTAssertEqual(log.contains("tool_activity_observed"), failure == "delivery")
        }
    }

    func testMalformedProviderUsageCannotOverflowOrDiscardCompletedOutput() async throws {
        let claude = NativeProviderStream(provider: .claude, model: "fixture") { _ in }
        try await claude.consume(#"{"type":"result","result":"Completed Claude answer","usage":{"input_tokens":5000000000000000000,"cache_read_input_tokens":5000000000000000000,"output_tokens":2}}"#)
        let claudeResult = try await claude.result()
        XCTAssertEqual(claudeResult.text, "Completed Claude answer")
        XCTAssertNil(claudeResult.usage["input_tokens"]); XCTAssertNil(claudeResult.usage["context_tokens"])
        XCTAssertEqual(claudeResult.usage["output_tokens"], 2)

        let gemini = NativeProviderStream(provider: .gemini, model: "fixture") { _ in }
        try await gemini.consume(#"{"type":"result","response":"Completed Gemini answer","stats":{"models":{"a":{"tokens":{"prompt":5000000000000000000,"candidates":2}},"b":{"tokens":{"prompt":5000000000000000000,"candidates":3}},"c":{"tokens":{"prompt":1,"candidates":0}}}}}"#)
        let geminiResult = try await gemini.result()
        XCTAssertEqual(geminiResult.text, "Completed Gemini answer")
        XCTAssertNil(geminiResult.usage["input_tokens"]); XCTAssertNil(geminiResult.usage["context_tokens"])
        XCTAssertEqual(geminiResult.usage["output_tokens"], 5)

        let invalid = NativeProviderStream(provider: .codex, model: "fixture") { _ in }
        try await invalid.consume(#"{"type":"turn.completed","usage":{"input_tokens":true,"output_tokens":1.5}}"#)
        let invalidResult = try await invalid.result()
        XCTAssertTrue(invalidResult.usage.isEmpty)
    }

    func testOllamaUsageOverflowOmitsOnlyUnrepresentableTotal() async throws {
        let directory = try directory()
        let recorder = HTTPRecorder(response: Data(#"{"message":{"content":"Completed local answer"},"prompt_eval_count":5000000000000000000,"eval_count":5000000000000000000}"#.utf8))
        FixtureURLProtocol.recorder = recorder
        defer { FixtureURLProtocol.recorder = nil }
        let config = URLSessionConfiguration.ephemeral; config.protocolClasses = [FixtureURLProtocol.self]
        let session = URLSession(configuration: config); defer { session.invalidateAndCancel() }
        let result = try await NativeProviderRunner(http: session).run(profile: profile(.ollama, directory: directory), request: request(directory), audit: audit(directory)) { _ in }
        XCTAssertEqual(result.text, "Completed local answer")
        XCTAssertEqual(result.usage["input_tokens"], 5_000_000_000_000_000_000)
        XCTAssertEqual(result.usage["output_tokens"], 5_000_000_000_000_000_000)
        XCTAssertNil(result.usage["context_tokens"])
        XCTAssertEqual(recorder.messageCounts(), [2])
    }

    func testNativeProcessCancellationStopsDescendants() async throws {
        let directory = try directory()
        let command = try executable(#"""
child=subprocess.Popen(['/bin/sleep','30'])
open('child.pid','w').write(str(child.pid))
print('ready',flush=True)
time.sleep(30)
"""#, in: directory)
        let task = Task { try await NativeProcess.run(executable: command, arguments: [], cwd: directory.path, environment: ["PATH": "/usr/bin:/bin"], initialInput: Data()) }
        for _ in 0..<100 {
            if FileManager.default.fileExists(atPath: directory.appendingPathComponent("child.pid").path) { break }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        let pid = try XCTUnwrap(Int32(String(contentsOf: directory.appendingPathComponent("child.pid"))))
        task.cancel()
        do { _ = try await task.value; XCTFail("Expected cancellation") } catch { XCTAssertTrue(error is CancellationError, "Unexpected error: \(error)") }
        for _ in 0..<50 { if kill(pid, 0) != 0 { break }; try await Task.sleep(nanoseconds: 20_000_000) }
        XCTAssertNotEqual(kill(pid, 0), 0, "Child tool must not outlive request cancellation")
    }

    func testNativeProcessBoundsOutput() async throws {
        let directory = try directory()
        let command = try executable("sys.stdin.read()\nprint('x'*100000,flush=True)\n", in: directory)
        do {
            _ = try await NativeProcess.run(executable: command, arguments: [], cwd: directory.path, environment: ["PATH": "/usr/bin:/bin"], maximumOutputBytes: 1024, initialInput: Data())
            XCTFail("Expected bounded output failure")
        } catch { XCTAssertTrue(error.localizedDescription.contains("exceeded")) }
    }

    func testFinderPathDiscoversUserInstallAfterExplicitPATH() throws {
        let directory = try directory()
        let localBin = directory.appendingPathComponent(".local/bin")
        try FileManager.default.createDirectory(at: localBin, withIntermediateDirectories: true)
        let command = try executable("sys.exit(0)\n", in: localBin)
        let environment = ["PATH": "/usr/bin:/bin", "HOME": directory.path]
        XCTAssertEqual(try NativeProviderRunner.resolveExecutable("provider", environment: environment), command)
        let preferred = directory.appendingPathComponent("preferred")
        try FileManager.default.createDirectory(at: preferred, withIntermediateDirectories: true)
        let other = try executable("sys.exit(0)\n", in: preferred)
        XCTAssertEqual(try NativeProviderRunner.resolveExecutable("provider", environment: ["PATH": preferred.path, "HOME": directory.path]), other)
    }

    func testGeminiStringDeltasAndCumulativeSnapshotsAreNotDuplicated() async throws {
        let events = ProgressRecorder()
        let parser = NativeProviderStream(provider: .gemini, model: "gemini-test") { await events.append($0) }
        for value: [String: Any] in [
            ["type": "message", "role": "assistant", "delta": "Hello"],
            ["type": "message", "role": "assistant", "content": "Hello world"],
            ["type": "message", "role": "assistant", "content": "Hello world"],
            ["type": "message", "role": "assistant", "content": "!"],
            ["type": "result", "response": "Hello world!"]
        ] { try await parser.consume(value) }
        let result = try await parser.result(); XCTAssertEqual(result.text, "Hello world!")
        let deltas = await events.deltas(); XCTAssertEqual(deltas, ["Hello", " world", "!"])
    }

    func testSummaryToolOverrideClosesSDKAndCLIArguments() throws {
        let directory = try directory()
        let command = try executable("sys.exit(0)\n", in: directory)
        let sdk = try NativeClaudeControl.arguments(profile: profile(.claude, directory: directory, command: command, permission: "full"), request: request(directory, tools: false))
        XCTAssertTrue(sdk.contains("dontAsk")); XCTAssertFalse(sdk.contains("bypassPermissions")); XCTAssertTrue(sdk.contains("--strict-mcp-config"))
        let cli = try NativeProviderRunner.cliInvocation(profile: profile(.claudeCLI, directory: directory, command: command, permission: "full"), request: request(directory, tools: false), model: "opus")
        XCTAssertTrue(cli.arguments.contains("--tools=")); XCTAssertFalse(cli.arguments.contains("--dangerously-skip-permissions"))
        let codex = try NativeProviderRunner.cliInvocation(profile: profile(.codex, directory: directory, command: command, permission: "full"), request: request(directory, tools: false), model: "codex")
        XCTAssertTrue(codex.arguments.contains("read-only")); XCTAssertFalse(codex.arguments.contains("--dangerously-bypass-approvals-and-sandbox"))
    }

    func testOllamaHistoryAndUnknownResume() async throws {
        let directory = try directory()
        let recorder = HTTPRecorder()
        FixtureURLProtocol.recorder = recorder
        let config = URLSessionConfiguration.ephemeral; config.protocolClasses = [FixtureURLProtocol.self]
        let session = URLSession(configuration: config); defer { session.invalidateAndCancel() }
        let runner = NativeProviderRunner(http: session), profile = try profile(.ollama, directory: directory, config: ["numCtx": "8192"])
        let first = try await runner.run(profile: profile, request: request(directory), audit: audit(directory)) { _ in }
        let second = try await runner.run(profile: profile, request: request(directory, resume: first.sessionID), audit: audit(directory)) { _ in }
        XCTAssertEqual(first.sessionID, second.sessionID); XCTAssertEqual(first.usage["context_tokens"], 9); XCTAssertEqual(first.usage["context_window"], 8192)
        XCTAssertEqual(recorder.messageCounts(), [2, 4])
        do {
            _ = try await runner.run(profile: profile, request: request(directory, resume: "unknown"), audit: audit(directory)) { _ in }
            XCTFail("Unknown Ollama session must fail")
        } catch { XCTAssertEqual((error as? NativeProviderError)?.code, "provider_session_invalid") }
        XCTAssertEqual(recorder.messageCounts().count, 2)
    }
}

private actor ProgressRecorder {
    var values: [[String: Any]] = []
    func append(_ value: [String: Any]) { values.append(value) }
    func deltas() -> [String] { values.compactMap { $0["delta"] as? String } }
}
private final class HTTPRecorder: @unchecked Sendable {
    private let lock = NSLock(); private var counts: [Int] = []
    let response: Data
    init(response: Data = Data(#"{"model":"test-model","message":{"content":"Local answer"},"prompt_eval_count":7,"eval_count":2}"#.utf8)) { self.response = response }
    func append(_ request: URLRequest) {
        var body = request.httpBody ?? Data()
        if body.isEmpty, let stream = request.httpBodyStream {
            stream.open(); defer { stream.close() }; var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable { let count = stream.read(&buffer, maxLength: buffer.count); if count <= 0 { break }; body.append(contentsOf: buffer.prefix(count)) }
        }
        let object = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
        lock.lock(); counts.append((object?["messages"] as? [Any])?.count ?? -1); lock.unlock()
    }
    func messageCounts() -> [Int] { lock.lock(); defer { lock.unlock() }; return counts }
}
private final class FixtureURLProtocol: URLProtocol, @unchecked Sendable {
    static var recorder: HTTPRecorder?
    override class func canInit(with request: URLRequest) -> Bool { request.url?.host == "127.0.0.1" }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.recorder?.append(request)
        let data = Self.recorder?.response ?? Data()
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data); client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

/// Real HTTP redirects exercise URLSession's delegate dispatch. Both endpoints
/// stay on loopback; 127.1 deliberately fails the production URL allowlist.
private final class OllamaRedirectServer: @unchecked Sendable {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "commands.tests.ollama-redirect")
    private let lock = NSLock()
    private let status: Int
    private var stopped = false
    private var connections: [NWConnection] = []
    private var receivedPaths: [String] = []
    var origin: URL { URL(string: "http://127.0.0.1:\(listener.port!.rawValue)")! }
    var destination: URL { URL(string: "http://127.1:\(listener.port!.rawValue)/destination")! }
    var paths: [String] { lock.lock(); defer { lock.unlock() }; return receivedPaths }

    private init(status: Int) throws {
        self.status = status
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        listener = try NWListener(using: parameters)
    }

    static func start(status: Int) async throws -> OllamaRedirectServer {
        let server = try OllamaRedirectServer(status: status)
        server.listener.newConnectionHandler = { [weak server] connection in server?.accept(connection) }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            server.listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    server.listener.stateUpdateHandler = nil; continuation.resume()
                case .failed(let error):
                    server.listener.stateUpdateHandler = nil; continuation.resume(throwing: error)
                default: break
                }
            }
            server.listener.start(queue: server.queue)
        }
        return server
    }

    func stop() {
        lock.lock(); stopped = true; let active = connections; connections.removeAll(); lock.unlock()
        listener.cancel(); active.forEach { $0.cancel() }
    }

    private func accept(_ connection: NWConnection) {
        lock.lock()
        guard !stopped else { lock.unlock(); connection.cancel(); return }
        connections.append(connection); lock.unlock()
        connection.start(queue: queue)
        receive(connection, data: Data())
    }

    private func receive(_ connection: NWConnection, data: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { [weak self] chunk, _, complete, error in
            guard let self else { connection.cancel(); return }
            var accumulated = data; accumulated.append(chunk ?? Data())
            guard error == nil, accumulated.count <= 128 * 1024 else { connection.cancel(); return }
            if let delimiter = accumulated.range(of: Data("\r\n\r\n".utf8)),
               let header = String(data: accumulated[..<delimiter.lowerBound], encoding: .utf8) {
                let lines = header.components(separatedBy: "\r\n")
                let length = lines.first(where: { $0.lowercased().hasPrefix("content-length:") })
                    .flatMap { Int($0.split(separator: ":", maxSplits: 1)[1].trimmingCharacters(in: .whitespaces)) } ?? 0
                if accumulated.count >= delimiter.upperBound + length {
                    let path = lines[0].split(separator: " ").dropFirst().first.map(String.init) ?? "invalid"
                    self.lock.lock(); self.receivedPaths.append(path); self.lock.unlock()
                    let response: Data
                    if path == "/api/chat" {
                        response = Data("HTTP/1.1 \(self.status) Redirect\r\nLocation: \(self.destination.absoluteString)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
                    } else {
                        let body = #"{"message":{"content":"Must not forward the request"}}"#
                        response = Data("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)".utf8)
                    }
                    connection.send(content: response, completion: .contentProcessed { _ in connection.cancel() })
                    return
                }
            }
            if complete { connection.cancel() }
            else { self.receive(connection, data: accumulated) }
        }
    }
}
