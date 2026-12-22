import Darwin
import Foundation

/// The Claude SDK transport implemented directly in Swift. This protocol is
/// intentionally separate from the ordinary `claude_cli` print adapter.
actor NativeClaudeControl {
    private let profile: NativeAgentProfile
    private let request: NativeRunRequest
    private let audit: NativeRuntimeAudit
    private let parser: NativeProviderStream
    private let docx: NativeDocxGuard
    private let isolation: NativeClaudeSessionIsolation?
    private let initializeID = "commands-initialize-\(UUID().uuidString)"
    private var initialized = false, completed = false
    private var controlCount = 0
    private var answered = Set<String>()
    private var pendingInitialization: Task<Void, Never>?

    init(profile: NativeAgentProfile, request: NativeRunRequest, audit: NativeRuntimeAudit,
         environment: [String: String], isolation: NativeClaudeSessionIsolation?, onProgress: @escaping NativeProviderRunner.Progress) {
        self.profile = profile; self.request = request; self.audit = audit; self.isolation = isolation
        docx = NativeDocxGuard(policy: profile.policy, cwd: request.cwd, environment: environment)
        parser = NativeProviderStream(provider: .claude, model: Self.normalizedModel(profile.model), onProgress: onProgress)
    }
    deinit { pendingInitialization?.cancel() }

    static func run(profile: NativeAgentProfile, request: NativeRunRequest, audit: NativeRuntimeAudit,
                    onProgress: @escaping NativeProviderRunner.Progress) async throws -> NativeRunResult {
        if let violation = profile.policy.promptViolation(request.prompt) { throw CommandsError("policy_violation_\(violation)") }
        if let violation = profile.policy.cwdViolation(request.cwd, additionalDirectories: request.additionalDirectories) { throw CommandsError("policy_violation_\(violation)") }
        let executable = try NativeProviderRunner.resolveExecutable(profile.executable.isEmpty ? "claude" : profile.executable, environment: profile.environment)
        let mcp = try NativeMCPConfiguration.prepare(servers: mcpServers(profile: profile, request: request), root: profile.profileRoot)
        defer { mcp?.remove() }
        let isolate = profile.policy.onlyDocumentShellGrants
        let args = try arguments(profile: profile, request: request, mcpConfigPath: mcp?.file.path)
        let launch = isolate ? try await resolvedIsolatedLaunch(executable: executable, arguments: args, environment: profile.environment, cwd: request.cwd)
            : (executable: executable, arguments: args)
        let isolation = isolate ? try NativeClaudeSessionIsolation(environment: profile.environment, cwd: request.cwd, resumeSessionID: request.resumeSessionID) : nil
        let environment = isolation.map { NativeDocxGuard.sanitizedEnvironment(profile.environment, isolationHome: $0.home.path) }
            ?? ((profile.policy.hasDocxGrant || profile.policy.hasTextutilGrant) ? NativeDocxGuard.sanitizeArchiveEnvironment(profile.environment) : profile.environment)
        let control = NativeClaudeControl(profile: profile, request: request, audit: audit, environment: environment, isolation: isolation, onProgress: onProgress)
        let initial = try await control.initialMessage()
        do {
            let process = try await NativeProcess.run(executable: launch.executable, arguments: launch.arguments,
                cwd: request.cwd, environment: environment, timeoutSeconds: NativeProviderRunner.timeout(profile, request),
                streamingOutput: true, initialInput: initial, closeInput: false, onStarted: { input in await control.started(input) },
                onLine: { line, input in try await control.consume(line, input: input) })
            let session = await control.sessionID()
            try isolation?.flush(sessionID: session)
            guard process.status == 0 else {
                throw CommandsError("Claude failed (\(process.status)): \(String(decoding: process.errorOutput.prefix(2000), as: UTF8.self))")
            }
            let result = try await control.result()
            isolation?.remove()
            return result
        } catch {
            await control.stop()
            // Preserve the provider transcript even for interrupted/failed turns.
            // If copying fails, retain its private isolated directory for recovery.
            do { try isolation?.flush(sessionID: await control.sessionID()); isolation?.remove() }
            catch { throw CommandsError("claude_session_mirror_failed: \(error.localizedDescription)") }
            throw error
        }
    }

    /// Script-based provider installs may use `env node`. Resolve that one
    /// interpreter before restricting PATH, without exposing the owner's PATH
    /// to the provider's Bash tools. Native binaries and absolute shebangs keep
    /// their normal launch path. Following executable symlinks supports npm.
    static func isolatedLaunch(executable: String, arguments: [String], environment: [String: String]) throws -> (executable: String, arguments: [String]) {
        let fd = open(executable, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw CommandsError("Cannot inspect the Claude executable before its read-only launch.") }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else {
            throw CommandsError("The Claude executable must be a regular file.")
        }
        var header = [UInt8](repeating: 0, count: 4096)
        var count: Int
        repeat { count = Darwin.read(fd, &header, header.count) } while count < 0 && errno == EINTR
        guard count >= 0 else { throw CommandsError("Cannot read the Claude executable header.") }
        guard count >= 2, header[0] == 35, header[1] == 33 else { return (executable, arguments) }
        let bytes = header.prefix(count), newline = bytes.firstIndex(of: 10)
        guard let newline, let line = String(bytes: bytes[2..<newline], encoding: .utf8) else {
            throw CommandsError("The Claude executable has an unsupported interpreter header.")
        }
        let words = line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\r" }).map(String.init)
        guard words.first == "/usr/bin/env" else { return (executable, arguments) }
        // Do not reinterpret env options, assignments, or shell syntax. A
        // conventional single interpreter name is the portable npm form.
        guard words.count == 2, !words[1].hasPrefix("-"), !words[1].contains("="),
              words[1].range(of: #"^[A-Za-z0-9_.+-]+$"#, options: .regularExpression) != nil else {
            throw CommandsError("The Claude executable uses unsupported env interpreter options. Choose a native executable or a script with a single interpreter name.")
        }
        let interpreter = try NativeProviderRunner.resolveExecutable(words[1], environment: environment)
        return (interpreter, [executable] + arguments)
    }

    /// Resolve trusted installer shims before constructing the tool environment.
    /// Only a version manager's bounded `which` query runs with the owner's
    /// environment; provider code still receives the isolated HOME and PATH.
    static func resolvedIsolatedLaunch(executable: String, arguments: [String], environment: [String: String], cwd: String,
                                       depth: Int = 0) async throws -> (executable: String, arguments: [String]) {
        guard depth < 8 else { throw CommandsError("The Claude executable has a recursive interpreter or installer shim.") }
        let fd = open(executable, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw CommandsError("Cannot inspect the Claude executable before its read-only launch.") }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else { throw CommandsError("The Claude executable must be a regular file.") }
        var header = [UInt8](repeating: 0, count: 16_384)
        var count: Int
        repeat { count = Darwin.read(fd, &header, header.count) } while count < 0 && errno == EINTR
        guard count >= 0 else { throw CommandsError("Cannot read the Claude executable header.") }
        guard count >= 2, header[0] == 35, header[1] == 33 else { return (executable, arguments) }
        let bytes = header.prefix(count)
        guard let newline = bytes.firstIndex(of: 10), let line = String(bytes: bytes[2..<newline], encoding: .utf8) else {
            throw CommandsError("The Claude executable has an unsupported interpreter header.")
        }
        let shebang = line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\r" }).map(String.init)
        let interpreterName = shebang.first == "/usr/bin/env" ? shebang.dropFirst().first : shebang.first
        let shell = ["sh", "bash", "zsh", "dash", "ksh"].contains(URL(fileURLWithPath: interpreterName ?? "").lastPathComponent)
        if shell {
            // A shim must fit entirely in the inspected regular file. Never
            // infer a safe launch from a prefix of an arbitrary shell program.
            guard info.st_size <= header.count else { throw CommandsError("The Claude shell launcher is too large to resolve safely. Choose its installed executable directly.") }
            guard let source = String(bytes: bytes, encoding: .utf8) else { throw CommandsError("The Claude shell launcher is not valid UTF-8.") }
            let lines = source.components(separatedBy: .newlines).dropFirst().map { $0.trimmingCharacters(in: .whitespaces) }
            let body = lines.filter { !$0.isEmpty && !$0.hasPrefix("#") }
            for line in body where line.hasPrefix("exec ") {
                let parsed = NativeShellAnalysis(line)
                guard !parsed.parseAmbiguous, parsed.metacharFindings.isEmpty, parsed.argv.count >= 3,
                      parsed.argv[0] == "exec", parsed.argv.last == "$@",
                      parsed.argvFullyQuoted.last == true, parsed.argvHasExpansion.last == true else { continue }
                let command = parsed.argv[1], manager = URL(fileURLWithPath: command).lastPathComponent
                if ["asdf", "nodenv"].contains(manager), parsed.argv.count == 5, parsed.argv[2] == "exec",
                   !parsed.argvHasExpansion[1], ["$program", "${program}", URL(fileURLWithPath: executable).lastPathComponent].contains(parsed.argv[3]) {
                    var queryEnvironment = environment
                    // nodenv shims record their installation root. Accept only
                    // literal assignments, never shell evaluation or expansion.
                    for assignment in body where assignment.hasPrefix("export \(manager.uppercased())_") {
                        let value = NativeShellAnalysis(assignment)
                        if value.argv.count == 2, !value.hasDynamicOperands, !value.parseAmbiguous, value.metacharFindings.isEmpty,
                           let equal = value.argv[1].firstIndex(of: "=") {
                            let key = String(value.argv[1][..<equal]), contents = String(value.argv[1][value.argv[1].index(after: equal)...])
                            if ["NODENV_ROOT", "ASDF_DATA_DIR", "ASDF_DIR"].contains(key) { queryEnvironment[key] = contents }
                        }
                    }
                    let managerPath = try NativeProviderRunner.resolveExecutable(command, environment: environment)
                    let query = try await NativeProcess.run(executable: managerPath, arguments: ["which", URL(fileURLWithPath: executable).lastPathComponent],
                        cwd: cwd, environment: queryEnvironment, timeoutSeconds: 5, maximumOutputBytes: 16_384, initialInput: Data())
                    let path = String(decoding: query.output, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                    guard query.status == 0, path.utf8.first == 47, !path.contains("\n"), !path.contains("\r") else {
                        throw CommandsError("The \(manager) shim could not locate its installed Claude interpreter. Select the installed executable directly.")
                    }
                    let resolved = try NativeProviderRunner.resolveExecutable(path, environment: environment)
                    return try await resolvedIsolatedLaunch(executable: resolved, arguments: arguments, environment: environment, cwd: cwd, depth: depth + 1)
                }
                // A single literal exec wrapper is common in package installs.
                // Do not skip assignments, branches, substitutions, or options.
                if body.count == 1, !parsed.argvHasExpansion.dropFirst().dropLast().contains(true),
                   !parsed.hasLeadingEnvAssignments, !command.hasPrefix("-") {
                    let resolved = try NativeProviderRunner.resolveExecutable(command, environment: environment)
                    return try await resolvedIsolatedLaunch(executable: resolved, arguments: Array(parsed.argv.dropFirst(2).dropLast()) + arguments,
                        environment: environment, cwd: cwd, depth: depth + 1)
                }
            }
            throw CommandsError("The Claude shell launcher could not be resolved safely. Select the installed Claude executable directly.")
        }
        let launch = try isolatedLaunch(executable: executable, arguments: arguments, environment: environment)
        if launch.executable != executable {
            return try await resolvedIsolatedLaunch(executable: launch.executable, arguments: launch.arguments,
                environment: environment, cwd: cwd, depth: depth + 1)
        }
        return launch
    }

    static func arguments(profile: NativeAgentProfile, request: NativeRunRequest, mcpConfigPath: String? = nil) throws -> [String] {
        let policy = profile.policy, tools = policy.allowToolUse && request.allowToolUse != false
        var args = ["--print", "--output-format", "stream-json", "--input-format", "stream-json", "--verbose",
            "--include-partial-messages", "--no-chrome", "--permission-prompt-tool", "stdio", "--max-turns", String(max(1, request.maxTurns)),
            "--model", normalizedModel(profile.model)]
        if let effort = profile.effort, !effort.isEmpty { args += ["--effort", effort] }
        if let resume = request.resumeSessionID, !resume.isEmpty { args.append("--resume=\(resume)") }
        let servers = mcpServers(profile: profile, request: request)
        var directories = tools ? request.additionalDirectories : []
        if !policy.modeNone {
            args += ["--setting-sources=", "--strict-mcp-config"]
            if !policy.disallowedTools.isEmpty { args += ["--disallowedTools", policy.disallowedTools.joined(separator: ",")] }
            if tools { directories += policy.allowedRoots }
        }
        let prefixes = (policy.raw["shell"] as? [String: Any])?["allowPrefixes"] as? [[String]] ?? []
        let closedSafeTools = !policy.modeNone && policy.preset == "safe" && (prefixes.isEmpty || policy.onlyDocumentShellGrants)
        if !tools { args += ["--permission-mode", "dontAsk", "--tools", "", "--strict-mcp-config"] }
        else if closedSafeTools {
            let documentShell = policy.onlyDocumentShellGrants
            args += ["--permission-mode", documentShell ? "bypassPermissions" : "dontAsk", "--tools", documentShell ? "Read,Grep,Glob,LS,Bash" : "Read,Grep,Glob,LS"]
            if documentShell { args.append("--allow-dangerously-skip-permissions") }
        } else { args += ["--permission-mode", "bypassPermissions", "--allow-dangerously-skip-permissions"] }
        if !servers.isEmpty {
            guard let mcpConfigPath else { throw CommandsError("MCP configuration has not been prepared.") }
            args += ["--mcp-config", mcpConfigPath]
        }
        for directory in NativeProviderRunner.unique(directories) { args += ["--add-dir", directory] }
        return args
    }

    private static func mcpServers(profile: NativeAgentProfile, request: NativeRunRequest) -> [String: Any] {
        let policy = profile.policy
        guard policy.allowToolUse && request.allowToolUse != false else { return [:] }
        let prefixes = (policy.raw["shell"] as? [String: Any])?["allowPrefixes"] as? [[String]] ?? []
        if !policy.modeNone && policy.preset == "safe" && (prefixes.isEmpty || policy.onlyDocumentShellGrants),
           (policy.raw["mcpAllowServers"] as? [String] ?? []).isEmpty { return [:] }
        return profile.mcpServers
    }

    private func initialMessage() throws -> Data {
        let hooks: [String: Any] = ["PreToolUse": [["hookCallbackIds": ["commands-pre"], "timeout": 30]],
            "PostToolUse": [["hookCallbackIds": ["commands-post"], "timeout": 30]],
            "PostToolUseFailure": [["hookCallbackIds": ["commands-failure"], "timeout": 30]]]
        let system = [profile.systemPrompt, profile.policy.systemPrompt].filter { !$0.isEmpty }.joined(separator: "\n\n")
        var initialization: [String: Any] = ["subtype": "initialize", "hooks": hooks]
        if !system.isEmpty { initialization["systemPrompt"] = [system] }
        var data = try NativeJSON.data(withJSONObject: ["type": "control_request", "request_id": initializeID, "request": initialization]); data.append(10)
        return data
    }

    private func started(_ input: NativeProcessInput) {
        pendingInitialization = Task {
            do { try await Task.sleep(nanoseconds: 20_000_000_000); try Task.checkCancellation() } catch { return }
            input.abort?(CommandsError("Claude did not initialize its permission hooks."))
        }
    }

    private func consume(_ line: String, input: NativeProcessInput) async throws {
        guard let data = line.data(using: .utf8), let object = try? NativeJSON.parse(data) as? [String: Any] else {
            if !line.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { throw CommandsError("Claude emitted an invalid control-protocol record.") }; return
        }
        let type = object["type"] as? String ?? ""
        if type == "control_response" {
            guard let response = object["response"] as? [String: Any], response["request_id"] as? String == initializeID else { return }
            guard !initialized, response["subtype"] as? String == "success" else {
                throw CommandsError("Claude could not initialize permission hooks: \(response["error"] as? String ?? "invalid response")")
            }
            let body = response["response"] as? [String: Any] ?? [:]
            guard body["hooks_applied"] as? Bool != false else { throw CommandsError("Claude rejected the configured permission hooks.") }
            initialized = true; pendingInitialization?.cancel(); pendingInitialization = nil
            try await input.sendJSON(["type": "user", "message": ["role": "user", "content": request.prompt], "parent_tool_use_id": NSNull()])
            return
        }
        if type == "control_request" {
            guard initialized, !completed, let id = object["request_id"] as? String, let control = object["request"] as? [String: Any], !answered.contains(id) else {
                throw CommandsError("Claude sent an invalid or repeated control request.")
            }
            controlCount += 1
            guard controlCount <= 10_000 else { throw CommandsError("Claude exceeded the control request limit.") }
            answered.insert(id)
            let response = try await respond(control, controlID: id)
            try Task.checkCancellation()
            // Durably record all tool decisions before the child receives an approval.
            try await input.sendJSON(["type": "control_response", "response": ["subtype": "success", "request_id": id, "response": response]])
            return
        }
        if type == "control_cancel_request" || type == "keep_alive" { return }
        if type == "result" {
            guard initialized else { throw CommandsError("Claude returned a result before permission hooks were initialized.") }
            completed = true; input.close()
        }
        try await parser.consume(object)
        // The CLI owns and appends this transcript until it exits. Mirroring
        // every stdout record races those appends and delays permission hooks;
        // the run's success/failure paths flush once the process is quiescent.
    }

    private func respond(_ control: [String: Any], controlID: String) async throws -> [String: Any] {
        let subtype = control["subtype"] as? String ?? ""
        if subtype == "hook_callback" {
            var hook = control["input"] as? [String: Any] ?? [:]
            if hook["tool_use_id"] == nil { hook["tool_use_id"] = control["tool_use_id"] }
            switch control["callback_id"] as? String {
            case "commands-pre":
                let violation = try await decision(hook, controlID: controlID)
                var output: [String: Any] = ["hookEventName": "PreToolUse", "permissionDecision": violation == nil ? "allow" : "deny"]
                if let violation { output["permissionDecisionReason"] = "Blocked by local agent policy: \(violation)" }
                return ["hookSpecificOutput": output]
            case "commands-post":
                let rewritten = await docx.postTool(hook)
                var output: [String: Any] = ["hookEventName": "PostToolUse"]
                if let rewritten {
                    output["updatedToolOutput"] = rewritten
                    try await audit.append(["event": "tool_output_blocked", "event_id": "\(request.requestID):\(controlID)", "at": NativeFileIO.timestamp(),
                        "request_id": request.requestID, "tool_name": hook["tool_name"] as? String ?? "", "tool_use_id": hook["tool_use_id"] as? String ?? ""])
                }
                return ["hookSpecificOutput": output]
            case "commands-failure":
                await docx.failedTool(hook); return [:]
            default: throw CommandsError("Claude requested an unknown permission hook.")
            }
        }
        if subtype == "can_use_tool" {
            let hook: [String: Any] = ["tool_name": control["tool_name"] ?? "", "tool_input": control["input"] ?? [:], "tool_use_id": control["tool_use_id"] ?? ""]
            let violation = try await decision(hook, controlID: controlID, validateDocument: false)
            if let violation { return ["behavior": "deny", "message": "Blocked by local agent policy: \(violation)", "toolUseID": control["tool_use_id"] ?? ""] }
            return ["behavior": "allow", "updatedInput": control["input"] ?? [:], "toolUseID": control["tool_use_id"] ?? ""]
        }
        if subtype == "elicitation" { return ["action": "decline"] }
        if subtype == "request_user_dialog" { return ["action": "cancel"] }
        throw CommandsError("Claude requested an unsupported control operation: \(subtype)")
    }

    private func decision(_ hook: [String: Any], controlID: String, validateDocument: Bool = true) async throws -> String? {
        let name = hook["tool_name"] as? String ?? "", toolInput = hook["tool_input"] as? [String: Any] ?? [:]
        let allowed = profile.policy.allowToolUse && request.allowToolUse != false
        var violation: String? = allowed ? profile.policy.toolViolation(name: name, input: toolInput, cwd: request.cwd,
            additionalDirectories: request.additionalDirectories, trustedReadFiles: await docx.trustedReadFiles()) : "tool_use_disabled"
        if violation == nil && validateDocument { violation = await docx.preTool(hook) }
        try Task.checkCancellation()
        var event: [String: Any] = ["event": "tool_decision", "event_id": "\(request.requestID):\(controlID)", "at": NativeFileIO.timestamp(),
            "request_id": request.requestID, "tool_name": name, "tool_input": toolInput, "allowed": violation == nil,
            "tool_use_id": hook["tool_use_id"] as? String ?? "", "provider": "claude", "permission_profile": profile.permissionProfileID]
        if let violation { event["reason"] = violation }
        try await audit.append(event)
        return violation
    }
    private func result() async throws -> NativeRunResult {
        guard initialized && completed else { throw CommandsError("Claude ended before a completed SDK result.") }
        return try await parser.result()
    }
    private func sessionID() async -> String? { await parser.currentSessionID() ?? request.resumeSessionID }
    private func stop() { pendingInitialization?.cancel(); pendingInitialization = nil }
    static func normalizedModel(_ model: String) -> String {
        let lower = model.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower.isEmpty { return "opus" }
        for family in ["opus", "sonnet", "haiku"] { if lower == family || lower.hasPrefix("claude-\(family)") { return family } }
        return lower == "inherit" ? lower : model
    }
}
