import Foundation
import Darwin

struct NativeRunRequest: Sendable {
    let prompt: String
    let cwd: String
    let resumeSessionID: String?
    let additionalDirectories: [String]
    let requestID: String
    let allowToolUse: Bool?
    let timeoutSeconds: Double?
    let maxTurns: Int
    init(prompt: String, cwd: String, resumeSessionID: String? = nil, additionalDirectories: [String] = [],
         requestID: String, allowToolUse: Bool? = nil, timeoutSeconds: Double? = nil, maxTurns: Int = 40) {
        self.prompt = prompt; self.cwd = cwd; self.resumeSessionID = resumeSessionID
        self.additionalDirectories = additionalDirectories; self.requestID = requestID
        self.allowToolUse = allowToolUse; self.timeoutSeconds = timeoutSeconds; self.maxTurns = maxTurns
    }
}

struct NativeOutputTruncation: Codable, Sendable, Equatable {
    let originalUTF8Bytes: Int
    let originalSHA256: String
    let retainedUTF8Bytes: Int

    var auditFields: [String: Any] {
        ["original_utf8_bytes": originalUTF8Bytes, "original_sha256": originalSHA256, "retained_utf8_bytes": retainedUTF8Bytes]
    }
}

struct NativeRunResult: Codable, Sendable {
    let text: String
    let sessionID: String?
    let model: String
    let usage: [String: Int]
    let turns: Int
    let costUSD: Double?
    let outputTruncation: NativeOutputTruncation?
    init(text: String, sessionID: String? = nil, model: String, usage: [String: Int] = [:], turns: Int = 1, costUSD: Double? = nil,
         outputTruncation: NativeOutputTruncation? = nil) {
        self.text = text; self.sessionID = sessionID; self.model = model; self.usage = usage; self.turns = turns; self.costUSD = costUSD
        self.outputTruncation = outputTruncation
    }
}

struct NativeProviderError: Error, LocalizedError, Sendable {
    let code: String
    let message: String
    var errorDescription: String? { "\(code): \(message)" }
}

/// Swift owns provider sessions, audit decisions and child-process lifetimes.
/// Only provider executables are launched; the Commands JavaScript runtime is never loaded.
actor NativeProviderRunner {
    typealias Progress = @Sendable ([String: Any]) async throws -> Void
    private var ollamaSessions: [String: [[String: String]]] = [:]
    private var ollamaOrder: [String] = []
    private let http: URLSession
    private let redirectPolicy = GatewayRedirectPolicy()
    init(http: URLSession = .shared) { self.http = http }

    func run(profile: NativeAgentProfile, request: NativeRunRequest, audit: NativeRuntimeAudit,
             onProgress: @escaping Progress) async throws -> NativeRunResult {
        try Task.checkCancellation()
        guard !request.prompt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw CommandsError("missing_prompt") }
        let allowTools = profile.policy.allowToolUse && request.allowToolUse != false
        let observed = NativeObservedActivity(requestID: request.requestID, provider: profile.provider.runtimeID, audit: audit, sink: onProgress)
        let progress: Progress = { try await observed.forward($0) }
        try await audit.append(["event": "provider_start", "event_id": "\(request.requestID):provider_start", "at": NativeFileIO.timestamp(),
            "request_id": request.requestID, "provider": profile.provider.runtimeID, "model": profile.model,
            "permission_profile": profile.permissionProfileID, "allow_tool_use": allowTools, "cwd": request.cwd])
        do {
            let result: NativeRunResult
            switch profile.provider {
            case .claude:
                result = try await NativeClaudeControl.run(profile: profile, request: request, audit: audit, onProgress: progress)
            case .ollama:
                result = try await runOllama(profile: profile, request: request, onProgress: progress)
            case .claudeCLI, .codex, .gemini:
                result = try await runCLI(profile: profile, request: request, onProgress: progress)
            }
            // The conversation store commits provider_end with the durable
            // outcome. Return completed output even if that later audit flush
            // needs recovery, so a retry cannot repeat provider side effects.
            return result
        } catch {
            // A failed audit write must fail the request, including when output was already produced.
            try await audit.append(["event": "provider_error", "event_id": "\(request.requestID):provider_error", "at": NativeFileIO.timestamp(),
                "request_id": request.requestID, "provider": profile.provider.runtimeID, "error": error.localizedDescription,
                "cancelled": error is CancellationError])
            throw Self.normalizeResumeError(error, request: request, provider: profile.provider)
        }
    }

    private func runCLI(profile: NativeAgentProfile, request: NativeRunRequest, onProgress: @escaping Progress) async throws -> NativeRunResult {
        let mcp = try NativeMCPConfiguration.prepare(servers: profile.provider == .claudeCLI && profile.policy.allowToolUse && request.allowToolUse != false ? profile.mcpServers : [:], root: profile.profileRoot)
        defer { mcp?.remove() }
        let fallbacks: [String: [String]] = ["gemini-3.1-pro-preview": ["gemini-3-flash-preview", "gemini-2.5-pro", "gemini-2.5-flash"],
            "gemini-3-flash-preview": ["gemini-2.5-pro", "gemini-2.5-flash"], "gemini-2.5-pro": ["gemini-2.5-flash"]]
        // Antigravity selects among its own models and rejects the legacy names.
        let legacyGemini = profile.provider == .gemini && !Self.isAntigravity((try? Self.geminiExecutable(profile.executable, environment: profile.environment)) ?? "")
        let models = [profile.model] + (legacyGemini ? fallbacks[profile.model] ?? [] : [])
        let progress: Progress = { value in
            do { try await onProgress(value) }
            catch { throw NativeProgressFailure(underlying: error) }
        }
        var failures: [String] = []
        for (index, model) in models.enumerated() {
            do {
                let invocation = try Self.cliInvocation(profile: profile, request: request, model: model, mcpConfigPath: mcp?.file.path)
                let parser = NativeProviderStream(provider: profile.provider, model: model, onProgress: progress)
                defer { Task { await parser.stopStartupTimer() } }
                let idle = max(0, Double(profile.providerConfig["startupIdleFallbackMs"] ?? "10000") ?? 10000) / 1000
                let result = try await NativeProcess.run(executable: invocation.executable, arguments: invocation.arguments,
                    cwd: request.cwd, environment: profile.environment, timeoutSeconds: Self.timeout(profile, request),
                    streamingOutput: true, initialInput: Data(invocation.prompt.utf8), onErrorLine: { line, input in
                        if profile.provider == .gemini, models.count > 1, Self.isCapacityFailure(line, model: model) {
                            input.abort?(CommandsError("model_capacity_exhausted: \(line.prefix(500))"))
                        }
                    }, onLine: { line, input in
                        try await parser.consume(line)
                        if profile.provider == .gemini, models.count > 1 { await parser.trackStartup(line, input: input, seconds: idle) }
                    })
                await parser.stopStartupTimer()
                let stderr = String(decoding: result.errorOutput, as: UTF8.self)
                let fatalPatterns = profile.provider == .codex
                    ? ["authentication.*failed", "rate.?limit", "quota.*exceeded", "invalid.*api.?key", "RESOURCE_EXHAUSTED"]
                    : profile.provider == .gemini ? ["RESOURCE_EXHAUSTED", "failed with status [45][0-9]{2}\\. Retrying"] : []
                if result.status != 0 || fatalPatterns.contains(where: { stderr.range(of: $0, options: [.regularExpression, .caseInsensitive]) != nil }) {
                    throw CommandsError("\(profile.provider.rawValue) failed (\(result.status)): \(stderr.prefix(2000)) \(String(decoding: result.output.suffix(2000), as: UTF8.self))")
                }
                return try await parser.result()
            } catch {
                // Delivery/audit failures are not model-capacity failures. A
                // previous capacity failure must never authorize another run
                // after one of these callbacks rejects continued execution.
                if let failure = error as? NativeProgressFailure { throw failure.underlying }
                if error is CancellationError || error is NativeAuditFailure { throw error }
                failures.append(error.localizedDescription)
                let mayFallback = profile.provider == .gemini && Self.isCapacityFailure(error.localizedDescription, model: model)
                if !mayFallback || index == models.count - 1 { throw CommandsError(failures.joined(separator: "\n")) }
                try await onProgress(["type": "activity", "activity": ["kind": "system", "label": "Trying \(models[index + 1])"]])
            }
        }
        throw CommandsError("Provider did not return a result.")
    }

    struct CLIInvocation: Sendable { let executable: String; let arguments: [String]; let prompt: String }
    static func cliInvocation(profile: NativeAgentProfile, request: NativeRunRequest, model: String, mcpConfigPath: String? = nil) throws -> CLIInvocation {
        let tools = profile.policy.allowToolUse && request.allowToolUse != false
        var dirs = tools ? request.additionalDirectories : []
        var arguments: [String] = []
        let prompt = request.prompt.trimmingCharacters(in: .whitespacesAndNewlines)
        let system = profile.systemPrompt.trimmingCharacters(in: .whitespacesAndNewlines)
        let composed = system.isEmpty ? prompt : "System instructions:\n\(system)\n\nUser request:\n\(prompt)"
        let command: String
        var resolved: String?, input: String?
        switch profile.provider {
        case .claudeCLI:
            command = "claude"
            arguments = ["--print", "--output-format", "stream-json", "--model", model]
            if let effort = profile.effort?.trimmingCharacters(in: .whitespacesAndNewlines), !effort.isEmpty {
                arguments += ["--effort", effort]
            }
            if let resume = request.resumeSessionID, !resume.isEmpty { arguments += ["--resume", resume] }
            if !system.isEmpty { arguments += ["--system-prompt", system] }
            arguments += tools ? ["--permission-mode", "bypassPermissions", "--dangerously-skip-permissions"] : ["--permission-mode", "dontAsk", "--tools="]
            if !tools { arguments += ["--setting-sources=", "--strict-mcp-config"] }
            arguments += ["--verbose", "--include-partial-messages", "--no-chrome"]
            if tools && !profile.mcpServers.isEmpty {
                guard let mcpConfigPath else { throw CommandsError("MCP configuration has not been prepared.") }
                arguments += ["--mcp-config", mcpConfigPath, "--strict-mcp-config"]
            }
        case .codex:
            command = "codex"
            guard profile.mcpServers.isEmpty else { throw CommandsError("Codex CLI does not support profile MCP server configuration.") }
            arguments = ["exec", "--json", "--skip-git-repo-check", "--model", model]
            if !tools || profile.policy.preset == "safe" { arguments += ["--sandbox", "read-only"] }
            else if profile.policy.modeNone { arguments += ["--dangerously-bypass-approvals-and-sandbox"] }
            else { arguments += ["--sandbox", "workspace-write"] }
            if !truthy(profile.providerConfig["enableGlobalMcp"]) { arguments += ["--config", "mcp_servers={}"] }
            dirs = profile.sandboxPaths + dirs
            for directory in unique(dirs) { arguments += ["--add-dir", directory] }
            if let resume = request.resumeSessionID, !resume.isEmpty { arguments += ["resume", resume, "-"] } else { arguments.append("-") }
            dirs = []
        case .gemini:
            command = "gemini"
            guard profile.mcpServers.isEmpty else { throw CommandsError("Gemini CLI does not support profile MCP server configuration.") }
            let executable = try geminiExecutable(profile.executable, environment: profile.environment)
            resolved = executable
            if isAntigravity(executable) {
                // The prompt travels on stdin as one stream-json record, never in argv.
                arguments = ["--input-format", "stream-json", "--output-format", "stream-json"]
                // Without --model Antigravity uses the owner's configured default.
                if !legacyGeminiModels.contains(model) { arguments += ["--model", model] }
                if let resume = request.resumeSessionID, !resume.isEmpty { arguments += ["--conversation", resume] }
                // Headless runs refuse anything that needs approval. The deny rules
                // also outrank allow rules in the owner's own Antigravity settings.
                arguments += tools ? ["--dangerously-skip-permissions"] : ["--mode", "plan", "--settings", antigravityReadOnlySettings]
                for directory in unique(dirs) { arguments += ["--add-dir", directory] }
                dirs = []
                input = json(["event": "user", "message": ["content": composed]]) + "\n"
            } else {
                arguments = ["--prompt", "", "--output-format", "stream-json", "--model", model]
                if let resume = request.resumeSessionID, !resume.isEmpty { arguments += ["--resume", resume] }
                arguments += tools ? ["--yolo"] : ["--approval-mode", "plan"]
            }
        default: throw CommandsError("Unsupported command-line provider.")
        }
        for directory in unique(dirs) { arguments += [profile.provider == .gemini ? "--include-directories" : "--add-dir", directory] }
        return CLIInvocation(executable: try resolved ?? resolveExecutable(profile.executable.isEmpty ? command : profile.executable, environment: profile.environment),
            arguments: arguments, prompt: input ?? (profile.provider == .claudeCLI ? prompt : composed))
    }

    /// Google moved Gemini's command-line agent to Antigravity (`agy`). Prefer it
    /// when installed; an explicit executable always wins.
    static func geminiExecutable(_ configured: String, environment: [String: String]) throws -> String {
        if !configured.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return try resolveExecutable(configured, environment: environment) }
        if let antigravity = try? resolveExecutable("agy", environment: environment) { return antigravity }
        if let legacy = try? resolveExecutable("gemini", environment: environment) { return legacy }
        throw CommandsError("Antigravity (agy) is not installed or its executable cannot be found. Choose its installed executable in agent settings.")
    }
    static func isAntigravity(_ executable: String) -> Bool {
        URL(fileURLWithPath: executable).lastPathComponent.lowercased() == "agy"
    }
    /// Names only the retired Gemini CLI understands, including this app's old default.
    static let legacyGeminiModels: Set<String> = ["gemini-3.1-pro-preview", "gemini-3-flash-preview", "gemini-2.5-pro", "gemini-2.5-flash"]
    static let antigravityReadOnlySettings = json(["permissions": ["deny": ["command(*)", "write_file(*)", "mcp(*)", "execute_url(*)", "download_url(*)"]]])

    static func ollamaEndpoint(baseURL: String) throws -> URL {
        guard var url = URLComponents(string: baseURL), ["http", "https"].contains(url.scheme?.lowercased() ?? ""),
              ["localhost", "127.0.0.1", "::1", "[::1]"].contains(url.host?.lowercased() ?? ""),
              url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
              url.port.map({ (1...65535).contains($0) }) ?? true else {
            throw CommandsError("Ollama must use a local HTTP or HTTPS URL without credentials, a query, or a fragment.")
        }
        url.path = "/api/chat"
        guard let endpoint = url.url else { throw CommandsError("Invalid Ollama URL.") }
        return endpoint
    }

    private func runOllama(profile: NativeAgentProfile, request: NativeRunRequest, onProgress: @escaping Progress) async throws -> NativeRunResult {
        let endpoint = try Self.ollamaEndpoint(baseURL: profile.ollamaBaseURL)
        let session = request.resumeSessionID ?? "ollama_\(UUID().uuidString)"
        let sessionKey = profile.id + ":" + session
        if request.resumeSessionID != nil, ollamaSessions[sessionKey] == nil {
            throw NativeProviderError(code: "provider_session_invalid", message: "Ollama session is no longer available.")
        }
        var history = ollamaSessions[sessionKey] ?? []
        if history.isEmpty && !profile.systemPrompt.isEmpty { history.append(["role": "system", "content": profile.systemPrompt]) }
        history.append(["role": "user", "content": request.prompt.trimmingCharacters(in: .whitespacesAndNewlines)])
        var httpRequest = URLRequest(url: endpoint, timeoutInterval: request.timeoutSeconds ?? 120)
        httpRequest.httpMethod = "POST"; httpRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
        httpRequest.httpBody = try NativeJSON.data(withJSONObject: ["model": profile.model, "messages": history, "stream": false])
        // Enforce this per task, including injected sessions: redirects must
        // never forward a conversation beyond the validated local endpoint.
        let (bytes, response) = try await http.bytes(for: httpRequest, delegate: redirectPolicy)
        if let response = response as? HTTPURLResponse, (300..<400).contains(response.statusCode) {
            throw CommandsError("ollama_redirect_not_allowed: configure the local Ollama endpoint directly.")
        }
        var data = Data()
        for try await byte in bytes {
            try Task.checkCancellation()
            guard data.count < 10 * 1024 * 1024 else { throw CommandsError("Ollama response exceeded 10 MB.") }
            data.append(byte)
        }
        guard let payload = try NativeJSON.parse(data) as? [String: Any] else { throw CommandsError("Invalid Ollama response.") }
        guard let status = (response as? HTTPURLResponse)?.statusCode, (200..<300).contains(status) else {
            throw CommandsError("ollama_request_failed: \(payload["error"] as? String ?? "HTTP error")")
        }
        let message = payload["message"] as? [String: Any]
        let content = message?["content"] as? String ?? payload["response"] as? String ?? ""
        guard !content.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw CommandsError("ollama_empty_response") }
        history.append(["role": "assistant", "content": content])
        if history.count > 60 {
            if history.first?["role"] == "system" { history = [history[0]] + Array(history.suffix(59)) } else { history = Array(history.suffix(60)) }
        }
        if ollamaSessions[sessionKey] == nil { ollamaOrder.append(sessionKey) }
        ollamaSessions[sessionKey] = history
        while ollamaOrder.count > 200 { ollamaSessions.removeValue(forKey: ollamaOrder.removeFirst()) }
        var usage: [String: Int] = [:]
        usage["input_tokens"] = integer(payload["prompt_eval_count"]); usage["output_tokens"] = integer(payload["eval_count"])
        if let input = usage["input_tokens"] { usage["context_tokens"] = tokenTotal([input, usage["output_tokens"] ?? 0]) }
        if let window = Int(profile.providerConfig["numCtx"] ?? ""), window >= 0 { usage["context_window"] = window }
        try await onProgress(["type": "delta", "delta": content])
        return NativeRunResult(text: content, sessionID: session, model: payload["model"] as? String ?? profile.model, usage: usage)
    }

    static func resolveExecutable(_ raw: String, environment: [String: String]) throws -> String {
        let name = (raw.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).expandingTildeInPath
        let home = environment["HOME"] ?? FileManager.default.homeDirectoryForCurrentUser.path
        // Finder-launched apps commonly omit user install directories. Respect
        // explicit PATH order, then the desktop app's documented install sites.
        let userBins = [".local/bin", ".bun/bin", ".volta/bin", ".asdf/shims", ".nodenv/shims", ".local/share/mise/shims", ".npm-global/bin", ".npm/bin", "Library/pnpm"]
        let searchDirectories = (environment["PATH"] ?? "/usr/bin:/bin").split(separator: ":").map(String.init) + userBins.map { home + "/" + $0 }
        let candidates = name.contains("/") ? [name] : unique(searchDirectories).map { $0 + "/" + name }
        guard let found = candidates.first(where: {
            var info = stat()
            return $0.utf8.first == 47 && stat($0, &info) == 0 && (info.st_mode & S_IFMT) == S_IFREG && FileManager.default.isExecutableFile(atPath: $0)
        }) else {
            throw CommandsError("\(name) is not installed or its executable cannot be found. Choose its installed executable in agent settings.")
        }
        return URL(fileURLWithPath: found).standardizedFileURL.path
    }
    static func timeout(_ profile: NativeAgentProfile, _ request: NativeRunRequest) -> Double {
        if let seconds = request.timeoutSeconds, seconds.isFinite, seconds > 0 { return seconds }
        if let ms = Double(profile.providerConfig["timeoutMs"] ?? ""), ms.isFinite, ms > 0 { return ms / 1000 }
        return 1800
    }
    static func normalizeResumeError(_ error: Error, request: NativeRunRequest, provider: LocalProvider) -> Error {
        guard request.resumeSessionID != nil, !(error is NativeProviderError), !(error is NativeAuditFailure) else { return error }
        let nouns = provider == .codex ? "thread|session|rollout|conversation" : provider == .gemini ? "session|checkpoint|chat|conversation" : "session|conversation"
        let patterns = ["no (?:saved |previous |such )?(?:\(nouns)) (?:was )?found", "(?:\(nouns)).*(?:not found|does not exist|missing)",
            "(?:invalid|unknown|unrecognized) (?:\(nouns))[ _-]?id", "(?:could not|failed to) (?:find|load|resume|read|restore) (?:the |a )?(?:\(nouns))"]
        if patterns.contains(where: { error.localizedDescription.range(of: $0, options: [.regularExpression, .caseInsensitive]) != nil }) {
            return NativeProviderError(code: "provider_session_invalid", message: error.localizedDescription)
        }
        return error
    }
    static func isCapacityFailure(_ text: String, model: String) -> Bool {
        let lower = text.lowercased()
        return lower.contains("model_capacity_exhausted") || lower.contains("stalled after session ready") ||
            ((lower.contains("no capacity available for model") || lower.contains("resource_exhausted")) && lower.contains(model.lowercased()))
    }
    static func unique(_ values: [String]) -> [String] { var seen = Set<String>(); return values.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty && seen.insert($0).inserted } }
    static func truthy(_ value: String?) -> Bool { ["1", "true", "yes", "on"].contains(value?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? "") }
}

func json(_ value: Any) -> String { (try? NativeJSON.data(withJSONObject: value, options: [.sortedKeys])).flatMap { String(data: $0, encoding: .utf8) } ?? "{}" }
func integer(_ value: Any?) -> Int? {
    if let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() { return nil }
    guard let number = (value as? NSNumber)?.doubleValue ?? Double(value as? String ?? ""), number.isFinite,
          number >= 0, number < Double(Int.max), number.rounded() == number else { return nil }
    return Int(number)
}

/// Optional provider metadata must not terminate an otherwise completed run.
/// Omit an unrepresentable total instead of wrapping or reporting a partial sum.
func tokenTotal(_ values: [Int]) -> Int? {
    guard !values.isEmpty else { return nil }
    var total = 0
    for value in values {
        let sum = total.addingReportingOverflow(value)
        guard value >= 0, !sum.overflow else { return nil }
        total = sum.partialValue
    }
    return total
}

private struct NativeProgressFailure: Error {
    let underlying: Error
}

private actor NativeObservedActivity {
    let requestID: String, provider: String
    let audit: NativeRuntimeAudit
    let sink: NativeProviderRunner.Progress
    private var sequence = 0
    init(requestID: String, provider: String, audit: NativeRuntimeAudit, sink: @escaping NativeProviderRunner.Progress) {
        self.requestID = requestID; self.provider = provider; self.audit = audit; self.sink = sink
    }
    func forward(_ progress: [String: Any]) async throws {
        if progress["type"] as? String == "activity", let activity = progress["activity"] as? [String: Any],
           ["tool_use", "tool_result"].contains(activity["kind"] as? String ?? "") {
            sequence += 1
            try await audit.append(["event": "tool_activity_observed", "event_id": "\(requestID):activity:\(sequence)",
                "at": NativeFileIO.timestamp(), "request_id": requestID, "provider": provider, "activity": activity])
        }
        try await sink(progress)
    }
}

/// MCP credentials remain in a private, per-invocation file, never in argv.
struct NativeMCPConfiguration: Sendable {
    let directory: URL
    var file: URL { directory.appendingPathComponent("mcp.json") }
    static func prepare(servers: [String: Any], root: URL) throws -> NativeMCPConfiguration? {
        guard !servers.isEmpty else { return nil }
        let config = NativeMCPConfiguration(directory: root.appendingPathComponent(".provider-config-\(UUID().uuidString)"))
        do { try NativeFileIO.writeObject(["mcpServers": servers], to: config.file); return config }
        catch { config.remove(); throw error }
    }
    func remove() { try? FileManager.default.removeItem(at: directory) }
}
