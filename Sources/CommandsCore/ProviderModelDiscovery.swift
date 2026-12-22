import Foundation

/// One model a provider reports as selectable. `id` is the value its CLI accepts.
public struct ProviderModelOption: Identifiable, Equatable, Sendable {
    public let id: String
    public let title: String
    public let detail: String
    /// The provider lists it but no longer leads with it.
    public let isOlder: Bool
    public init(id: String, title: String, detail: String = "", isOlder: Bool = false) {
        self.id = id; self.title = title; self.detail = detail; self.isOlder = isOlder
    }
}

public struct ProviderModelCatalog: Equatable, Sendable {
    public let provider: LocalProvider
    /// The tool that answered, in words an owner recognises.
    public let source: String
    /// Resolved path of that tool; empty for Ollama's local server.
    public let executable: String
    public let models: [ProviderModelOption]
    /// What a new agent should start with. Nil means the provider's own default.
    public let recommendedID: String?
    public init(provider: LocalProvider, source: String, executable: String, models: [ProviderModelOption], recommendedID: String?) {
        self.provider = provider; self.source = source; self.executable = executable; self.models = models; self.recommendedID = recommendedID
    }
}

public enum ProviderModelDiscoveryError: LocalizedError, Equatable, Sendable {
    case notInstalled(String)
    case unavailable(String)
    public var errorDescription: String? {
        switch self {
        case .notInstalled(let tool): return "\(tool) isn’t installed on this Mac, or Commands can’t find it."
        case .unavailable(let reason): return reason
        }
    }
}

/// A form may look up models automatically for default installations only.
/// Custom locations remain editable without launching a process or connecting.
public struct ProviderCatalogRequest: Hashable, Sendable {
    public let provider: LocalProvider
    public let executable: String
    public let ollamaBaseURL: String
    public init(provider: LocalProvider, executable: String = "", ollamaBaseURL: String = "http://127.0.0.1:11434") {
        self.provider = provider
        self.executable = executable
        self.ollamaBaseURL = ollamaBaseURL
    }

    public var requiresExplicitLookup: Bool {
        provider == .ollama ? ollamaBaseURL != "http://127.0.0.1:11434" : !executable.isEmpty
    }

    public func lookup(userInitiated: Bool) async throws -> ProviderModelCatalog? {
        guard userInitiated || !requiresExplicitLookup else { return nil }
        return try await ProviderModelDiscovery.discover(provider: provider, executable: executable, ollamaBaseURL: ollamaBaseURL)
    }
}

/// Asks each installed provider which models it offers. Nothing here sends a
/// prompt: Claude answers its control handshake, Codex and Antigravity print
/// their catalogs, and Ollama lists what is pulled locally.
public enum ProviderModelDiscovery {
    /// What an agent runs when its model is left empty.
    public static let runtimeDefaults: [LocalProvider: String] = [.claude: "opus", .claudeCLI: "opus", .codex: "gpt-6.2-sol",
        .gemini: "gemini-3.1-pro-preview", .ollama: "llama3.2"]

    /// The tool an owner installs for a provider, for messages and labels.
    public static func toolName(_ provider: LocalProvider) -> String {
        switch provider {
        case .claude, .claudeCLI: return "Claude Code"
        case .codex: return "Codex CLI"
        case .gemini: return "Antigravity (agy)"
        case .ollama: return "Ollama"
        }
    }

    /// Where the provider would be launched from, or nil when it is not installed.
    public static func installedExecutable(provider: LocalProvider, executable: String = "") -> String? {
        let environment = NativeAgentProfile.safeEnvironment(ProcessInfo.processInfo.environment)
        return try? resolve(provider: provider, executable: executable, environment: environment)
    }

    public static func discover(provider: LocalProvider, executable: String = "",
                                ollamaBaseURL: String = "http://127.0.0.1:11434") async throws -> ProviderModelCatalog {
        if provider == .ollama { return try await ollama(baseURL: ollamaBaseURL) }
        let environment = NativeAgentProfile.safeEnvironment(ProcessInfo.processInfo.environment)
        let tool = toolName(provider)
        guard let path = try? resolve(provider: provider, executable: executable, environment: environment) else {
            throw ProviderModelDiscoveryError.notInstalled(tool)
        }
        switch provider {
        case .claude, .claudeCLI:
            let request = try NativeJSON.data(withJSONObject: ["type": "control_request", "request_id": "commands-models",
                "request": ["subtype": "initialize"]]) + Data("\n".utf8)
            // No settings, tools or MCP servers: this only answers the handshake.
            let result = try await run(path, ["--print", "--output-format", "stream-json", "--input-format", "stream-json", "--verbose",
                "--no-chrome", "--setting-sources=", "--strict-mcp-config", "--permission-mode", "dontAsk", "--tools", ""],
                input: request, environment: environment, tool: tool)
            let parsed = try parseClaude(result.output, pinsFamilies: provider == .claude)
            return ProviderModelCatalog(provider: provider, source: tool, executable: path, models: parsed.models, recommendedID: parsed.recommendedID)
        case .codex:
            var result = try await run(path, ["debug", "models"], environment: environment, tool: tool, requireSuccess: false)
            // Offline or signed out: fall back to the catalog shipped in the binary.
            if result.status != 0 { result = try await run(path, ["debug", "models", "--bundled"], environment: environment, tool: tool) }
            let models = try parseCodex(result.output)
            return ProviderModelCatalog(provider: provider, source: tool, executable: path, models: models, recommendedID: models.first?.id)
        case .gemini:
            guard NativeProviderRunner.isAntigravity(path) else {
                throw ProviderModelDiscoveryError.unavailable("The older Gemini CLI can’t list its models. Install Antigravity (agy), or type a model name.")
            }
            let result = try await run(path, ["models"], environment: environment, tool: tool)
            let models = parseAntigravity(String(decoding: result.output, as: UTF8.self))
            guard !models.isEmpty else { throw ProviderModelDiscoveryError.unavailable("\(tool) didn’t report any models. Check that you’re signed in to it.") }
            // No recommendation: an empty model lets Antigravity use the owner's own default.
            return ProviderModelCatalog(provider: provider, source: "Antigravity", executable: path, models: models, recommendedID: nil)
        case .ollama: return try await ollama(baseURL: ollamaBaseURL)
        }
    }

    // MARK: Parsing

    /// Claude's handshake reply lists `models`; everything else in it is ignored.
    /// The granular-permission runtime pins a family to its alias, so versions it
    /// would silently replace are left out for that provider.
    static func parseClaude(_ output: Data, pinsFamilies: Bool) throws -> (models: [ProviderModelOption], recommendedID: String?) {
        for line in output.split(separator: 10) {
            guard let object = try? NativeJSON.parse(Data(line)) as? [String: Any], object["type"] as? String == "control_response",
                  let response = object["response"] as? [String: Any] else { continue }
            guard response["subtype"] as? String == "success", let body = response["response"] as? [String: Any],
                  let listed = body["models"] as? [[String: Any]] else {
                throw ProviderModelDiscoveryError.unavailable("Claude Code didn’t list its models: \(response["error"] as? String ?? "unexpected reply").")
            }
            var models: [ProviderModelOption] = [], defaultTarget: String?, targets: [String: String] = [:]
            for entry in listed {
                guard let value = entry["value"] as? String, !value.isEmpty else { continue }
                let target = entry["resolvedModel"] as? String
                if value == "default" { defaultTarget = target; continue }
                if pinsFamilies, NativeClaudeControl.normalizedModel(value) != value { continue }
                guard !models.contains(where: { $0.id == value }) else { continue }
                models.append(ProviderModelOption(id: value, title: entry["displayName"] as? String ?? value,
                    detail: entry["description"] as? String ?? "", isOlder: entry["overflow"] as? Bool == true))
                if let target { targets[value] = target }
            }
            guard !models.isEmpty else { throw ProviderModelDiscoveryError.unavailable("Claude Code didn’t report any models. Check that you’re signed in to it.") }
            let recommended = models.first { defaultTarget != nil && targets[$0.id] == defaultTarget } ?? models[0]
            return (models, recommended.id)
        }
        throw ProviderModelDiscoveryError.unavailable("Claude Code didn’t answer the model request. It may need updating.")
    }

    /// `codex debug models` prints `{"models":[{slug, display_name, description, visibility, priority, upgrade}]}`.
    static func parseCodex(_ output: Data) throws -> [ProviderModelOption] {
        guard let root = try? NativeJSON.parse(output) as? [String: Any], let listed = root["models"] as? [[String: Any]] else {
            throw ProviderModelDiscoveryError.unavailable("Codex CLI printed a model catalog Commands can’t read. It may need updating.")
        }
        let models = listed.filter { $0["visibility"] as? String == "list" }
            .sorted { (integer($0["priority"]) ?? Int.max) < (integer($1["priority"]) ?? Int.max) }
            .compactMap { entry -> ProviderModelOption? in
                guard let slug = entry["slug"] as? String, !slug.isEmpty else { return nil }
                return ProviderModelOption(id: slug, title: entry["display_name"] as? String ?? slug,
                    detail: entry["description"] as? String ?? "", isOlder: entry["upgrade"] is [String: Any])
            }
        guard !models.isEmpty else { throw ProviderModelDiscoveryError.unavailable("Codex CLI didn’t report any models. Check that you’re signed in to it.") }
        return models
    }

    /// `agy models` prints one model per line: its slug, then its display name.
    static func parseAntigravity(_ output: String) -> [ProviderModelOption] {
        var models: [ProviderModelOption] = []
        for raw in output.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }
            let separator = line.range(of: "\t") ?? line.range(of: #"\s{2,}"#, options: .regularExpression)
            let slug = separator.map { String(line[..<$0.lowerBound]) } ?? line
            let name = separator.map { line[$0.upperBound...].trimmingCharacters(in: .whitespaces) } ?? ""
            // A slug never contains spaces; anything else is a status line.
            guard !slug.isEmpty, !slug.contains(" "), !models.contains(where: { $0.id == slug }) else { continue }
            models.append(ProviderModelOption(id: slug, title: name.isEmpty ? slug : name))
        }
        return models
    }

    /// Ollama's `/api/tags` lists the models pulled onto this Mac.
    static func parseOllama(_ data: Data) throws -> [ProviderModelOption] {
        guard let root = try? NativeJSON.parse(data) as? [String: Any], let listed = root["models"] as? [[String: Any]] else {
            throw ProviderModelDiscoveryError.unavailable("Ollama returned a model list Commands can’t read.")
        }
        return listed.compactMap { entry in
            guard let name = entry["name"] as? String ?? entry["model"] as? String, !name.isEmpty else { return nil }
            let details = entry["details"] as? [String: Any] ?? [:]
            let facts = [details["parameter_size"] as? String, details["quantization_level"] as? String].compactMap { $0 }.filter { !$0.isEmpty }
            return ProviderModelOption(id: name, title: name, detail: facts.joined(separator: ", "))
        }
    }

    // MARK: Running

    private static func resolve(provider: LocalProvider, executable: String, environment: [String: String]) throws -> String {
        switch provider {
        case .claude, .claudeCLI: return try NativeProviderRunner.resolveExecutable(executable.isEmpty ? "claude" : executable, environment: environment)
        case .codex: return try NativeProviderRunner.resolveExecutable(executable.isEmpty ? "codex" : executable, environment: environment)
        case .gemini: return try NativeProviderRunner.geminiExecutable(executable, environment: environment)
        case .ollama: throw CommandsError("Ollama is reached over HTTP.")
        }
    }

    private static func run(_ executable: String, _ arguments: [String], input: Data = Data(), environment: [String: String],
                            tool: String, requireSuccess: Bool = true) async throws -> NativeProcessResult {
        let result: NativeProcessResult
        do {
            result = try await NativeProcess.run(executable: executable, arguments: arguments, cwd: NSTemporaryDirectory(),
                environment: environment, timeoutSeconds: 30, maximumOutputBytes: 32 * 1024 * 1024, initialInput: input)
        } catch is CancellationError { throw CancellationError() }
        catch { throw ProviderModelDiscoveryError.unavailable("\(tool) didn’t answer: \(error.localizedDescription)") }
        if requireSuccess, result.status != 0 {
            let reason = String(decoding: result.errorOutput.suffix(400), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            throw ProviderModelDiscoveryError.unavailable("\(tool) couldn’t list its models\(reason.isEmpty ? "." : ": \(reason)")")
        }
        return result
    }

    private static func ollama(baseURL: String) async throws -> ProviderModelCatalog {
        // Same local-only rule the runtime applies before it sends a conversation.
        guard let chat = try? NativeProviderRunner.ollamaEndpoint(baseURL: baseURL),
              var components = URLComponents(url: chat, resolvingAgainstBaseURL: false) else {
            throw ProviderModelDiscoveryError.unavailable("Ollama must use a local HTTP or HTTPS address.")
        }
        components.path = "/api/tags"
        guard let url = components.url else { throw ProviderModelDiscoveryError.unavailable("Ollama must use a local HTTP or HTTPS address.") }
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }
        let data: Data, response: URLResponse
        do { (data, response) = try await session.data(for: URLRequest(url: url, timeoutInterval: 4)) }
        catch is CancellationError { throw CancellationError() }
        catch { throw ProviderModelDiscoveryError.unavailable("Ollama isn’t running at \(baseURL). Start it, then try again.") }
        guard (response as? HTTPURLResponse)?.statusCode == 200 else {
            throw ProviderModelDiscoveryError.unavailable("Ollama at \(baseURL) didn’t return its model list.")
        }
        let models = try parseOllama(data)
        guard !models.isEmpty else {
            throw ProviderModelDiscoveryError.unavailable("Ollama has no models yet. Pull one with “ollama pull”, then try again.")
        }
        return ProviderModelCatalog(provider: .ollama, source: "Ollama", executable: "", models: models, recommendedID: models.first?.id)
    }
}
