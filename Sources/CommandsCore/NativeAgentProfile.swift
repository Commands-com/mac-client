import Foundation

/// The owner-selected configuration, resolved without loading executable plugins
/// or copying credentials from an imported desktop profile.
struct NativeAgentProfile: @unchecked Sendable {
    let id: String
    let name: String
    let provider: LocalProvider
    let model: String
    let workingDirectory: String
    let systemPrompt: String
    let executable: String
    let providerConfig: [String: String]
    let sandboxPaths: [String]
    let mcpServers: [String: Any]
    let effort: String?
    let ollamaBaseURL: String
    let policy: NativePermissionPolicy
    let permissionProfileID: String
    let conversationSettings: [String: Any]
    let environment: [String: String]
    let profileRoot: URL

    static func load(agent: LocalAgent, profileRoot: URL, persistPolicy: Bool = true,
                     allowCredentialInteraction: Bool = false, sourceOverride: [String: Any]? = nil) throws -> NativeAgentProfile {
        let imported = !agent.sourceProfilePath.isEmpty
        let sourceURL = URL(fileURLWithPath: (agent.sourceProfilePath as NSString).expandingTildeInPath).standardizedFileURL
        let source = try sourceOverride ?? (imported ? NativeFileIO.readObject(sourceURL, maxBytes: 1_048_576) : [:])
        let provider: LocalProvider
        if imported {
            guard let selected = LocalProvider.allCases.first(where: { $0.runtimeID == (source["provider"] as? String ?? "claude") }) else {
                throw CommandsError("This profile uses a provider that is not supported by the native app.")
            }
            provider = selected
        } else { provider = agent.provider }
        let config: [String: String]
        if imported {
            config = try ExistingAgentCredentials.providerConfiguration(source["providerConfig"], allowInteraction: allowCredentialInteraction)
        } else { config = agent.providerConfig }
        let workspaceText = imported ? string(source["workspace"]) : agent.workingDirectory
        let workspace = workspaceText.isEmpty ? FileManager.default.homeDirectoryForCurrentUser.path : (workspaceText as NSString).expandingTildeInPath
        guard workspace.hasPrefix("/"), safeUserPath(workspace),
              (try? URL(fileURLWithPath: workspace).resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true else {
            throw CommandsError("Choose an existing user directory as the agent workspace.")
        }
        let permission = imported
            ? (nonempty(source["permissionProfileId"]) ?? nonempty(source["permissions"]) ?? "read-only")
            : agent.permissionProfileID
        let definitionRoot = imported
            ? sourceURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("permission-profiles")
            : FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".commands-com/workspace/permission-profiles")
        let policy = try NativePermissionPolicy.load(id: permission, workspace: workspace, provider: provider, definitionsDirectory: definitionRoot)
        var servers: [String: Any] = [:]
        let configPath = imported ? string(source["mcpConfigPath"]) : agent.mcpConfigPath
        if !configPath.isEmpty {
            servers = try parseMCP(NativeFileIO.readJSON(URL(fileURLWithPath: (configPath as NSString).expandingTildeInPath), maxBytes: 4_194_304))
        } else if let raw = source["mcpServers"] {
            if let text = raw as? String, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                guard let data = text.data(using: .utf8), let parsed = try? NativeJSON.parse( data) else { throw CommandsError("Invalid JSON in the source profile MCP settings.") }
                servers = try parseMCP(parsed)
            } else if !(raw is String) { servers = try parseMCP(raw) }
        }
        if source["mcpFilesystemEnabled"] as? Bool == true {
            let root = nonempty(source["mcpFilesystemRoot"]) ?? FileManager.default.homeDirectoryForCurrentUser.path
            guard root.hasPrefix("/"), safeUserPath(root) else { throw CommandsError("Invalid managed filesystem MCP root.") }
            servers["filesystem"] = ["type": "stdio", "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", root]]
        }
        if !provider.supportsProfileMCP, !servers.isEmpty {
            // Older Ollama profiles may contain unused MCP settings. Preserve
            // their source configuration without enabling or starting servers.
            if provider == .ollama { servers = [:] }
            else { throw CommandsError("\(provider.title) does not support profile MCP server configuration.") }
        }
        let defaults = ProviderModelDiscovery.runtimeDefaults
        let model = imported ? string(source["model"]) : agent.model
        let executable = imported ? string(config["command"]) : (agent.executable.isEmpty ? string(config["command"]) : agent.executable)
        let paths = imported ? source["sandboxPaths"] as? [String] ?? [] : agent.sandboxPaths
        let selectedEffort = imported ? nonempty(source["effort"]) : agent.effort
        let baseURL = nonempty(config["baseUrl"]) ?? (imported ? nonempty(source["ollamaBaseUrl"]) : nonempty(agent.ollamaBaseURL)) ?? "http://127.0.0.1:11434"
        guard let url = URL(string: baseURL), ["http", "https"].contains(url.scheme?.lowercased() ?? ""), url.host != nil, url.user == nil, url.password == nil else { throw CommandsError("Invalid Ollama server URL.") }
        if provider == .ollama { _ = try NativeProviderRunner.ollamaEndpoint(baseURL: baseURL) }
        if persistPolicy {
            try NativeFileIO.privateDirectory(profileRoot)
            try NativeFileIO.writeObject(policy.raw, to: profileRoot.appendingPathComponent("runtime-policy.json"))
        }
        return NativeAgentProfile(id: agent.id, name: agent.name, provider: provider,
            model: model.isEmpty ? defaults[provider]! : model, workingDirectory: lexicalPath(workspace),
            systemPrompt: imported ? (source["systemPrompt"] as? String ?? "") : agent.systemPrompt,
            executable: executable, providerConfig: config,
            sandboxPaths: policy.preset == "safe" ? [] : paths.map { ($0 as NSString).expandingTildeInPath }.filter { $0.hasPrefix("/") },
            mcpServers: servers, effort: selectedEffort, ollamaBaseURL: baseURL, policy: policy,
            permissionProfileID: permission,
            conversationSettings: NativeConversationSettings.normalize(source["conversationSettings"] as? [String: Any] ?? [:]),
            environment: safeEnvironment(ProcessInfo.processInfo.environment), profileRoot: profileRoot)
    }

    static func safeEnvironment(_ source: [String: String]) -> [String: String] {
        let exact: Set<String> = ["NODE_OPTIONS", "ORIGINAL_XDG_CURRENT_DESKTOP", "DEVICE_TOKEN", "DEVICE_ID", "DEVICE_NAME", "MCP_CONFIG", "MCP_FILESYSTEM_ENABLED", "MCP_FILESYSTEM_ROOT", "PERMISSION_POLICY_PATH", "DEFAULT_CWD"]
        var env = source.filter { key, _ in
            let key = key.uppercased()
            return !exact.contains(key) && !["ELECTRON_", "DESKTOP_", "GATEWAY_", "COMMANDS_", "PROVIDER_"].contains(where: key.hasPrefix)
        }
        let defaults = ["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin", "/usr/local/sbin", "/Applications/Docker.app/Contents/Resources/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        var seen = Set<String>()
        env["PATH"] = ((env["PATH"] ?? "").split(separator: ":").map(String.init) + defaults)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty && seen.insert($0).inserted }.joined(separator: ":")
        return env
    }

    static func parseMCP(_ raw: Any) throws -> [String: Any] {
        let inner = (raw as? [String: Any])?["mcpServers"] ?? raw
        var map: [String: Any] = [:]
        if let array = inner as? [[String: Any]] {
            for var entry in array { if let name = nonempty(entry.removeValue(forKey: "name")) { map[name] = entry } }
        } else if let object = inner as? [String: Any] { map = object }
        else { throw CommandsError("MCP settings must contain a server map.") }
        var result: [String: Any] = [:]
        for (name, rawServer) in map {
            guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, let server = rawServer as? [String: Any] else { throw CommandsError("Invalid MCP server configuration.") }
            let type = nonempty(server["type"]) ?? "stdio"
            if type == "stdio" {
                guard let command = nonempty(server["command"]), server["args"] == nil || server["args"] is [String], server["env"] == nil || server["env"] is [String: String] else { throw CommandsError("Invalid stdio MCP server configuration.") }
                var normalized: [String: Any] = ["type": type, "command": command]
                normalized["args"] = server["args"]; normalized["env"] = server["env"]
                result[name] = normalized
            } else if type == "http" || type == "sse" {
                guard let url = nonempty(server["url"]), server["headers"] == nil || server["headers"] is [String: String] else { throw CommandsError("Invalid remote MCP server configuration.") }
                var normalized: [String: Any] = ["type": type, "url": url]; normalized["headers"] = server["headers"]
                result[name] = normalized
            } else { throw CommandsError("Unsupported MCP server transport: \(type)") }
        }
        return result
    }

    private static func string(_ value: Any?) -> String { (value as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines) }
    private static func nonempty(_ value: Any?) -> String? { let value = string(value); return value.isEmpty ? nil : value }
    private static func safeUserPath(_ path: String) -> Bool {
        // Node path.resolve is lexical. Foundation's standardizedFileURL also
        // rewrites macOS /private/var aliases, changing the desktop's decision.
        let normalized = lexicalPath(path).lowercased()
        return !["/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/var", "/System", "/Library"].contains { root in normalized == root.lowercased() || normalized.hasPrefix(root.lowercased() + "/") }
    }
    private static func lexicalPath(_ path: String) -> String {
        var parts: [String] = []
        for part in path.split(separator: "/") {
            if part == "." { continue }
            if part == ".." { if !parts.isEmpty { parts.removeLast() } }
            else { parts.append(String(part)) }
        }
        return "/" + parts.joined(separator: "/")
    }
}

enum NativeConversationSettings {
    static func normalize(_ raw: [String: Any]) -> [String: Any] {
        func camel(_ text: String) -> String { let parts = text.split(separator: "_"); return (parts.first.map(String.init) ?? "") + parts.dropFirst().map { $0.prefix(1).uppercased() + $0.dropFirst() }.joined() }
        func get(_ section: String?, _ key: String) -> Any? {
            if let section { let nested = raw[section] as? [String: Any] ?? [:]; return nested[key] ?? nested[camel(key)] ?? raw["\(section).\(key)"] ?? raw["\(section)_\(key)"] }
            return raw[key] ?? raw[camel(key)]
        }
        func integer(_ section: String?, _ key: String, _ fallback: Int, _ low: Int, _ high: Int) -> Int {
            let value = get(section, key); let number = (value as? NSNumber)?.doubleValue ?? Double(value as? String ?? "") ?? Double(fallback)
            return number.isFinite ? Int(min(Double(high), max(Double(low), number.rounded(.towardZero)))) : fallback
        }
        func boolean(_ section: String, _ key: String, _ fallback: Bool) -> Bool {
            guard let value = get(section, key) else { return fallback }
            if let number = value as? NSNumber { return number.doubleValue != 0 }
            if let text = value as? String { if ["true", "1", "yes", "on"].contains(text.lowercased()) { return true }; if ["false", "0", "no", "off"].contains(text.lowercased()) { return false } }
            return fallback
        }
        let mb = 1_048_576, gb = 1_073_741_824
        let profileMax = integer("uploads", "max_profile_bytes", 2 * gb, 100 * mb, 50 * gb)
        var uploads: [String: Any] = ["enabled": boolean("uploads", "enabled", true), "expose_in_workspace": boolean("uploads", "expose_in_workspace", false), "max_profile_bytes": profileMax,
            "max_requester_bytes": integer("uploads", "max_requester_bytes", min(500 * mb, profileMax), 10 * mb, profileMax)]
        for (key, fallback, low, high) in [("max_file_bytes",20 * mb,1024,100 * mb),("max_files_per_message",5,1,20),("max_conversation_bytes",200 * mb,10 * mb,2 * gb),("max_pending_uploads_per_conversation",8,1,64),("max_chunks_per_upload",1024,1,4096),("max_completed_uploads_per_conversation",256,1,4096)] {
            uploads[key] = integer("uploads", key, fallback, low, high)
        }
        let rawMime = get("uploads", "allowed_declared_mime")
        let mime = (rawMime as? [String] ?? (rawMime as? String ?? "*").components(separatedBy: ",")).map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        let valid = mime.filter { $0.range(of: "^[a-z0-9!#$&^_.+\\-]+/(?:[a-z0-9!#$&^_.+\\-]+|\\*)?$", options: .regularExpression) != nil }
        uploads["allowed_declared_mime"] = mime.contains("*") || mime.contains("*/*") || valid.isEmpty ? "*" : valid as Any
        var conversations: [String: Any] = [:]
        for (key, fallback, low, high) in [("max_active_per_requester",50,1,1000),("archive_after_days",30,1,3650),("delete_after_days",90,1,3650),("purge_tombstone_after_days",90,1,3650)] { conversations[key] = integer("conversations", key, fallback, low, high) }
        return ["session_idle_ttl_ms": integer(nil, "session_idle_ttl_ms", 7_200_000, 900_000, 86_400_000), "uploads": uploads, "conversations": conversations]
    }
}
