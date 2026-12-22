import Foundation

public enum LocalProvider: String, Codable, CaseIterable, Sendable {
    case claude, claudeCLI, codex, gemini, ollama
    /// Capabilities implemented by the native adapters, rather than every
    /// option a provider might support through another client.
    public var supportsProfileMCP: Bool { self == .claude || self == .claudeCLI }
    public var supportsReasoningEffort: Bool { self == .claude || self == .claudeCLI }
    public var title: String {
        switch self {
        case .claude: return "Claude"
        case .claudeCLI: return "Claude Code CLI"
        case .codex: return "Codex CLI"
        case .gemini: return "Gemini CLI"
        case .ollama: return "Ollama"
        }
    }
    public var runtimeID: String {
        switch self {
        case .claude: return "claude"
        case .claudeCLI: return "claude_cli"
        case .codex: return "codex_cli"
        case .gemini: return "gemini_cli"
        case .ollama: return "ollama"
        }
    }
}

public struct LocalAgent: Identifiable, Codable, Equatable, Sendable {
    public var id: String
    public var name: String
    public var provider: LocalProvider
    public var model: String
    public var executable: String
    public var workingDirectory: String
    public var sourceProfilePath: String
    /// Existing desktop profiles retain their gateway device identity rather than
    /// creating an unrelated sharing registration.
    public var usesExistingIdentity: Bool
    /// Display metadata only. The source profile is reloaded before execution.
    public var sourceProviderID: String?
    public var providerTitle: String {
        if let sourceProviderID,
           !LocalProvider.allCases.contains(where: { $0.runtimeID == sourceProviderID }) {
            return sourceProviderID
        }
        return provider.title
    }
    public var permissionProfileID: String
    public var systemPrompt: String
    public var providerConfig: [String: String]
    public var sandboxPaths: [String]
    public var mcpConfigPath: String
    public var effort: String?
    public var ollamaBaseURL: String
    public init(id: String = "menu-" + UUID().uuidString.lowercased(), name: String, provider: LocalProvider,
                model: String = "", executable: String = "", workingDirectory: String = "",
                sourceProfilePath: String = "",
                usesExistingIdentity: Bool = false, sourceProviderID: String? = nil,
                permissionProfileID: String = "read-only", systemPrompt: String = "",
                providerConfig: [String: String] = [:], sandboxPaths: [String] = [],
                mcpConfigPath: String = "", effort: String? = nil, ollamaBaseURL: String = "http://127.0.0.1:11434") {
        self.id = id; self.name = name; self.provider = provider; self.model = model
        self.executable = executable; self.workingDirectory = workingDirectory
        self.sourceProfilePath = sourceProfilePath
        self.usesExistingIdentity = usesExistingIdentity; self.sourceProviderID = sourceProviderID
        self.permissionProfileID = permissionProfileID; self.systemPrompt = systemPrompt; self.providerConfig = providerConfig
        self.sandboxPaths = sandboxPaths; self.mcpConfigPath = mcpConfigPath; self.effort = effort; self.ollamaBaseURL = ollamaBaseURL
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, provider, model, executable, workingDirectory, sourceProfilePath
        case usesExistingIdentity, sourceProviderID
        case permissionProfileID, systemPrompt, providerConfig, sandboxPaths, mcpConfigPath, effort, ollamaBaseURL
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id); name = try c.decode(String.self, forKey: .name)
        provider = try c.decode(LocalProvider.self, forKey: .provider)
        // The first preview used the 'claude' name for the CLI rather than the SDK.
        if !c.contains(.permissionProfileID), provider == .claude { provider = .claudeCLI }
        model = try c.decodeIfPresent(String.self, forKey: .model) ?? ""
        executable = try c.decodeIfPresent(String.self, forKey: .executable) ?? ""
        workingDirectory = try c.decodeIfPresent(String.self, forKey: .workingDirectory) ?? ""
        sourceProfilePath = try c.decodeIfPresent(String.self, forKey: .sourceProfilePath) ?? ""
        usesExistingIdentity = try c.decodeIfPresent(Bool.self, forKey: .usesExistingIdentity) ?? false
        sourceProviderID = try c.decodeIfPresent(String.self, forKey: .sourceProviderID)
        permissionProfileID = try c.decodeIfPresent(String.self, forKey: .permissionProfileID) ?? "read-only"
        systemPrompt = try c.decodeIfPresent(String.self, forKey: .systemPrompt) ?? ""
        providerConfig = try c.decodeIfPresent([String: String].self, forKey: .providerConfig) ?? [:]
        sandboxPaths = try c.decodeIfPresent([String].self, forKey: .sandboxPaths) ?? []
        mcpConfigPath = try c.decodeIfPresent(String.self, forKey: .mcpConfigPath) ?? ""
        effort = try c.decodeIfPresent(String.self, forKey: .effort)
        ollamaBaseURL = try c.decodeIfPresent(String.self, forKey: .ollamaBaseURL) ?? "http://127.0.0.1:11434"
    }
}
