import CoreFoundation
import Foundation

/// Display-only data. Every value, including the optional JSON disclosure, is
/// redacted before leaving the reader. Reading never starts a runtime or writes
/// to the original profile, permissions, integrations, or credential stores.
public struct AgentProfileDocument: Sendable {
    public let title: String
    public let subtitle: String
    public let sourcePath: String
    public let sections: [AgentProfileSection]
    public let warnings: [String]
    public let redactedJSON: String

    public init(title: String, subtitle: String, sourcePath: String, sections: [AgentProfileSection],
                warnings: [String] = [], redactedJSON: String = "") {
        self.title = title; self.subtitle = subtitle; self.sourcePath = sourcePath
        self.sections = sections; self.warnings = warnings; self.redactedJSON = redactedJSON
    }

    public static func read(agent: LocalAgent, gatewayURL: URL) async throws -> Self {
        try await Task.detached(priority: .userInitiated) {
            try Task.checkCancellation()
            return try readFile(agent: agent, gatewayURL: gatewayURL)
        }.value
    }

    private static func readFile(agent: LocalAgent, gatewayURL: URL) throws -> Self {
        guard agent.usesExistingIdentity, !agent.sourceProfilePath.isEmpty else {
            throw CommandsError("This agent does not reference an original Commands profile.")
        }
        let bound = try ExistingAgentProfiles.bind(path: agent.sourceProfilePath, deviceID: agent.id, gatewayURL: gatewayURL)
        let source = URL(fileURLWithPath: bound.sourceProfilePath)
        let profile = try NativeFileIO.readObject(source, maxBytes: 1_048_576)
        let configURL = source.deletingLastPathComponent().appendingPathComponent(".commands-com/config.json")
        let config = FileManager.default.fileExists(atPath: configURL.path)
            ? try NativeFileIO.readObject(configURL, maxBytes: 1_048_576) : [:]
        // Recheck the registration after the reads so a changed profile cannot
        // be displayed as the previously selected gateway agent.
        _ = try ExistingAgentProfiles.bind(path: source.path, deviceID: agent.id, gatewayURL: gatewayURL)
        let checkedProfile = try NativeFileIO.readObject(source, maxBytes: 1_048_576)
        let checkedConfig = FileManager.default.fileExists(atPath: configURL.path)
            ? try NativeFileIO.readObject(configURL, maxBytes: 1_048_576) : [:]
        guard (profile["deviceId"] as? String).map({ $0.isEmpty || $0 == agent.id }) ?? true,
              (config["deviceId"] as? String).map({ $0.isEmpty || $0 == agent.id }) ?? true,
              NSDictionary(dictionary: profile).isEqual(to: checkedProfile),
              NSDictionary(dictionary: config).isEqual(to: checkedConfig) else {
            throw CommandsError("The profile changed while it was being opened. Open it again.")
        }
        var warnings: [String] = []
        var all: [String: Any] = ["profile": profile, "registeredConfiguration": config]
        let permissionID = string(profile["permissionProfileId"], fallback: string(profile["permissions"], fallback: "read-only"))
        var definition: [String: Any]?
        if let builtIn = NativePermissionPolicy.builtInDefinition(id: permissionID) {
            definition = builtIn
        } else if permissionID.range(of: #"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$"#, options: .regularExpression) != nil {
            let root = source.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            let url = root.appendingPathComponent("permission-profiles/\(permissionID).json")
            if let value = try? NativeFileIO.readObject(url, maxBytes: 4_194_304), value["id"] as? String == permissionID {
                definition = value
            } else { warnings.append("The custom permission definition is missing or unreadable. Its rules could not be shown.") }
        } else { warnings.append("The permission profile identifier is invalid. Its rules could not be shown.") }
        all["permissionDefinition"] = definition
        let workspace = string(profile["workspace"], fallback: FileManager.default.homeDirectoryForCurrentUser.path)
        if let definition, let provider = LocalProvider.allCases.first(where: { $0.runtimeID == string(profile["provider"], fallback: "claude") }) {
            do {
                let policy = try NativePermissionPolicy(definition: definition,
                    workspace: (workspace as NSString).expandingTildeInPath, provider: provider)
                all["effectivePermissions"] = policy.raw
                all["toolUse"] = policy.allowToolUse
                all["policyMode"] = policy.modeNone ? "Provider access without Commands policy" : "Commands policy enforced"
                if provider == .codex { all["sandbox"] = policy.codexSandbox ?? "Full access" }
            } catch { warnings.append("The permission definition could not be interpreted. Review its saved rules below.") }
        }
        let mcpPath = string(profile["mcpConfigPath"])
        if !mcpPath.isEmpty {
            let url = URL(fileURLWithPath: (mcpPath as NSString).expandingTildeInPath)
            if let mcp = try? NativeFileIO.readJSON(url, maxBytes: 4_194_304) { all["mcpConfiguration"] = mcp }
            else { warnings.append("The referenced MCP configuration is missing or unreadable.") }
        } else if let raw = profile["mcpServers"] {
            if let text = raw as? String, !text.isEmpty {
                if let data = text.data(using: .utf8), let parsed = try? NativeJSON.parse( data) {
                    all["mcpConfiguration"] = parsed
                } else { warnings.append("The saved MCP configuration is not valid JSON.") }
            } else if !(raw is String) { all["mcpConfiguration"] = raw }
        }
        var redactor = ProfileRedactor()
        redactor.collect(all)
        let safe = redactor.redact(all) as? [String: Any] ?? [:]
        let p = safe["profile"] as? [String: Any] ?? [:]
        let provider = string(p["provider"], fallback: "claude")
        let providerTitle = LocalProvider.allCases.first(where: { $0.runtimeID == provider })?.title ?? provider
        let providerConfig = p["providerConfig"] as? [String: Any] ?? [:]
        let d = safe["permissionDefinition"] as? [String: Any] ?? [:]
        let effective = safe["effectivePermissions"] as? [String: Any] ?? [:]
        var overview: [AgentProfileField] = [
            .init("Provider", providerTitle), .init("Model", string(p["model"], fallback: "Provider default")),
            .init("Executable", string(providerConfig["command"], fallback: "Provider default"), monospaced: true),
            .init("Workspace", redactor.text(workspace), monospaced: true),
            .init("Gateway", redactor.text(gatewayURL.absoluteString), monospaced: true),
            .init("Agent ID", redactor.text(agent.id), monospaced: true)
        ]
        if let effort = p["effort"] { overview.append(.init("Reasoning effort", display(effort))) }
        var access: [AgentProfileField] = [
            .init("Permission profile", string(d["name"], fallback: redactor.text(permissionID))),
            .init("Profile ID", redactor.text(permissionID), monospaced: true)
        ]
        for (key, label) in [("basedOn", "Based on"), ("description", "Description"), ("decisionMode", "Decision mode")] {
            if let value = d[key] { access.append(.init(label, display(value))) }
        }
        for (key, label) in [("policyMode", "Runtime policy"), ("toolUse", "Tool use"), ("sandbox", "Provider sandbox")] {
            if let value = safe[key] { access.append(.init(label, display(value))) }
        }
        for (key, label) in [("allowedCwdRoots", "Allowed working directories"), ("blockedPathRoots", "Blocked paths"),
                             ("disallowedTools", "Unavailable tools"), ("shell", "Shell rules"),
                             ("mcpAllowServers", "Allowed MCP servers"), ("mcpAllowTools", "Allowed MCP tools"),
                             ("mcpDenyTools", "Blocked MCP tools")] {
            if let value = effective[key] ?? d[key] { access.append(.init(label, display(value), monospaced: true)) }
        }
        if let rules = d["mcp"] { access.append(.init("Saved MCP rules", display(rules), monospaced: true)) }
        if let paths = p["sandboxPaths"], display(paths) != "None" { access.append(.init("Additional sandbox paths", display(paths), monospaced: true)) }
        var integrations: [AgentProfileField] = []
        if !providerConfig.isEmpty { integrations.append(.init("Provider settings", display(providerConfig), monospaced: true)) }
        if !mcpPath.isEmpty { integrations.append(.init("MCP configuration file", redactor.text(mcpPath), monospaced: true)) }
        if let mcp = safe["mcpConfiguration"] { integrations.append(.init("MCP servers", display(mcp), monospaced: true)) }
        for (key, label) in [("mcpFilesystemEnabled", "Managed filesystem"), ("mcpFilesystemRoot", "Filesystem root"),
                             ("ollamaBaseUrl", "Ollama server"), ("interfaces", "Interfaces")] {
            if let value = p[key] { integrations.append(.init(label, display(value), monospaced: key != "mcpFilesystemEnabled")) }
        }
        if integrations.isEmpty { integrations.append(.init("Integrations", "No additional integrations configured")) }
        var configuration: [AgentProfileField] = [.init("Original profile", redactor.text(source.path), monospaced: true)]
        for (key, label) in [("connectionMode", "Connection mode"), ("auditLogPath", "Audit log"),
                             ("conversationSettings", "Conversation settings"), ("roomConcurrency", "Concurrency"),
                             ("allowSharedAgentCalls", "Calls to shared agents"), ("allowedSharedDeviceIds", "Allowed shared agents"),
                             ("maxConcurrentSharedCalls", "Concurrent shared calls"), ("maxHopCount", "Maximum hops")] {
            if let value = p[key] { configuration.append(.init(label, display(value), monospaced: value is [String: Any])) }
        }
        let sections = [
            AgentProfileSection(id: "overview", title: "Overview", symbol: "person.crop.rectangle", fields: overview),
            AgentProfileSection(id: "access", title: "Access & permissions", symbol: "lock.shield", fields: access),
            AgentProfileSection(id: "instructions", title: "Instructions", symbol: "text.alignleft", fields: [
                .init("System instructions", string(p["systemPrompt"], fallback: "No system instructions configured"))]),
            AgentProfileSection(id: "integrations", title: "Integrations", symbol: "point.3.connected.trianglepath.dotted", fields: integrations),
            AgentProfileSection(id: "configuration", title: "Configuration", symbol: "slider.horizontal.3", fields: configuration)
        ]
        return .init(title: string(p["name"], fallback: string(p["deviceName"], fallback: redactor.text(bound.name))),
                     subtitle: providerTitle, sourcePath: redactor.text(source.path), sections: sections,
                     warnings: warnings, redactedJSON: display(safe))
    }

    private static func string(_ value: Any?, fallback: String = "") -> String {
        guard let text = value as? String, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return fallback }
        return text
    }
    private static func display(_ value: Any) -> String {
        if let text = value as? String { return text.isEmpty ? "Not set" : text }
        if let number = value as? NSNumber {
            if CFGetTypeID(number) == CFBooleanGetTypeID() { return number.boolValue ? "Enabled" : "Disabled" }
            return number.stringValue
        }
        if let array = value as? [String] { return array.isEmpty ? "None" : array.joined(separator: "\n") }
        if let data = try? NativeJSON.data(withJSONObject: value, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]),
           let text = String(data: data, encoding: .utf8) { return text }
        return "Not set"
    }
}

public struct AgentProfileSection: Identifiable, Sendable {
    public let id: String
    public let title: String
    public let symbol: String
    public let fields: [AgentProfileField]
    public init(id: String, title: String, symbol: String, fields: [AgentProfileField]) {
        self.id = id; self.title = title; self.symbol = symbol; self.fields = fields
    }
}

public struct AgentProfileField: Identifiable, Sendable {
    public var id: String { label }
    public let label: String
    public let value: String
    public let monospaced: Bool
    public init(_ label: String, _ value: String, monospaced: Bool = false) {
        self.label = label; self.value = value; self.monospaced = monospaced
    }
}

/// Conservative display redaction also covers embedded JSON and secrets copied
/// into another field. No unredacted object is retained in the display document.
struct ProfileRedactor {
    private var secrets = Set<String>()
    private static let hidden = "[REDACTED]"
    private func sensitive(_ key: String) -> Bool {
        let key = key.lowercased().filter { $0.isLetter || $0.isNumber }
        // These are model limits, not authentication tokens. Keep the exception
        // exact so access/refresh/API credentials remain hidden at every depth.
        if ["maxtokens", "maxoutputtokens", "maxinputtokens", "maxcompletiontokens", "tokenlimit", "contextwindowtokens"].contains(key) { return false }
        return ["secret", "token", "password", "passwd", "passphrase", "apikey", "privatekey", "accesskey", "auth", "credential", "cookie"].contains(where: key.contains)
            || ["auth", "authentication", "key", "bearer"].contains(key)
    }
    private func container(_ key: String) -> Bool {
        let key = key.lowercased().filter { $0.isLetter || $0.isNumber }
        return ["env", "environment", "headers", "httpheaders", "requestheaders", "envvars", "environmentvariables"].contains(key)
    }
    private func parsed(_ text: String) -> Any? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("{") || trimmed.hasPrefix("["), let data = trimmed.data(using: .utf8) else { return nil }
        return try? NativeJSON.parse( data)
    }
    mutating func collect(_ value: Any, hide: Bool = false) {
        if let object = value as? [String: Any] {
            let hiddenObject = hide || object["__encrypted"] as? Bool == true
            let namedSecret = ["name", "key"].contains { (object[$0] as? String).map(sensitive) ?? false }
            for (key, child) in object {
                // Container values remain hidden in their own fields, but only
                // credential-named values propagate redaction to other fields.
                collect(child, hide: hiddenObject || sensitive(key) || (namedSecret && key == "value"))
            }
        } else if let values = value as? [Any] {
            var previousSecretFlag = false
            for child in values {
                collect(child, hide: hide || previousSecretFlag)
                previousSecretFlag = (child as? String).map { $0.hasPrefix("-") && sensitive($0) && !$0.contains("=") } ?? false
            }
        } else if let text = value as? String {
            if hide, !text.isEmpty { secrets.insert(text) }
            if let json = parsed(text) { collect(json, hide: hide) }
        }
    }
    func redact(_ value: Any, hide: Bool = false) -> Any {
        if let object = value as? [String: Any] {
            if hide || object["__encrypted"] as? Bool == true { return Self.hidden }
            let namedSecret = ["name", "key"].contains { (object[$0] as? String).map(sensitive) ?? false }
            var result: [String: Any] = [:]
            for (key, child) in object.sorted(by: { $0.key < $1.key }) {
                var label = text(key)
                while result[label] != nil { label += "_" }
                result[label] = redact(child, hide: sensitive(key) || container(key) || (namedSecret && key == "value"))
            }
            return result
        }
        if hide { return Self.hidden }
        if let values = value as? [Any] {
            var previousSecretFlag = false
            return values.map { child in
                let hide = previousSecretFlag
                previousSecretFlag = (child as? String).map { $0.hasPrefix("-") && sensitive($0) && !$0.contains("=") } ?? false
                return redact(child, hide: hide)
            }
        }
        if let value = value as? String {
            if let json = parsed(value), let bytes = try? NativeJSON.data(withJSONObject: redact(json), options: [.prettyPrinted, .sortedKeys, .fragmentsAllowed]),
               let safe = String(data: bytes, encoding: .utf8) { return safe }
            return text(value)
        }
        return value
    }
    func text(_ value: String) -> String {
        var result = value
        for secret in secrets.sorted(by: { $0.count > $1.count }) where !secret.isEmpty {
            if secret.count >= 4 { result = result.replacingOccurrences(of: secret, with: Self.hidden) }
            else if result == secret { result = Self.hidden }
        }
        let patterns = [
            #"(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----"#,
            #"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+"#,
            #"(?i)(?:api[_-]?key|access[_-]?token|refresh[_-]?token|token|password|passwd|secret|authorization)[\"']?\s*[=:]\s*(?:\"[^\"]*\"|'[^']*'|[^\s&,;]+)"#,
            #"(?i)--?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|token|password|passwd|client[_-]?secret|secret|authorization)\s+(?:\"[^\"]*\"|'[^']*'|[^\s&,;]+)"#,
            #"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{16,}|AKIA[A-Z0-9]{16})\b"#,
            #"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"#,
            #"(?i)(?<=://)[^/@\s]+:[^/@\s]+@"#
        ]
        for pattern in patterns { result = result.replacingOccurrences(of: pattern, with: Self.hidden, options: .regularExpression) }
        return result
    }
}
