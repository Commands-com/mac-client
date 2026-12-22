import Foundation

/// Matches existing gateway devices to their owner-maintained local profiles.
/// Discovery reads bounded configuration metadata, never credentials into the
/// menu app's agent index, and does not mutate the original profile directory.
public enum ExistingAgentProfiles {
    public static var defaultWorkspaceRoot: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".commands-com/workspace")
    }

    public static func discover(gatewayURL: URL, workspaceRoot: URL = defaultWorkspaceRoot) throws -> [LocalAgent] {
        let gateway = try normalizedGateway(gatewayURL.absoluteString)
        let root = workspaceRoot.standardizedFileURL
        let profiles = root.appendingPathComponent("profiles", isDirectory: true)
        guard FileManager.default.fileExists(atPath: profiles.path) else { return [] }
        let folders = try FileManager.default.contentsOfDirectory(at: profiles,
            includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey], options: [.skipsHiddenFiles])
        var matches: [String: LocalAgent] = [:]
        var ambiguous = Set<String>()
        for folder in folders.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
            guard validProfileID(folder.lastPathComponent),
                  let info = try? folder.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]),
                  info.isDirectory == true, info.isSymbolicLink != true else { continue }
            // A broken unrelated profile should not hide healthy devices. A
            // manual bind surfaces the precise reason a specific profile fails.
            guard let candidate = try? load(path: folder.appendingPathComponent("profile.json"),
                                           fallbackGateway: { try defaultGateway(workspaceRoot: root) }), candidate.gateway == gateway else { continue }
            if ambiguous.contains(candidate.agent.id) { continue }
            if matches.removeValue(forKey: candidate.agent.id) != nil {
                ambiguous.insert(candidate.agent.id); continue
            }
            matches[candidate.agent.id] = candidate.agent
        }
        return matches.values.sorted {
            let comparison = $0.name.localizedStandardCompare($1.name)
            return comparison == .orderedSame ? $0.id < $1.id : comparison == .orderedAscending
        }
    }

    public static func bind(path: String, deviceID: String, gatewayURL: URL, workspaceRoot: URL? = nil) throws -> LocalAgent {
        guard CommandsRuntimeHost.safeID(deviceID) else { throw CommandsError("This gateway agent has an invalid device ID.") }
        let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath).standardizedFileURL
        let root = workspaceRoot ?? url.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let candidate = try load(path: url, fallbackGateway: { try defaultGateway(workspaceRoot: root) })
        guard candidate.agent.id == deviceID else {
            throw CommandsError("This profile belongs to a different agent. Choose the profile with device ID '\(deviceID)'.")
        }
        guard candidate.gateway == (try normalizedGateway(gatewayURL.absoluteString)) else {
            throw CommandsError("This profile is registered with a different gateway. Connect to its gateway before starting it.")
        }
        return candidate.agent
    }

    /// Locate the original audit trail without opening credential stores or
    /// modifying any files. Used before the first native host session exists.
    public static func auditLogURL(agent: LocalAgent) throws -> URL {
        guard agent.usesExistingIdentity, !agent.sourceProfilePath.isEmpty else {
            throw CommandsError("This agent does not reference an existing Commands profile.")
        }
        let source = URL(fileURLWithPath: (agent.sourceProfilePath as NSString).expandingTildeInPath).standardizedFileURL
        let profile = try NativeFileIO.readObject(source, maxBytes: 1_048_576)
        if let raw = nonempty(profile["auditLogPath"]) {
            let expanded = (raw as NSString).expandingTildeInPath
            guard expanded.hasPrefix("/") else { throw CommandsError("The original agent's audit log path must be absolute.") }
            return URL(fileURLWithPath: expanded).standardizedFileURL
        }
        let directory = source.deletingLastPathComponent()
        let standard = directory.appendingPathComponent("audit.log")
        let legacy = directory.appendingPathComponent(".commands-com/audit.log")
        if !FileManager.default.fileExists(atPath: standard.path), FileManager.default.fileExists(atPath: legacy.path) {
            return legacy
        }
        return standard
    }

    private static func load(path: URL, fallbackGateway: () throws -> String) throws -> (agent: LocalAgent, gateway: String) {
        guard path.lastPathComponent == "profile.json" else { throw CommandsError("Choose the existing agent's profile.json file.") }
        let profile = try NativeFileIO.readObject(path, maxBytes: 1_048_576)
        let profileDirectory = path.deletingLastPathComponent()
        if let id = nonempty(profile["id"]), id != profileDirectory.lastPathComponent {
            throw CommandsError("The profile ID does not match its directory.")
        }
        guard profile["connectionMode"] as? String != "local-only" else {
            throw CommandsError("This profile is configured for local-only use and cannot host this gateway agent.")
        }
        let configPath = profileDirectory.appendingPathComponent(".commands-com/config.json")
        let config = FileManager.default.fileExists(atPath: configPath.path)
            ? try NativeFileIO.readObject(configPath, maxBytes: 1_048_576) : [:]
        let profileDevice = nonempty(profile["deviceId"])
        let registeredDevice = nonempty(config["deviceId"])
        if let profileDevice, let registeredDevice, profileDevice != registeredDevice {
            throw CommandsError("The profile and its registered configuration have different device IDs. Resolve that mismatch before starting this agent.")
        }
        guard let device = registeredDevice ?? profileDevice, CommandsRuntimeHost.safeID(device) else {
            throw CommandsError("The profile does not contain a valid registered device ID.")
        }
        let profileGateway = try nonempty(profile["gatewayUrl"]).map(normalizedGateway)
        let registeredGateway = try nonempty(config["gatewayUrl"]).map(normalizedGateway)
        if let profileGateway, let registeredGateway, profileGateway != registeredGateway {
            throw CommandsError("The profile and its registered configuration use different gateways. Resolve that mismatch before starting this agent.")
        }
        // Desktop defaults have no authority over an explicitly bound profile.
        // Read them only when both saved gateway fields are absent.
        let gateway = try registeredGateway ?? profileGateway ?? fallbackGateway()
        let providerID = nonempty(profile["provider"]) ?? "claude"
        // Unsupported providers remain visible and produce an explicit runtime
        // error when NativeAgentProfile reloads the authoritative source. The
        // enum fallback is never an instruction to execute a different provider.
        let provider = LocalProvider.allCases.first { $0.runtimeID == providerID } ?? .claude
        let permission = nonempty(profile["permissionProfileId"]) ?? nonempty(profile["permissions"]) ?? "read-only"
        let name = nonempty(profile["name"]) ?? nonempty(profile["deviceName"]) ?? profileDirectory.lastPathComponent
        return (LocalAgent(id: device, name: name, provider: provider,
            model: profile["model"] as? String ?? "", workingDirectory: profile["workspace"] as? String ?? "",
            sourceProfilePath: path.path, usesExistingIdentity: true, sourceProviderID: providerID,
            permissionProfileID: permission), gateway)
    }

    private static func defaultGateway(workspaceRoot: URL) throws -> String {
        let settings = workspaceRoot.appendingPathComponent("desktop-settings.json")
        guard FileManager.default.fileExists(atPath: settings.path) else { return "https://api.commands.com" }
        let object = try NativeFileIO.readObject(settings, maxBytes: 1_048_576)
        return try normalizedGateway(nonempty(object["defaultGatewayUrl"]) ?? "https://api.commands.com")
    }

    private static func normalizedGateway(_ value: String) throws -> String {
        guard var url = URLComponents(string: value.trimmingCharacters(in: .whitespacesAndNewlines)),
              let host = url.host?.lowercased(), !host.isEmpty,
              let scheme = url.scheme?.lowercased(), url.user == nil, url.password == nil,
              url.query == nil, url.fragment == nil,
              scheme == "https" || (scheme == "http" && ["localhost", "127.0.0.1", "::1", "[::1]"].contains(host)) else {
            throw CommandsError("The existing agent profile contains an invalid gateway URL.")
        }
        url.scheme = scheme; url.host = host
        if (scheme == "https" && url.port == 443) || (scheme == "http" && url.port == 80) { url.port = nil }
        while url.path.hasSuffix("/") { url.path.removeLast() }
        guard let normalized = url.string else { throw CommandsError("The existing agent profile contains an invalid gateway URL.") }
        return normalized
    }

    private static func nonempty(_ value: Any?) -> String? {
        guard let value = value as? String else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private static func validProfileID(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= 128 && value.unicodeScalars.allSatisfy {
            CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "_-")).contains($0)
        }
    }
}
