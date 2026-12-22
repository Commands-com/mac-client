import Darwin
import Foundation

public struct AgentPermissionRules: Equatable, Sendable {
    public var basedOn: String
    public var allowedCwdRoots: [String]
    public var blockedPathRoots: [String]
    public var shellAllowPrefixes: [[String]]
    public var shellDenyPrefixes: [[String]]
    public var mcpAllowServers: [String]
    public var mcpAllowTools: [String]
    public var mcpDenyTools: [String]
    public var shellAllowPrefixesEnabled: Bool
    public var mcpAllowServersEnabled: Bool
    public init(basedOn: String = "read-only", allowedCwdRoots: [String] = [], blockedPathRoots: [String] = [],
                shellAllowPrefixes: [[String]] = [], shellDenyPrefixes: [[String]] = [],
                mcpAllowServers: [String] = [], mcpAllowTools: [String] = [], mcpDenyTools: [String] = [],
                shellAllowPrefixesEnabled: Bool = false, mcpAllowServersEnabled: Bool = false) {
        self.basedOn = basedOn; self.allowedCwdRoots = allowedCwdRoots; self.blockedPathRoots = blockedPathRoots
        self.shellAllowPrefixes = shellAllowPrefixes; self.shellDenyPrefixes = shellDenyPrefixes
        self.mcpAllowServers = mcpAllowServers; self.mcpAllowTools = mcpAllowTools; self.mcpDenyTools = mcpDenyTools
        self.shellAllowPrefixesEnabled = shellAllowPrefixesEnabled; self.mcpAllowServersEnabled = mcpAllowServersEnabled
    }
}

public struct AgentPermissionOption: Identifiable, Sendable {
    public let id: String
    public let name: String
    public let builtIn: Bool
    public let rules: AgentPermissionRules?
    public init(id: String, name: String, builtIn: Bool = false, rules: AgentPermissionRules? = nil) {
        self.id = id; self.name = name; self.builtIn = builtIn; self.rules = rules
    }
}

public struct AgentProfileDraft: Equatable, Sendable {
    public var name: String
    public var providerID: String
    public var model: String
    public var workingDirectory: String
    public var executable: String
    public var systemPrompt: String
    public var effort: String
    public var ollamaBaseURL: String
    public var mcpConfigPath: String
    public var sandboxPaths: [String]
    public var permissionProfileID: String
    public var permissionRules: AgentPermissionRules?
    public init(name: String = "", providerID: String = "claude", model: String = "", workingDirectory: String = "",
                executable: String = "", systemPrompt: String = "", effort: String = "", ollamaBaseURL: String = "",
                mcpConfigPath: String = "", sandboxPaths: [String] = [], permissionProfileID: String = "read-only",
                permissionRules: AgentPermissionRules? = nil) {
        self.name = name; self.providerID = providerID; self.model = model; self.workingDirectory = workingDirectory
        self.executable = executable; self.systemPrompt = systemPrompt; self.effort = effort; self.ollamaBaseURL = ollamaBaseURL
        self.mcpConfigPath = mcpConfigPath; self.sandboxPaths = sandboxPaths
        self.permissionProfileID = permissionProfileID; self.permissionRules = permissionRules
    }
}

public struct AgentProfileEditSession: Sendable {
    public let agent: LocalAgent
    public let gatewayURL: URL
    public let draft: AgentProfileDraft
    public let permissionOptions: [AgentPermissionOption]
    public let sourcePath: String
    public let warnings: [String]
    public let lockedFields: Set<String>
    fileprivate let snapshotID: UUID
    fileprivate init(agent: LocalAgent, gatewayURL: URL, draft: AgentProfileDraft, permissionOptions: [AgentPermissionOption],
                     sourcePath: String, warnings: [String], lockedFields: Set<String>, snapshotID: UUID) {
        self.agent = agent; self.gatewayURL = gatewayURL; self.draft = draft; self.permissionOptions = permissionOptions
        self.sourcePath = sourcePath; self.warnings = warnings; self.lockedFields = lockedFields; self.snapshotID = snapshotID
    }
    /// For UI previews only. No backing snapshot exists, so this session cannot save.
    public init(previewAgent: LocalAgent, gatewayURL: URL, draft: AgentProfileDraft, permissionOptions: [AgentPermissionOption],
                sourcePath: String = "", warnings: [String] = [], lockedFields: Set<String> = []) {
        self.init(agent: previewAgent, gatewayURL: gatewayURL, draft: draft, permissionOptions: permissionOptions,
                  sourcePath: sourcePath, warnings: warnings, lockedFields: lockedFields, snapshotID: UUID())
    }
}

public struct AgentProfileSaveResult: Sendable {
    public let agent: LocalAgent
    public let warnings: [String]
    public let canRestart: Bool
    public init(agent: LocalAgent, warnings: [String] = [], canRestart: Bool = true) {
        self.agent = agent; self.warnings = warnings; self.canRestart = canRestart
    }
}

/// Edits original configuration without importing/decrypting credentials or
/// creating a different gateway identity. Private snapshots never enter UI state.
public enum AgentProfileEditor {
    private static let storage = ProfileEditStorage()
    public static func load(agent: LocalAgent, gatewayURL: URL) async throws -> AgentProfileEditSession {
        try await storage.load(agent: agent, gatewayURL: gatewayURL)
    }
    public static func validate(session: AgentProfileEditSession, draft: AgentProfileDraft) async throws {
        try await storage.validate(session: session, draft: draft)
    }
    public static func validateNativeConfiguration(session: AgentProfileEditSession, draft: AgentProfileDraft) async throws {
        try await storage.validateNativeConfiguration(session: session, draft: draft)
    }
    public static func save(session: AgentProfileEditSession, draft: AgentProfileDraft) async throws -> AgentProfileSaveResult {
        try await storage.save(session: session, draft: draft)
    }
    public static func discard(session: AgentProfileEditSession) async { await storage.discard(session: session) }
    public static func changedFieldNames(session: AgentProfileEditSession, draft: AgentProfileDraft) -> [String] {
        changedFields(from: session.draft, to: draft)
    }
    fileprivate static func changedFields(from old: AgentProfileDraft, to new: AgentProfileDraft) -> [String] {
        var result: [String] = []
        for (name, lhs, rhs) in [("name", old.name, new.name), ("providerID", old.providerID, new.providerID),
            ("model", old.model, new.model), ("workingDirectory", old.workingDirectory, new.workingDirectory),
            ("executable", old.executable, new.executable), ("systemPrompt", old.systemPrompt, new.systemPrompt),
            ("effort", old.effort, new.effort), ("ollamaBaseURL", old.ollamaBaseURL, new.ollamaBaseURL),
            ("mcpConfigPath", old.mcpConfigPath, new.mcpConfigPath), ("permissionProfileID", old.permissionProfileID, new.permissionProfileID)] {
            if lhs != rhs { result.append(name) }
        }
        if old.sandboxPaths != new.sandboxPaths { result.append("sandboxPaths") }
        if old.permissionRules != new.permissionRules { result.append("permissionRules") }
        return result
    }
}

private actor ProfileEditStorage {
    private struct Permission {
        let option: AgentPermissionOption
        let definition: [String: Any]
        let url: URL?
        let snapshot: EditFileSnapshot?
    }
    private struct Record {
        let session: AgentProfileEditSession
        let profile: EditFileSnapshot
        let config: EditFileSnapshot?
        let original: [String: Any]
        let permissions: [String: Permission]
        let created: Date
    }
    private var records: [UUID: Record] = [:]

    func load(agent: LocalAgent, gatewayURL: URL) throws -> AgentProfileEditSession {
        guard agent.usesExistingIdentity, !agent.sourceProfilePath.isEmpty else { throw CommandsError("Choose an original Commands agent profile to edit.") }
        let bound = try ExistingAgentProfiles.bind(path: agent.sourceProfilePath, deviceID: agent.id, gatewayURL: gatewayURL)
        let url = URL(fileURLWithPath: bound.sourceProfilePath).standardizedFileURL
        let profile = try EditFileSnapshot.read(url, limit: 1_048_576)
        let original = try profile.object()
        let configURL = url.deletingLastPathComponent().appendingPathComponent(".commands-com/config.json")
        let config = try EditFileSnapshot.optional(configURL, limit: 1_048_576)
        let root = url.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let directory = root.appendingPathComponent("permission-profiles")
        var permissions: [String: Permission] = [:]
        var definitions: [(String, [String: Any], URL?, EditFileSnapshot?)] = ["read-only", "dev-safe", "full"].map {
            ($0, NativePermissionPolicy.builtInDefinition(id: $0)!, nil, nil)
        }
        var warnings: [String] = []
        if FileManager.default.fileExists(atPath: directory.path) {
            let info = try directory.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey])
            guard info.isSymbolicLink != true, info.isDirectory == true else { throw CommandsError("The permission profile directory is not safe to edit.") }
            let selectedID = text(original["permissionProfileId"], fallback: text(original["permissions"], fallback: "read-only"))
            let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
                .filter { $0.pathExtension == "json" && $0.lastPathComponent != "index.json" }.sorted { $0.path < $1.path }
            // Keep the current profile editable after many isolated rule edits.
            // Bound the picker rather than refusing the entire editor.
            let selectedFile = files.first { $0.deletingPathExtension().lastPathComponent == selectedID }
            var loadedFiles = selectedFile.map { [$0] } ?? []
            loadedFiles += files.filter { $0 != selectedFile }.prefix(512 - loadedFiles.count)
            if files.count > loadedFiles.count { warnings.append("Showing up to 512 permission profiles, including the selected profile when available. Older unused copies remain on disk.") }
            var total = 0
            for file in loadedFiles {
                let id = file.deletingPathExtension().lastPathComponent
                guard validPermissionID(id), NativePermissionPolicy.builtInDefinition(id: id) == nil else { continue }
                guard let snapshot = try? EditFileSnapshot.read(file, limit: 4_194_304),
                      let definition = try? snapshot.object(), definition["id"] as? String == id else {
                    warnings.append("An unreadable permission profile was omitted."); continue
                }
                total += snapshot.data.count
                guard total <= 16_777_216 else { throw CommandsError("Permission profile definitions exceed the editor's size limit.") }
                definitions.append((id, definition, file, snapshot))
            }
        }
        var redactor = ProfileRedactor()
        redactor.collect(["profile": original, "configuration": try config?.object() ?? [:], "permissions": definitions.map { $0.1 }])
        for (id, definition, file, snapshot) in definitions {
            let rawRules = rules(definition)
            let safe = redactor.redact(definition) as? [String: Any] ?? [:]
            let safeRules = rules(safe)
            let editable = rawRules == safeRules && validDefinitionShape(definition)
            let option = AgentPermissionOption(id: id, name: redactor.text(text(definition["name"], fallback: id)),
                builtIn: file == nil, rules: editable ? safeRules : nil)
            permissions[id] = Permission(option: option, definition: definition, url: file, snapshot: snapshot)
        }
        let permissionID = text(original["permissionProfileId"], fallback: text(original["permissions"], fallback: "read-only"))
        if permissions[permissionID] == nil { warnings.append("The selected permission definition is unavailable. Select a valid profile before changing permissions.") }
        else if permissions[permissionID]?.option.rules == nil { warnings.append("The selected permission rules contain hidden or unsupported values and cannot be customized here.") }
        let providerConfig = original["providerConfig"] as? [String: Any] ?? [:]
        var locked = Set<String>()
        func field(_ key: String, _ raw: Any?, fallback: String = "") -> String {
            if let raw, !(raw is String) { locked.insert(key); return "[REDACTED]" }
            let raw = text(raw, fallback: fallback), safe = redactor.text(raw)
            if raw != safe { locked.insert(key) }
            return safe
        }
        let rawPaths = original["sandboxPaths"] as? [String] ?? []
        let paths = rawPaths.map(redactor.text)
        if paths != rawPaths || (original["sandboxPaths"] != nil && !(original["sandboxPaths"] is [String])) { locked.insert("sandboxPaths") }
        let draft = AgentProfileDraft(name: field("name", original["name"], fallback: bound.name),
            providerID: field("providerID", original["provider"], fallback: "claude"), model: field("model", original["model"]),
            workingDirectory: field("workingDirectory", original["workspace"]), executable: field("executable", providerConfig["command"]),
            systemPrompt: field("systemPrompt", original["systemPrompt"]), effort: field("effort", original["effort"]),
            ollamaBaseURL: field("ollamaBaseURL", providerConfig["baseUrl"] ?? original["ollamaBaseUrl"]),
            mcpConfigPath: field("mcpConfigPath", original["mcpConfigPath"]), sandboxPaths: paths,
            permissionProfileID: permissionID, permissionRules: permissions[permissionID]?.option.rules)
        if original["providerConfig"] != nil && !(original["providerConfig"] is [String: Any]) {
            locked.formUnion(["executable", "ollamaBaseURL"])
        }
        let options = permissions.values.map(\.option).sorted {
            $0.builtIn != $1.builtIn ? $0.builtIn : $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }
        var displayAgent = bound
        displayAgent.name = draft.name; displayAgent.model = draft.model; displayAgent.workingDirectory = draft.workingDirectory
        displayAgent.sourceProviderID = draft.providerID
        let session = AgentProfileEditSession(agent: displayAgent, gatewayURL: gatewayURL, draft: draft, permissionOptions: options,
            sourcePath: url.path, warnings: Array(Set(warnings)).sorted(), lockedFields: locked, snapshotID: UUID())
        let record = Record(session: session, profile: profile, config: config, original: original, permissions: permissions, created: Date())
        try checkSnapshot(record)
        records = records.filter { Date().timeIntervalSince($0.value.created) < 3_600 }
        if records.count >= 32, let oldest = records.min(by: { $0.value.created < $1.value.created }) { records.removeValue(forKey: oldest.key) }
        records[session.snapshotID] = record
        return session
    }

    func validate(session: AgentProfileEditSession, draft: AgentProfileDraft) throws {
        _ = try prepare(session: session, draft: draft)
    }
    func validateNativeConfiguration(session: AgentProfileEditSession, draft: AgentProfileDraft) throws {
        let (record, proposed, copy) = try prepare(session: session, draft: draft)
        var candidate = proposed
        // A customized definition is validated by prepare; until publication,
        // resolve the selected definition with the same provider and workspace.
        if copy != nil {
            candidate["permissionProfileId"] = draft.permissionProfileID
            candidate["permissions"] = draft.permissionProfileID
        }
        let unused = FileManager.default.temporaryDirectory.appendingPathComponent("commands-profile-preflight-" + UUID().uuidString)
        _ = try NativeAgentProfile.load(agent: record.session.agent, profileRoot: unused,
            persistPolicy: false, sourceOverride: candidate)
    }
    func discard(session: AgentProfileEditSession) { records.removeValue(forKey: session.snapshotID) }

    func save(session: AgentProfileEditSession, draft: AgentProfileDraft) throws -> AgentProfileSaveResult {
        let (record, object, permissionCopy) = try prepare(session: session, draft: draft)
        if draft == record.session.draft { return .init(agent: try bind(record)) }
        let source = URL(fileURLWithPath: record.session.sourcePath)
        // Commit a new definition first. A later profile conflict can leave an
        // unused copy, but can never leave a profile pointing to a missing file.
        if let permissionCopy {
            let directory = source.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("permission-profiles")
            try EditFileSnapshot.createDirectory(directory)
            let warnings = try EditFileSnapshot.atomicWrite(try encoded(permissionCopy), to: directory.appendingPathComponent((permissionCopy["id"] as! String) + ".json"), expected: nil)
            guard warnings.isEmpty else { throw CommandsError("The new permission copy could not be fully flushed. The agent profile was not changed.") }
        }
        try checkSnapshot(record)
        var warnings = try EditFileSnapshot.atomicWrite(try encoded(object), to: source, expected: record.profile) {
            try self.checkSnapshot(record)
            if let selected = record.permissions[draft.permissionProfileID] { try self.verifyPermission(selected) }
        }
        var canRestart = warnings.isEmpty
        records.removeValue(forKey: session.snapshotID)
        var saved = record.session.agent
        saved.name = text(object["name"], fallback: saved.name)
        saved.sourceProviderID = text(object["provider"], fallback: "claude")
        saved.provider = LocalProvider.allCases.first { $0.runtimeID == saved.sourceProviderID } ?? saved.provider
        saved.model = text(object["model"]); saved.workingDirectory = text(object["workspace"])
        saved.permissionProfileID = text(object["permissionProfileId"], fallback: text(object["permissions"], fallback: "read-only"))
        do { saved = try bind(record) }
        catch { canRestart = false; warnings.append("The profile was saved, but its registration changed before it could be rechecked. Reload it before starting.") }
        do { warnings.append(contentsOf: try updateIndex(profileURL: source, name: text(object["name"], fallback: saved.name),
            profileID: text(object["id"], fallback: source.deletingLastPathComponent().lastPathComponent), updatedAt: object["updatedAt"] as? Int ?? 0)) }
        catch { warnings.append("The profile was saved, but the original desktop profile list could not be updated. Its displayed name or update time may be stale.") }
        return .init(agent: saved, warnings: warnings, canRestart: canRestart)
    }

    private func updateIndex(profileURL: URL, name: String, profileID: String, updatedAt: Int) throws -> [String] {
        let url = profileURL.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("profiles.json")
        guard let snapshot = try EditFileSnapshot.optional(url, limit: 1_048_576) else { return [] }
        var object = try snapshot.object()
        guard var entries = object["profiles"] as? [[String: Any]],
              entries.filter({ $0["id"] as? String == profileID }).count == 1,
              let index = entries.firstIndex(where: { $0["id"] as? String == profileID }) else {
            throw CommandsError("The original profile list does not contain exactly one matching profile.")
        }
        entries[index]["name"] = name
        entries[index]["updatedAt"] = updatedAt
        object["profiles"] = entries
        let warnings = try EditFileSnapshot.atomicWrite(try encoded(object), to: url, expected: snapshot)
        return warnings.isEmpty ? [] : ["The profile was saved, but the original desktop profile list could not be fully flushed."]
    }

    private func prepare(session: AgentProfileEditSession, draft: AgentProfileDraft) throws -> (Record, [String: Any], [String: Any]?) {
        guard let record = records[session.snapshotID] else { throw CommandsError("This edit session has expired. Reopen the profile and try again.") }
        try checkSnapshot(record)
        let baseline = record.session.draft
        let changed = Set(AgentProfileEditor.changedFields(from: baseline, to: draft))
        guard changed.isDisjoint(with: record.session.lockedFields) else { throw CommandsError("A protected field cannot be changed in this editor.") }
        var result = record.original
        func set(_ key: String, _ property: String, _ value: String, max: Int = 4096, allowLines: Bool = false) throws {
            guard changed.contains(property) else { return }
            try validText(value, label: property, maximum: max, allowLines: allowLines)
            result[key] = value
        }
        if changed.contains("name"), draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { throw CommandsError("Enter an agent name.") }
        if changed.contains("providerID"), !LocalProvider.allCases.contains(where: { $0.runtimeID == draft.providerID }) { throw CommandsError("Choose a supported provider.") }
        let provider = LocalProvider.allCases.first { $0.runtimeID == draft.providerID }
        // Preserve unsupported settings already stored by another client, but
        // do not let this editor save new values that its adapter cannot use.
        if changed.contains("effort"), !draft.effort.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           provider?.supportsReasoningEffort != true {
            throw CommandsError("This provider does not support reasoning effort settings in the native app.")
        }
        if changed.contains("mcpConfigPath"), !draft.mcpConfigPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           provider?.supportsProfileMCP != true {
            throw CommandsError("This provider does not support profile MCP server configuration.")
        }
        try set("name", "name", draft.name, max: 200)
        try set("provider", "providerID", draft.providerID, max: 32)
        try set("model", "model", draft.model, max: 200)
        try set("workspace", "workingDirectory", draft.workingDirectory)
        try set("systemPrompt", "systemPrompt", draft.systemPrompt, max: 50_000, allowLines: true)
        try set("effort", "effort", draft.effort, max: 32)
        try set("mcpConfigPath", "mcpConfigPath", draft.mcpConfigPath)
        if changed.contains("workingDirectory"), !draft.workingDirectory.isEmpty {
            try validDirectory(draft.workingDirectory, label: "workspace", requireExisting: true)
        }
        if changed.contains("mcpConfigPath"), !draft.mcpConfigPath.isEmpty {
            try validAbsolutePath(draft.mcpConfigPath, label: "MCP configuration")
            let mcp = try NativeFileIO.readJSON(URL(fileURLWithPath: (draft.mcpConfigPath as NSString).expandingTildeInPath), maxBytes: 4_194_304)
            _ = try NativeAgentProfile.parseMCP(mcp)
        }
        var config = result["providerConfig"] as? [String: Any] ?? [:]
        if changed.contains("executable") {
            try validText(draft.executable, label: "executable", maximum: 4096)
            if draft.executable.isEmpty { config.removeValue(forKey: "command") } else { config["command"] = draft.executable }
        }
        if changed.contains("ollamaBaseURL") || (changed.contains("providerID") && draft.providerID == LocalProvider.ollama.runtimeID) {
            try validText(draft.ollamaBaseURL, label: "Ollama server", maximum: 4096)
            if !draft.ollamaBaseURL.isEmpty {
                _ = try NativeProviderRunner.ollamaEndpoint(baseURL: draft.ollamaBaseURL)
            }
        }
        if changed.contains("ollamaBaseURL") {
            // An existing provider baseUrl overrides the legacy profile field.
            if config["baseUrl"] != nil {
                if draft.ollamaBaseURL.isEmpty { config.removeValue(forKey: "baseUrl") } else { config["baseUrl"] = draft.ollamaBaseURL }
            }
            result["ollamaBaseUrl"] = draft.ollamaBaseURL
        }
        if changed.contains("executable") || changed.contains("ollamaBaseURL") { result["providerConfig"] = config }
        if changed.contains("sandboxPaths") {
            guard draft.sandboxPaths.count <= 256 else { throw CommandsError("Use at most 256 additional sandbox paths.") }
            for path in draft.sandboxPaths { try validDirectory(path, label: "sandbox path", requireExisting: false) }
            result["sandboxPaths"] = draft.sandboxPaths
        }
        var copy: [String: Any]?
        if changed.contains("permissionProfileID") || changed.contains("permissionRules") {
            guard let selected = record.permissions[draft.permissionProfileID] else { throw CommandsError("Choose an available permission profile.") }
            try verifyPermission(selected)
            if draft.permissionRules != selected.option.rules {
                guard let proposed = draft.permissionRules, let originalRules = selected.option.rules else { throw CommandsError("This permission profile cannot be customized here.") }
                var definition = merge(proposed, baseline: originalRules, into: selected.definition)
                let id = "agent-" + UUID().uuidString.lowercased()
                definition["id"] = id
                var shortName = ""
                for character in draft.name {
                    guard shortName.utf16.count + String(character).utf16.count <= 193 else { break }
                    shortName.append(character)
                }
                definition["name"] = record.session.lockedFields.contains("name") ? "Agent custom access" : shortName + " access"
                definition["builtIn"] = false; definition["createdBy"] = "user"
                definition["createdAt"] = Int(Date().timeIntervalSince1970 * 1000)
                definition["updatedAt"] = definition["createdAt"]
                try validateDefinition(definition, providerID: draft.providerID, workspace: draft.workingDirectory)
                copy = definition; result["permissionProfileId"] = id
                result["permissions"] = proposed.basedOn
            } else {
                guard draft.permissionRules != nil else { throw CommandsError("Choose a permission profile with valid rules.") }
                try validateDefinition(selected.definition, providerID: draft.providerID, workspace: draft.workingDirectory)
                if selected.option.builtIn {
                    result.removeValue(forKey: "permissionProfileId")
                    result["permissions"] = selected.option.id
                } else {
                    result["permissionProfileId"] = selected.option.id
                    result["permissions"] = selected.definition["basedOn"]
                }
            }
        } else if let selected = record.permissions[baseline.permissionProfileID] {
            try verifyPermission(selected)
            if changed.contains("providerID") || changed.contains("workingDirectory") {
                try validateDefinition(selected.definition, providerID: draft.providerID, workspace: draft.workingDirectory)
            }
        }
        if !changed.isEmpty { result["updatedAt"] = Int(Date().timeIntervalSince1970 * 1000) }
        _ = try encoded(result)
        return (record, result, copy)
    }

    private func bind(_ record: Record) throws -> LocalAgent {
        try ExistingAgentProfiles.bind(path: record.session.sourcePath, deviceID: record.session.agent.id, gatewayURL: record.session.gatewayURL)
    }
    private func checkSnapshot(_ record: Record) throws {
        _ = try bind(record)
        let source = URL(fileURLWithPath: record.session.sourcePath)
        guard try EditFileSnapshot.read(source, limit: 1_048_576) == record.profile,
              try EditFileSnapshot.optional(source.deletingLastPathComponent().appendingPathComponent(".commands-com/config.json"), limit: 1_048_576) == record.config else {
            throw CommandsError("The profile or registration changed outside this editor. Reload it before saving.")
        }
    }
    private func verifyPermission(_ permission: Permission) throws {
        if let url = permission.url, let snapshot = permission.snapshot,
           try EditFileSnapshot.read(url, limit: 4_194_304) != snapshot { throw CommandsError("The permission profile changed outside this editor. Reload it before saving.") }
    }
    private func encoded(_ object: [String: Any]) throws -> Data {
        var data = try NativeJSON.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        data.append(10)
        guard data.count <= 1_048_576 else { throw CommandsError("The edited configuration exceeds 1 MiB.") }
        return data
    }
    private func rules(_ definition: [String: Any]) -> AgentPermissionRules {
        let shell = definition["shell"] as? [String: Any] ?? [:], mcp = definition["mcp"] as? [String: Any] ?? [:]
        return .init(basedOn: text(definition["basedOn"], fallback: "read-only"),
            allowedCwdRoots: definition["allowedCwdRoots"] as? [String] ?? [], blockedPathRoots: definition["blockedPathRoots"] as? [String] ?? [],
            shellAllowPrefixes: shell["allowPrefixes"] as? [[String]] ?? [], shellDenyPrefixes: shell["denyPrefixes"] as? [[String]] ?? [],
            mcpAllowServers: mcp["allowServers"] as? [String] ?? [], mcpAllowTools: mcp["allowTools"] as? [String] ?? [], mcpDenyTools: mcp["denyTools"] as? [String] ?? [],
            shellAllowPrefixesEnabled: shell["allowPrefixes"] != nil, mcpAllowServersEnabled: mcp["allowServers"] != nil)
    }
    private func merge(_ rules: AgentPermissionRules, baseline old: AgentPermissionRules, into original: [String: Any]) -> [String: Any] {
        var result = original
        if rules.basedOn != old.basedOn { result["basedOn"] = rules.basedOn }
        if rules.allowedCwdRoots != old.allowedCwdRoots { result["allowedCwdRoots"] = rules.allowedCwdRoots }
        if rules.blockedPathRoots != old.blockedPathRoots { result["blockedPathRoots"] = rules.blockedPathRoots }
        var shell = result["shell"] as? [String: Any] ?? [:]
        if rules.shellAllowPrefixesEnabled != old.shellAllowPrefixesEnabled || rules.shellAllowPrefixes != old.shellAllowPrefixes {
            if rules.shellAllowPrefixesEnabled { shell["allowPrefixes"] = rules.shellAllowPrefixes } else { shell.removeValue(forKey: "allowPrefixes") }
        }
        if rules.shellDenyPrefixes != old.shellDenyPrefixes { shell["denyPrefixes"] = rules.shellDenyPrefixes }
        if !shell.isEmpty || result["shell"] != nil { result["shell"] = shell }
        var mcp = result["mcp"] as? [String: Any] ?? [:]
        if rules.mcpAllowServersEnabled != old.mcpAllowServersEnabled || rules.mcpAllowServers != old.mcpAllowServers {
            if rules.mcpAllowServersEnabled { mcp["allowServers"] = rules.mcpAllowServers } else { mcp.removeValue(forKey: "allowServers") }
        }
        if rules.mcpAllowTools != old.mcpAllowTools { mcp["allowTools"] = rules.mcpAllowTools }
        if rules.mcpDenyTools != old.mcpDenyTools { mcp["denyTools"] = rules.mcpDenyTools }
        if !mcp.isEmpty || result["mcp"] != nil { result["mcp"] = mcp }
        return result
    }
    private func validDefinitionShape(_ definition: [String: Any]) -> Bool {
        guard ["read-only", "dev-safe", "full"].contains(text(definition["basedOn"])), definition["decisionMode"] as? String == "block" else { return false }
        for key in ["allowedCwdRoots", "blockedPathRoots"] where definition[key] != nil && !(definition[key] is [String]) { return false }
        if let shell = definition["shell"] {
            guard let shell = shell as? [String: Any] else { return false }
            for key in ["allowPrefixes", "denyPrefixes"] where shell[key] != nil && !(shell[key] is [[String]]) { return false }
        }
        if let mcp = definition["mcp"] {
            guard let mcp = mcp as? [String: Any] else { return false }
            for key in ["allowServers", "allowTools", "denyTools"] where mcp[key] != nil && !(mcp[key] is [String]) { return false }
        }
        return true
    }
    private func validateDefinition(_ definition: [String: Any], providerID: String, workspace: String) throws {
        guard validDefinitionShape(definition) else { throw CommandsError("Permission rules require a supported base and block decision mode.") }
        let rules = rules(definition)
        for path in rules.allowedCwdRoots + rules.blockedPathRoots { try validAbsolutePath(path, label: "permission path") }
        guard rules.allowedCwdRoots.count + rules.blockedPathRoots.count <= 512 else { throw CommandsError("Use at most 512 permission paths.") }
        for prefixes in [rules.shellAllowPrefixes, rules.shellDenyPrefixes] {
            guard prefixes.count <= 256 else { throw CommandsError("Use at most 256 shell rules.") }
            for prefix in prefixes {
                guard !prefix.isEmpty, prefix.count <= 64 else { throw CommandsError("Each shell rule must contain 1–64 argument tokens.") }
                for token in prefix {
                    guard !token.isEmpty else { throw CommandsError("Shell rules cannot contain empty argument tokens.") }
                    try validText(token, label: "shell argument", maximum: 4096)
                }
            }
        }
        for values in [rules.mcpAllowServers, rules.mcpAllowTools, rules.mcpDenyTools] {
            guard values.count <= 512 else { throw CommandsError("Use at most 512 MCP rules.") }
            for value in values {
                guard !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw CommandsError("MCP rules cannot be empty.") }
                try validText(value, label: "MCP rule", maximum: 512)
            }
        }
        let provider = LocalProvider.allCases.first { $0.runtimeID == providerID } ?? .claude
        _ = try NativePermissionPolicy(definition: definition, workspace: workspace.isEmpty ? FileManager.default.homeDirectoryForCurrentUser.path : workspace,
                                       provider: provider)
    }
    private func validText(_ value: String, label: String, maximum: Int, allowLines: Bool = false) throws {
        guard value.utf16.count <= maximum, !value.contains("\0"), !value.contains("[REDACTED]"),
              allowLines || (!value.contains("\n") && !value.contains("\r")) else { throw CommandsError("The \(label) value is invalid or too long. Hidden values cannot be saved.") }
    }
    private func validAbsolutePath(_ value: String, label: String) throws {
        try validText(value, label: label, maximum: 4096)
        let expanded = (value as NSString).expandingTildeInPath
        guard expanded.hasPrefix("/") else { throw CommandsError("The \(label) must be an absolute path.") }
    }
    private func validDirectory(_ value: String, label: String, requireExisting: Bool) throws {
        try validAbsolutePath(value, label: label)
        let expanded = (value as NSString).expandingTildeInPath
        var components: [String] = []
        for part in expanded.split(separator: "/") {
            if part == "." { continue }; if part == ".." { if !components.isEmpty { components.removeLast() } } else { components.append(String(part)) }
        }
        let path = ("/" + components.joined(separator: "/")).lowercased()
        guard !["/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/var", "/system", "/library"].contains(where: { path == $0 || path.hasPrefix($0 + "/") }) else {
            throw CommandsError("Choose a user directory for the \(label).")
        }
        if requireExisting, (try? URL(fileURLWithPath: expanded).resourceValues(forKeys: [.isDirectoryKey]).isDirectory) != true {
            throw CommandsError("The workspace must be an existing directory.")
        }
    }
    private func validPermissionID(_ value: String) -> Bool { value.range(of: #"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$"#, options: .regularExpression) != nil }
    private func text(_ value: Any?, fallback: String = "") -> String {
        guard let text = value as? String, !text.isEmpty else { return fallback }; return text
    }
}

private struct EditFileSnapshot: Equatable {
    let data: Data
    let device: dev_t
    let inode: ino_t
    let modifiedSeconds: Int
    let modifiedNanoseconds: Int
    static func read(_ url: URL, limit: Int) throws -> Self {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw CommandsError("Cannot safely read the original configuration. Reload the profile.") }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == geteuid(), (info.st_mode & S_IFMT) == S_IFREG else { throw CommandsError("The original configuration must be a regular file owned by you.") }
        let bytes = try NativeFileIO.read(fd: fd, maxBytes: limit)
        var after = stat()
        guard fstat(fd, &after) == 0, info.st_size == after.st_size, info.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
              info.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec else { throw CommandsError("The configuration changed while it was being read. Reload it.") }
        return Self(data: bytes, device: info.st_dev, inode: info.st_ino,
                    modifiedSeconds: info.st_mtimespec.tv_sec, modifiedNanoseconds: info.st_mtimespec.tv_nsec)
    }
    static func optional(_ url: URL, limit: Int) throws -> Self? {
        var info = stat()
        if lstat(url.path, &info) != 0 {
            guard errno == ENOENT else { throw CommandsError("Cannot inspect the original registration.") }; return nil
        }
        return try read(url, limit: limit)
    }
    func object() throws -> [String: Any] {
        guard let object = try? NativeJSON.parse( data) as? [String: Any] else { throw CommandsError("The original configuration does not contain a valid JSON object.") }
        return object
    }
    static func createDirectory(_ url: URL) throws {
        let created = mkdir(url.path, 0o700) == 0
        if !created, errno != EEXIST { throw CommandsError("Cannot create the permission profile directory.") }
        let fd = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw CommandsError("The permission profile directory is not safe to edit.") }; defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == geteuid() else { throw CommandsError("The permission profile directory must be owned by you.") }
        if created { try NativeFileIO.syncDirectory(url.deletingLastPathComponent()) }
    }
    static func atomicWrite(_ bytes: Data, to url: URL, expected: Self?, beforeCommit: () throws -> Void = {}) throws -> [String] {
        guard bytes.count <= 1_048_576 else { throw CommandsError("The edited configuration exceeds 1 MiB.") }
        let parent = url.deletingLastPathComponent()
        let directory = open(parent.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else { throw CommandsError("Cannot safely open the profile directory for saving.") }; defer { close(directory) }
        var directoryInfo = stat()
        guard fstat(directory, &directoryInfo) == 0, directoryInfo.st_uid == geteuid() else { throw CommandsError("The profile directory must be owned by you.") }
        let temporary = ".profile-edit-" + UUID().uuidString + ".tmp"
        let fd = openat(directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw CommandsError("Cannot create the edited profile file.") }
        defer { close(fd); unlinkat(directory, temporary, 0) }
        try NativeFileIO.writeAll(fd: fd, data: bytes)
        guard fsync(fd) == 0 else { throw CommandsError("Cannot flush the edited profile file.") }
        try beforeCommit()
        var currentDirectory = stat()
        guard lstat(parent.path, &currentDirectory) == 0, currentDirectory.st_dev == directoryInfo.st_dev,
              currentDirectory.st_ino == directoryInfo.st_ino else { throw CommandsError("The profile directory changed while saving.") }
        if let expected {
            guard try read(url, limit: 1_048_576) == expected else { throw CommandsError("The profile changed outside this editor. Reload it before saving.") }
            guard renameat(directory, temporary, directory, url.lastPathComponent) == 0 else { throw CommandsError("Cannot commit the edited profile.") }
        } else {
            // linkat is an exclusive publication: a concurrent creator or
            // symlink at the destination can never be overwritten.
            guard linkat(directory, temporary, directory, url.lastPathComponent, 0) == 0 else { throw CommandsError("Cannot commit the new permission profile without replacing another file.") }
        }
        guard fsync(directory) == 0 else { return ["The profile was saved, but the directory could not be fully flushed. Reload it before continuing."] }
        return []
    }
}
