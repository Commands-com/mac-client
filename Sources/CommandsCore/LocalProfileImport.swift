import Foundation

/// Import owner-selected settings without reading desktop credential stores or
/// copying provider secrets into this app's agent index. The runtime resolves
/// the original profile and its permission definition again at launch.
public enum LocalProfileImport {
    public static func load(path: String) throws -> LocalAgent {
        let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath).standardizedFileURL
        let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
        guard size <= 1_048_576 else { throw CommandsError("The agent profile exceeds 1 MB.") }
        guard let profile = try NativeJSON.parse( Data(contentsOf: url)) as? [String: Any] else {
            throw CommandsError("Choose an existing Commands agent profile.json file.")
        }
        let raw = profile["provider"] as? String ?? "claude"
        let providers: [String: LocalProvider] = ["claude": .claude, "claude_cli": .claudeCLI,
            "codex_cli": .codex, "gemini_cli": .gemini, "ollama": .ollama]
        guard let provider = providers[raw] else {
            throw CommandsError("The provider '\(raw)' is not available in this menu app.")
        }
        if let config = profile["providerConfig"] as? [String: Any], config.values.contains(where: { !($0 is String) }) {
            throw CommandsError("This profile contains encrypted or non-text provider settings. Reconfigure those settings in a profile with readable values before importing; the original desktop credentials are not copied.")
        }
        let permission = (profile["permissionProfileId"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            ?? profile["permissions"] as? String ?? "read-only"
        let name = profile["name"] as? String ?? profile["deviceName"] as? String ?? url.deletingLastPathComponent().lastPathComponent
        return LocalAgent(name: name, provider: provider, model: profile["model"] as? String ?? "",
            workingDirectory: profile["workspace"] as? String ?? "",
            sourceProfilePath: url.path, permissionProfileID: permission)
    }
}
