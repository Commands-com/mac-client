import Darwin
import Foundation

/// Native port of desktop/agent-runtime/agent-env.js and src/policy.ts.
/// Provider adapters must retain their existing enforcement strategy: only the
/// Claude SDK-compatible adapter uses per-tool decisions; Codex uses its sandbox.
public struct NativePermissionPolicy: @unchecked Sendable {
    public let raw: [String: Any]
    public let preset: String
    public let modeNone: Bool
    public let allowToolUse: Bool
    public let provider: LocalProvider
    public let resolutionDirectory: String
    public var codexSandbox: String? { modeNone ? nil : (preset == "safe" ? "read-only" : "workspace-write") }
    public var allowedRoots: [String] { strings(raw["allowedCwdRoots"]) }
    public var blockedRoots: [String] { strings(raw["blockedPathRoots"]) }
    public var disallowedTools: [String] { strings(raw["disallowedTools"]) }
    private var shell: [String: Any]? { raw["shell"] as? [String: Any] }
    private var allowPrefixes: [[String]]? { shell?["allowPrefixes"] as? [[String]] }
    private var denyPrefixes: [[String]]? { shell?["denyPrefixes"] as? [[String]] }
    public static let docxUnzipPrefix = ["/usr/bin/unzip", "-p", "--"]
    public static let textutilPrefix = ["/usr/bin/textutil", "-convert", "txt", "-stdout", "--"]
    private static let docxPattern = "<w:t[^>]*>[^<]+"
    private static let denyPatterns = [#"(^|\s)rm\s+-rf\s+/"#, #"(^|\s)(sudo\s+)?shutdown\b"#,
        #"(^|\s)(sudo\s+)?reboot\b"#, #"(^|\s)mkfs\b"#, #"(^|\s)dd\s+if="#, #":\(\)\s*\{\s*:\|:\s*&\s*\};:"#]
    private static let fileTools: Set<String> = ["Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "NotebookWrite", "Grep", "Glob", "LS"]

    public init(definition: [String: Any], workspace: String, provider: LocalProvider,
                resolutionDirectory: String = FileManager.default.currentDirectoryPath) throws {
        self.provider = provider; self.resolutionDirectory = resolutionDirectory
        let id = definition["id"] as? String ?? ""
        let basedOn = definition["basedOn"] as? String ?? "dev-safe"
        let selectedPreset = ["read-only": "safe", "dev-safe": "balanced", "full": "power"][basedOn] ?? "balanced"
        let noPolicy = (id == "full" && definition["builtIn"] as? Bool == true)
            || ((provider == .claudeCLI || provider == .gemini) && selectedPreset != "safe")
        modeNone = noPolicy
        preset = noPolicy ? "power" : selectedPreset
        allowToolUse = provider != .ollama && !((provider == .claudeCLI || provider == .gemini) && selectedPreset == "safe")
        if noPolicy { raw = ["version": 1, "mode": "none"]; return }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        var allowed = workspace.isEmpty ? [] : [workspace]
        var blocked = [home + "/.ssh", home + "/.aws", home + "/.gnupg"]
        for root in strings(definition["allowedCwdRoots"]).map(trim) where !root.isEmpty && !allowed.contains(root) { allowed.append(root) }
        for root in strings(definition["blockedPathRoots"]).map(trim) where !root.isEmpty && !blocked.contains(root) { blocked.append(root) }
        var disallowed = selectedPreset == "safe" ? ["Bash", "Edit", "Write", "MultiEdit", "NotebookEdit", "NotebookWrite"] : []
        var compiled: [String: Any] = ["version": 1, "mode": "enforced", "preset": selectedPreset,
            "allowedCwdRoots": allowed, "blockedPathRoots": blocked, "maxPromptChars": 96_000,
            "bash": ["denyPatterns": Self.denyPatterns]]
        if let source = definition["shell"] as? [String: Any] {
            var value: [String: Any] = [:]
            for key in ["allowPrefixes", "denyPrefixes"] {
                if let entries = source[key] {
                    guard let prefixes = entries as? [[String]] else { throw CommandsError("Invalid shell \(key) in permission profile.") }
                    value[key] = prefixes
                    if key == "allowPrefixes", !prefixes.isEmpty { disallowed.removeAll { $0 == "Bash" } }
                }
            }
            compiled["shell"] = value
        }
        if let mcp = definition["mcp"] as? [String: Any] {
            for (key, output) in [("allowServers", "mcpAllowServers"), ("allowTools", "mcpAllowTools"), ("denyTools", "mcpDenyTools")] {
                if let entries = mcp[key] {
                    guard let values = entries as? [String] else { throw CommandsError("Invalid MCP \(key) in permission profile.") }
                    compiled[output] = values
                }
            }
        }
        if let mode = definition["decisionMode"] as? String { compiled["decisionMode"] = mode }
        compiled["disallowedTools"] = disallowed
        raw = compiled
    }

    public static func load(id: String, workspace: String, provider: LocalProvider, definitionsDirectory: URL? = nil) throws -> Self {
        guard matches(#"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$"#, id) else { throw CommandsError("Invalid permission profile ID.") }
        let definition: [String: Any]
        if let builtIn = builtInDefinition(id: id) { definition = builtIn }
        else {
            let directory = definitionsDirectory ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".commands-com/workspace/permission-profiles")
            let url = directory.appendingPathComponent(id + ".json")
            guard let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size <= 4 * 1024 * 1024,
                  let bytes = try? Data(contentsOf: url), let parsed = try? NativeJSON.parse(bytes) as? [String: Any],
                  parsed["id"] as? String == id else {
                throw CommandsError("Permission profile '\(id)' is missing or invalid; refusing to weaken permissions.")
            }
            definition = parsed
        }
        return try Self(definition: definition, workspace: workspace, provider: provider)
    }

    public static func builtInDefinition(id: String) -> [String: Any]? {
        guard ["read-only", "dev-safe", "full"].contains(id) else { return nil }
        return ["version": 1, "id": id, "name": ["read-only": "Read-Only", "dev-safe": "Dev Safe", "full": "Full Access"][id]!,
            "builtIn": true, "basedOn": id, "decisionMode": "block", "createdBy": "user", "createdAt": 0, "updatedAt": 0,
            "shell": ["allowPrefixes": id == "read-only" ? [docxUnzipPrefix, textutilPrefix] : [["*"]]],
            "mcp": ["allowServers": id == "read-only" ? [] : ["*"]]]
    }

    public func cwdViolation(_ cwd: String, additionalDirectories: [String] = []) -> String? {
        guard !modeNone else { return nil }
        let resolved = normalize(cwd)
        if !(allowedRoots + additionalDirectories).contains(where: { contains(resolved, root: normalize($0)) }) { return "cwd_not_in_allowed_roots_" + resolved }
        if blockedRoots.contains(where: { contains(resolved, root: normalize($0)) }) { return "cwd_in_blocked_root_" + resolved }
        return nil
    }

    public func promptViolation(_ prompt: String) -> String? {
        guard !modeNone else { return nil }
        let maximum = raw["maxPromptChars"] as? Int ?? 96_000
        // JS String.length counts UTF-16 code units, not Swift Characters.
        return prompt.utf16.count > maximum ? "prompt_too_large_limit_\(maximum)" : nil
    }

    public func toolViolation(name: String, input: [String: Any], cwd: String,
                              additionalDirectories: [String] = [], trustedReadFiles: [String] = []) -> String? {
        guard !modeNone else { return nil }
        if disallowedTools.contains(where: { trim($0).lowercased() == trim(name).lowercased() }) { return "tool_disallowed_" + name }
        if preset == "safe", Self.mutatingTool(name) { return "tool_disallowed_read_only_" + name }
        if preset == "safe", !["Read", "Grep", "Glob", "LS", "Bash"].contains(name) {
            guard name.contains("__"), raw["mcpAllowServers"] != nil || raw["mcpAllowTools"] != nil else {
                return "tool_not_allowed_read_only_" + name
            }
        }
        var shellChecked = false
        if name == "Bash" {
            let command = bashCommand(input)
            if command.isEmpty { return nil }
            let bash = raw["bash"] as? [String: Any] ?? [:]
            for pattern in strings(bash["denyPatterns"]) where matches(pattern, command, insensitive: true) { return "bash_command_blocked_" + pattern }
            let allowedPatterns = strings(bash["allowPatterns"])
            if !allowedPatterns.isEmpty && !allowedPatterns.contains(where: { matches($0, command, insensitive: true) }) { return "bash_command_not_in_allowlist" }
            let analysis = NativeShellAnalysis(command)
            if let error = Self.shellExecutionViolation(analysis) { return error }
            let docx = hasDocxGrant && starts(analysis.argv, Self.docxUnzipPrefix)
            let textutil = hasTextutilGrant && starts(analysis.argv, Self.textutilPrefix)
            if shell != nil && (docx || textutil) {
                let label = textutil ? "shell_read_only_textutil" : "shell_read_only_docx_unzip"
                if input.keys.contains(where: { !["command", "description"].contains($0) }) { return label + "_input_not_allowed" }
                if !(input["command"] is String) { return label + "_command_required" }
                if let description = input["description"], !(description is String) { return label + "_description_invalid" }
                if let error = shellViolation(command) { return error }
                shellChecked = true
            }
            if let error = Self.dynamicShellViolation(analysis) { return error }
            let exactDocx = hasDocxGrant && Self.canonicalDocx(analysis.argv)
            let exactTextutil = hasTextutilGrant && Self.canonicalTextutil(analysis.argv)
            let spool = hasDocxGrant && Self.canonicalSpool(analysis.argv)
            var paths: [String] = []
            if !analysis.parseAmbiguous && analysis.argv.count >= 2 {
                if exactDocx { paths = [analysis.argv[3]] }
                else if exactTextutil { paths = [analysis.argv[5]] }
                else {
                    for token in analysis.argv.dropFirst() {
                        var value = trim(token)
                        if value.hasPrefix("-") {
                            guard let index = value.firstIndex(of: "="), index != value.startIndex else { continue }
                            value = trim(String(value[value.index(after: index)...]))
                        }
                        // Unquoted tilde expansion was rejected above. A
                        // remaining quoted/escaped tilde is a literal name.
                        if value == "~" || value.hasPrefix("~/") { value = "./" + value }
                        if Self.looksLikePath(value), !paths.contains(value) { paths.append(value) }
                    }
                }
            }
            if let error = pathViolation(paths, base: cwd,
                additionalDirectories: additionalDirectories, allowedFiles: spool ? trustedReadFiles : []) { return error }
        }
        if Self.fileTools.contains(name) {
            let canReadSpool = (name == "Read" || (name == "Grep" && Self.canonicalSpoolGrepInput(input))) && hasDocxGrant
            let paths = Self.fileToolPaths(input: input)
            if let error = pathViolation(paths, base: cwd, additionalDirectories: additionalDirectories,
                allowedFiles: canReadSpool ? trustedReadFiles : []) { return error }
            let pattern = (name == "Glob" ? input["pattern"] : name == "Grep" ? input["glob"] : nil) as? String
            if let pattern {
                for root in paths.isEmpty ? [cwd] : paths {
                    let searchRoot = Self.absolutePath(root, base: cwd)
                    if let error = pathViolation([pattern], base: searchRoot, additionalDirectories: additionalDirectories) { return error }
                }
            }
        }
        if name == "Bash", shell != nil, !shellChecked {
            if let error = shellViolation(bashCommand(input)) { return error }
        }
        if name.contains("__"), raw["mcpAllowServers"] != nil || raw["mcpAllowTools"] != nil || raw["mcpDenyTools"] != nil {
            if let error = mcpViolation(name) { return error }
            if let error = pathViolation(Self.inputPaths(input), base: cwd, additionalDirectories: additionalDirectories) { return error }
        }
        return nil
    }

    public func shellViolation(_ command: String) -> String? {
        guard !modeNone, shell != nil else { return nil }
        let command = trim(command)
        let analysis = NativeShellAnalysis(command)
        if analysis.parseAmbiguous { return "shell_command_parse_ambiguous" }
        if analysis.argv.isEmpty && analysis.metacharFindings.isEmpty { return nil }
        if let error = Self.shellExecutionViolation(analysis) { return error }
        for prefix in denyPrefixes ?? [] where prefix == ["*"] || starts(analysis.argv, prefix) {
            return "shell_command_denied_" + prefix.joined(separator: " ")
        }
        if let error = closedGrammarViolation(analysis, command: command, textutil: false).error { return error }
        if let error = closedGrammarViolation(analysis, command: command, textutil: true).error { return error }
        if let error = Self.dynamicShellViolation(analysis) { return error }
        if let prefixes = allowPrefixes {
            if prefixes.isEmpty { return "shell_command_not_allowed" }
            if prefixes.contains(["*"]) { return nil }
            if analysis.argv.isEmpty { return analysis.metacharFindings.first.map { "shell_metachar_blocked_" + $0 } }
            if !prefixes.contains(where: { starts(analysis.argv, $0) }) { return "shell_command_not_in_allowlist_" + analysis.argv[0] }
        }
        return analysis.metacharFindings.first.map { "shell_metachar_blocked_" + $0 }
    }

    private static func shellExecutionViolation(_ analysis: NativeShellAnalysis) -> String? {
        guard let command = analysis.argv.first else { return nil }
        if analysis.hasLeadingEnvAssignments { return "shell_environment_assignment_not_allowed" }
        let name = (command as NSString).lastPathComponent.lowercased()
        // These forms execute a second language or command whose file operands
        // cannot be evaluated by this policy. Full Access remains explicit.
        let wrappers: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "env", "sudo", "doas",
            "eval", "exec", "command", "builtin", "source", ".", "xargs", "nohup", "nice", "time", "osascript",
            "node", "nodejs", "perl", "ruby", "php", "lua", "swift"]
        if wrappers.contains(name) || matches(#"^python(?:[0-9]+(?:\.[0-9]+)*)?$"#, name)
            || ["sh", "bash", "zsh", "py", "js", "mjs", "cjs", "rb", "pl", "php", "lua"].contains((name as NSString).pathExtension) {
            return "shell_interpreter_not_allowed_" + name
        }
        return nil
    }

    private static func dynamicShellViolation(_ analysis: NativeShellAnalysis) -> String? {
        if analysis.parseAmbiguous { return "shell_command_parse_ambiguous" }
        let expansions: Set<String> = ["command_substitution_$(", "command_substitution_backtick",
            "process_substitution_<(", "process_substitution_>(", "ansi_c_quoting_$'", "brace_group_{"]
        if analysis.hasDynamicOperands || analysis.metacharFindings.contains(where: expansions.contains) {
            return "shell_dynamic_operand_not_allowed"
        }
        return nil
    }

    public func mcpViolation(_ name: String) -> String? {
        guard !modeNone else { return nil }
        let effective = name.hasPrefix("mcp__") ? String(name.dropFirst(5)) : name
        guard let split = effective.range(of: "__") else { return nil }
        let server = String(effective[..<split.lowerBound]), tool = String(effective[split.upperBound...])
        if let servers = raw["mcpAllowServers"] as? [String], !servers.contains("*"), !servers.contains(server) { return "mcp_server_not_allowed_" + server }
        let reference = server + "__" + tool
        if strings(raw["mcpDenyTools"]).contains(reference) { return "mcp_tool_denied_" + reference }
        if let allowed = raw["mcpAllowTools"] as? [String], !allowed.isEmpty, !allowed.contains(reference) { return "mcp_tool_not_allowed_" + reference }
        return nil
    }

    public struct DocxExtraction: Sendable {
        public enum Kind: String, Sendable { case unzip, textutil }
        public let kind: Kind
        public let path: String
    }
    public func docxExtraction(command: String) -> DocxExtraction? {
        let command = trim(command)
        guard shellViolation(command) == nil else { return nil }
        let analysis = NativeShellAnalysis(command)
        if closedGrammarViolation(analysis, command: command, textutil: false).accepted { return DocxExtraction(kind: .unzip, path: analysis.argv[3]) }
        if closedGrammarViolation(analysis, command: command, textutil: true).accepted { return DocxExtraction(kind: .textutil, path: analysis.argv[5]) }
        return nil
    }
    public func isDocxSpoolExtraction(command: String) -> Bool {
        hasDocxGrant && Self.canonicalSpool(NativeShellAnalysis(trim(command)).argv) && shellViolation(command) == nil
    }
    public var hasDocxGrant: Bool { preset == "safe" && allowPrefixes?.contains(Self.docxUnzipPrefix) == true }
    public var hasTextutilGrant: Bool { preset == "safe" && allowPrefixes?.contains(Self.textutilPrefix) == true }
    public var onlyDocumentShellGrants: Bool {
        let prefixes = allowPrefixes ?? []
        return preset == "safe" && !prefixes.isEmpty && prefixes.allSatisfy { $0 == Self.docxUnzipPrefix || $0 == Self.textutilPrefix }
    }

    private func closedGrammarViolation(_ analysis: NativeShellAnalysis, command: String, textutil: Bool) -> (accepted: Bool, error: String?) {
        let prefix = textutil ? Self.textutilPrefix : Self.docxUnzipPrefix
        guard (textutil ? hasTextutilGrant : hasDocxGrant), starts(analysis.argv, prefix) else { return (false, nil) }
        let label = textutil ? "shell_read_only_textutil" : "shell_read_only_docx_unzip"
        func violation(_ suffix: String) -> (Bool, String?) { (false, label + suffix) }
        if analysis.hasLeadingEnvAssignments { return violation("_env_not_allowed") }
        if matches(#"\\\r?\n"#, command) { return violation("_line_continuation_not_allowed") }
        if !(textutil ? Self.canonicalTextutil(analysis.argv) : Self.canonicalDocx(analysis.argv)) { return violation("_invalid_invocation") }
        let index = textutil ? 5 : 3
        if !analysis.argvFullyQuoted[index] { return violation(textutil ? "_input_must_be_quoted" : "_archive_must_be_quoted") }
        if !textutil && !analysis.argvFullyQuoted[4] { return violation("_member_must_be_quoted") }
        let path = analysis.argv[index]
        if analysis.argvHasExpansion[index] || path.hasPrefix("~") || path.contains("*") || path.contains("?") || path.contains("[") { return violation("_dynamic_path_not_allowed") }
        return (true, nil)
    }

    private static func canonicalDocx(_ argv: [String]) -> Bool { argv.count == 5 && starts(argv, docxUnzipPrefix) && argv[3].lowercased().hasSuffix(".docx") && argv[4] == "word/document.xml" }
    private static func canonicalTextutil(_ argv: [String]) -> Bool { argv.count == 6 && starts(argv, textutilPrefix) && argv[5].lowercased().hasSuffix(".docx") }
    private static func canonicalSpool(_ argv: [String]) -> Bool { argv.count == 5 && Array(argv.prefix(4)) == ["grep", "-o", "-E", docxPattern] }
    private static func canonicalSpoolGrepInput(_ input: [String: Any]) -> Bool {
        let keys: Set<String> = ["pattern", "path", "output_mode", "-o", "-n", "head_limit", "offset"]
        guard input.keys.allSatisfy({ keys.contains($0) }), input["pattern"] as? String == docxPattern,
              input["path"] is String, input["output_mode"] as? String == "content", strictBool(input["-o"]) == true,
              let limit = safeInteger(input["head_limit"]), (1...25).contains(limit) else { return false }
        if let numbered = input["-n"], strictBool(numbered) == nil { return false }
        if let offset = input["offset"] { return safeInteger(offset).map { $0 >= 0 } ?? false }
        return true
    }

    private func pathViolation(_ candidates: [String], base: String? = nil,
                               additionalDirectories: [String] = [], allowedFiles: [String] = []) -> String? {
        let allowed = (allowedRoots + additionalDirectories).map { normalize($0) }
        let blocked = blockedRoots.map { normalize($0) }, files = allowedFiles.map { normalize($0) }
        for path in candidates {
            let base = base ?? resolutionDirectory
            guard let physical = try? Self.resolvePath(path, base: base),
                  let lexical = try? Self.resolvePath(Self.lexicalPath(path, base: base), base: "/") else { return "path_unresolvable" }
            // Providers vary between POSIX traversal and lexical normalization.
            // Neither interpretation may escape an allowed or blocked root.
            for resolved in Set([physical, lexical]) {
                if blocked.contains(where: { contains(resolved, root: $0) }) { return "path_in_blocked_root_" + resolved }
                if !allowed.contains(where: { contains(resolved, root: $0) }) && !files.contains(resolved) { return "path_not_in_allowed_roots_" + resolved }
            }
        }
        return nil
    }
    public func normalize(_ path: String, base: String? = nil) -> String {
        Self.normalizePath(path, base: base ?? resolutionDirectory)
    }
    public static func normalizePath(_ path: String, base: String = FileManager.default.currentDirectoryPath) -> String {
        (try? resolvePath(path, base: base)) ?? lexicalPath(path, base: base)
    }
    private static func absolutePath(_ path: String, base: String) -> String {
        func expand(_ path: String) -> String {
            if path == "~" { return FileManager.default.homeDirectoryForCurrentUser.path }
            return path.utf8.starts(with: [126, 47]) ? FileManager.default.homeDirectoryForCurrentUser.path + String(path.dropFirst()) : path
        }
        let expanded = expand(trim(path)), expandedBase = expand(trim(base))
        return expanded.utf8.first == 47 ? expanded : expandedBase + "/" + expanded
    }
    private static func pathParts(_ path: String) -> [String] {
        path.unicodeScalars.split(whereSeparator: { $0.value == 47 }).map { String(String.UnicodeScalarView($0)) }
    }
    private static func lexicalPath(_ path: String, base: String) -> String {
        var parts: [String] = []
        for part in pathParts(absolutePath(path, base: base)) {
            if part == "." { continue }
            if part == ".." { if !parts.isEmpty { parts.removeLast() }; continue }
            parts.append(part)
        }
        return "/" + parts.joined(separator: "/")
    }
    private static func resolvePath(_ path: String, base: String) throws -> String {
        let absolute = absolutePath(path, base: base)
        guard absolute.utf8.count <= 32_768, !absolute.unicodeScalars.contains(where: { $0.value == 0 }) else { throw CommandsError("invalid_path") }
        var pending = pathParts(absolute), parts: [String] = [], index = 0, links = 0
        while index < pending.count {
            let part = pending[index]; index += 1
            if part == "." { continue }
            if part == ".." { if !parts.isEmpty { parts.removeLast() }; continue }
            let candidate = "/" + (parts + [part]).joined(separator: "/")
            var info = stat()
            if lstat(candidate, &info) == 0, (info.st_mode & S_IFMT) == S_IFLNK {
                links += 1; guard links <= 40 else { throw CommandsError("invalid_path") }
                var buffer = [UInt8](repeating: 0, count: 32_768)
                let length = readlink(candidate, &buffer, buffer.count)
                guard length > 0, length < buffer.count, let target = String(bytes: buffer.prefix(length), encoding: .utf8) else { throw CommandsError("invalid_path") }
                if target.utf8.first == 47 { parts.removeAll() }
                pending = pathParts(target) + pending[index...]; index = 0
            } else { parts.append(part) }
        }
        return "/" + parts.joined(separator: "/")
    }
    private static func looksLikePath(_ value: String) -> Bool {
        !value.isEmpty && value != "-" && ([".", "..", "~"].contains(value) || value.utf8.contains(47) || value.utf8.contains(92))
    }
    private static func fileToolPaths(input: [String: Any]) -> [String] {
        // Built-in tool schemas identify their filesystem operands. Edit text,
        // notebook source and search regexes may themselves contain arbitrary
        // paths; they are data, not additional files the tool will access.
        // Include conventional aliases used by older tool versions, plus
        // per-edit operands. Only the text/regex payloads are excluded.
        let keys: Set<String> = ["path", "paths", "file", "files", "filepath", "filepaths", "filename", "filenames",
            "notebook", "notebooks", "notebookpath", "notebookpaths", "directory", "directories",
            "directorypath", "directorypaths", "dir", "dirs", "cwd"]
        var paths: [String] = [], pending: [Any] = [input]
        func appendPaths(_ value: Any) {
            if let value = value as? String, !trim(value).isEmpty { paths.append(trim(value)) }
            else if let values = value as? [Any] { for value in values { appendPaths(value) } }
        }
        while let value = pending.popLast() {
            if let values = value as? [Any] { pending.append(contentsOf: values); continue }
            guard let object = value as? [String: Any] else { continue }
            for (key, value) in object {
                let normalized = key.lowercased().replacingOccurrences(of: "_", with: "")
                if keys.contains(normalized) { appendPaths(value) }
                else if normalized == "edits" { pending.append(value) }
            }
        }
        return paths
    }
    private static func inputPaths(_ input: [String: Any]) -> [String] {
        // MCP servers have their own schemas, so retain conservative recursive
        // inspection for those unknown tools rather than guessing their inputs.
        var result: [String] = [], stack: [(Any, Bool)] = [(input, false)]
        while let (current, pathField) = stack.popLast() {
            if let text = current as? String {
                let path = trim(text)
                let looksLikeOperand = looksLikePath(path)
                if !path.isEmpty, pathField || looksLikeOperand {
                    if !result.contains(path) { result.append(path) }
                }
                continue
            }
            if let array = current as? [Any] { stack.append(contentsOf: array.map { ($0, pathField) }); continue }
            guard let object = current as? [String: Any] else { continue }
            // Swift dictionaries have no JSON insertion-order guarantee; decision codes
            // may name a different violating operand when multiple operands violate.
            for (key, value) in object {
                let key = key.lowercased()
                stack.append((value, pathField || key.contains("path") || key.contains("file") || key.contains("dir") || key == "cwd"))
            }
        }
        return result
    }
    private static func mutatingTool(_ name: String) -> Bool {
        let normalized = trim(name.lowercased().replacingOccurrences(of: "[^a-z0-9]+", with: " ", options: .regularExpression))
        let terms = ["write", "edit", "multi\\s*edit", "notebook\\s*edit", "notebook\\s*write", "append", "insert", "replace", "delete", "remove", "unlink", "rename", "move", "touch", "mkdir", "rmdir", "create\\s*(file|dir|directory|folder)", "copy\\s*(file|dir|directory|folder)"]
        return terms.contains { matches("\\b" + $0 + "\\b", normalized, insensitive: true) }
    }
    private func bashCommand(_ input: [String: Any]) -> String {
        for key in ["command", "cmd", "script", "bash"] { if let text = input[key] as? String, !trim(text).isEmpty { return trim(text) } }
        return ""
    }

    public var systemPrompt: String {
        guard !modeNone else { return "" }
        var lines = ["", "# Agent Policy Constraints", ""]
        if preset == "safe" { lines.append("You are a READ-ONLY agent. You CANNOT write, edit, or create files.") }
        else if preset == "balanced" { lines.append("You are a standard development agent. Destructive system commands are blocked.") }
        if !disallowedTools.isEmpty { lines.append("Unavailable tools: " + disallowedTools.joined(separator: ", ")) }
        if let prefixes = allowPrefixes, !prefixes.contains(["*"]) {
            if prefixes.isEmpty { lines.append("You CANNOT run any shell commands.") }
            else {
                lines.append("Allowed shell commands: " + prefixes.map { $0.joined(separator: " ") }.joined(separator: ", "))
                lines.append("Shell commands containing pipes, semicolons, redirects, or command substitution are blocked.")
                if allowPrefixes?.contains(Self.docxUnzipPrefix) == true {
                    lines.append("DOCX extraction must use exactly: /usr/bin/unzip -p -- \"<archive.docx>\" 'word/document.xml'")
                    if prefixes.contains(where: { $0.first == "grep" }) { lines.append("If that output is persisted, extract its text with exactly: grep -o -E '<w:t[^>]*>[^<]+' \"<reported-output.txt>\"") }
                    else { lines.append("If that output is persisted, use the Grep tool on the reported text file with pattern '<w:t[^>]*>[^<]+', output_mode \"content\", \"-o\": true, and head_limit at most 25; continue with offset if needed.") }
                }
                if allowPrefixes?.contains(Self.textutilPrefix) == true { lines.append("macOS DOCX text conversion must use exactly: /usr/bin/textutil -convert txt -stdout -- \"<input.docx>\"") }
            }
        }
        if let denied = denyPrefixes, !denied.isEmpty { lines.append("Blocked shell commands: " + denied.map { $0.joined(separator: " ") }.joined(separator: ", ")) }
        if !allowedRoots.isEmpty { lines.append("Working directories: " + allowedRoots.map { normalize($0) }.joined(separator: ", ")) }
        if !blockedRoots.isEmpty { lines.append("Blocked paths: " + blockedRoots.map { normalize($0) }.joined(separator: ", ")) }
        if let servers = raw["mcpAllowServers"] as? [String], !servers.contains("*") { lines.append(servers.isEmpty ? "No MCP servers are available." : "Allowed MCP servers: " + servers.joined(separator: ", ")) }
        lines += ["", "If a user asks you to do something outside these constraints, explain what you cannot do and why. Do not attempt to use tools that are unavailable or blocked."]
        return lines.joined(separator: "\n")
    }
}

private func trim(_ value: String) -> String {
    func whitespace(_ scalar: UnicodeScalar) -> Bool {
        [0x0009, 0x000A, 0x000B, 0x000C, 0x000D, 0x0020, 0x00A0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF].contains(scalar.value)
            || (0x2000...0x200A).contains(scalar.value)
    }
    return String(String.UnicodeScalarView(value.unicodeScalars.drop(while: whitespace).reversed().drop(while: whitespace).reversed()))
}
private func strings(_ value: Any?) -> [String] { (value as? [Any] ?? []).compactMap { $0 as? String } }
private func starts(_ argv: [String], _ prefix: [String]) -> Bool { !prefix.isEmpty && argv.count >= prefix.count && Array(argv.prefix(prefix.count)) == prefix }
private func contains(_ path: String, root: String) -> Bool { path == root || path.utf8.starts(with: root == "/" ? [47] : Array(root.utf8) + [47]) }
private func matches(_ pattern: String, _ value: String, insensitive: Bool = false) -> Bool {
    guard let expression = try? NSRegularExpression(pattern: pattern, options: insensitive ? .caseInsensitive : []) else { return false }
    return expression.firstMatch(in: value, range: NSRange(value.startIndex..., in: value)) != nil
}
private func strictBool(_ value: Any?) -> Bool? {
    guard let value = value as? NSNumber, CFGetTypeID(value) == CFBooleanGetTypeID() else { return nil }
    return value.boolValue
}
private func safeInteger(_ value: Any?) -> Int? {
    guard let value = value as? NSNumber, CFGetTypeID(value) != CFBooleanGetTypeID(), value.doubleValue.isFinite,
          value.doubleValue.rounded() == value.doubleValue, abs(value.doubleValue) <= 9_007_199_254_740_991 else { return nil }
    return value.intValue
}

/// Quote-aware POSIX shell tokenizer, matching src/policy-shell-analyzer.ts.
struct NativeShellAnalysis {
    var argv: [String] = []
    var argvFullyQuoted: [Bool] = []
    var argvHasExpansion: [Bool] = []
    var hasLeadingEnvAssignments = false
    var metacharFindings: [String] = []
    var parseAmbiguous = false
    // Unlike argv text, this retains whether the shell can expand a token
    // before the invoked command sees it. Quoted/escaped globs stay literal.
    var hasDynamicOperands = false
    init(_ command: String) {
        let chars = Array(command.unicodeScalars).map(String.init)
        if chars.contains("\0") { parseAmbiguous = true; return }
        var current = "", quoted = false, unquoted = false, expansion = false
        var i = 0, parens = 0, braces = 0
        func at(_ offset: Int = 0) -> String { i + offset < chars.count ? chars[i + offset] : "" }
        func push() {
            if expansion { hasDynamicOperands = true }
            if !current.isEmpty {
                argv.append(current); argvFullyQuoted.append(quoted && !unquoted); argvHasExpansion.append(expansion)
                current = ""
            }
            quoted = false; unquoted = false; expansion = false
        }
        func finding(_ label: String) { if !metacharFindings.contains(label) { metacharFindings.append(label) } }
        func substitution() {
            var depth = 1; i += 2
            while i < chars.count && depth > 0 {
                if at() == "(" { depth += 1 }; if at() == ")" { depth -= 1 }
                if depth > 0 { i += 1 }
            }
            if depth > 0 { parseAmbiguous = true } else { i += 1 }
        }
        func backticks() {
            i += 1
            while i < chars.count && at() != "`" { i += at() == "\\" && i + 1 < chars.count ? 2 : 1 }
            if i >= chars.count { parseAmbiguous = true } else { i += 1 }
        }
        while i < chars.count {
            let c = at()
            if c == " " || c == "\t" { push(); i += 1; continue }
            if c == "\n" || c == "\r" { push(); finding("chained_command_newline"); i += 1; continue }
            if c == "\\" {
                if i + 1 >= chars.count { parseAmbiguous = true; i += 1 }
                else if at(1) == "\n" { i += 2 }
                else { unquoted = true; current += at(1); i += 2 }
                continue
            }
            if c == "'" {
                quoted = true; i += 1
                while i < chars.count && at() != "'" { current += at(); i += 1 }
                if i >= chars.count { parseAmbiguous = true } else { i += 1 }
                continue
            }
            if c == "$" && at(1) == "'" {
                quoted = true; finding("ansi_c_quoting_$'"); i += 2
                while i < chars.count && at() != "'" {
                    if at() == "\\" && i + 1 < chars.count { current += at(1); i += 2 }
                    else { current += at(); i += 1 }
                }
                if i >= chars.count { parseAmbiguous = true } else { i += 1 }
                continue
            }
            if c == "\"" {
                quoted = true; i += 1
                while i < chars.count && at() != "\"" {
                    if at() == "\\" && i + 1 < chars.count {
                        let next = at(1)
                        if next != "\n" { current += ["\"", "\\", "$", "`"].contains(next) ? next : "\\" + next }
                        i += 2
                    } else if at() == "$" && at(1) == "(" { expansion = true; finding("command_substitution_$("); substitution() }
                    else if at() == "`" { expansion = true; finding("command_substitution_backtick"); backticks() }
                    else { if at() == "$" { expansion = true }; current += at(); i += 1 }
                }
                if i >= chars.count { parseAmbiguous = true } else { i += 1 }
                continue
            }
            if c == ";" { push(); finding("chained_command_;"); i += 1; continue }
            if c == "&" {
                push()
                if at(1) == "&" { finding("chained_command_&&"); i += 2 }
                else if at(1) == ">" { finding("combined_redirect_&>"); i += at(2) == ">" ? 3 : 2 }
                else { finding("background_&"); i += 1 }; continue
            }
            if c == "|" { push(); if at(1) == "|" { finding("chained_command_||"); i += 2 } else { finding("pipe_|"); i += 1 }; continue }
            if c == "$" && at(1) == "(" { expansion = true; finding("command_substitution_$("); substitution(); continue }
            if c == "`" { expansion = true; finding("command_substitution_backtick"); backticks(); continue }
            if c == "$" { expansion = true; unquoted = true; current += c; i += 1; continue }
            if c == "<" {
                push()
                if at(1) == "(" { finding("process_substitution_<("); substitution() }
                else if at(1) == "<" && at(2) == "<" { finding("herestring_<<<"); i += 3 }
                else if at(1) == "<" { finding("heredoc_<<"); i += 2 }
                else { finding("input_redirect_<"); i += 1 }; continue
            }
            if c == ">" {
                push()
                if at(1) == "(" { finding("process_substitution_>("); substitution() }
                else if at(1) == ">" { finding("redirect_>>"); i += 2 }
                else { finding("redirect_>"); i += 1 }; continue
            }
            if c >= "0" && c <= "9" && at(1) == ">" {
                push(); finding("fd_redirect_2>"); i += 1; i += at(1) == ">" ? 2 : 1; continue
            }
            if c == "(" { push(); finding("subshell_("); parens += 1; i += 1; continue }
            if c == ")" { push(); parens -= 1; if parens < 0 { parseAmbiguous = true }; i += 1; continue }
            if c == "{" { push(); finding("brace_group_{"); braces += 1; i += 1; continue }
            if c == "}" { push(); braces -= 1; if braces < 0 { parseAmbiguous = true }; i += 1; continue }
            if c == "*" || c == "?" || c == "[" || (c == "~" && current.isEmpty) { hasDynamicOperands = true }
            unquoted = true; current += c; i += 1
        }
        push()
        if parens != 0 || braces != 0 { parseAmbiguous = true }
        while let first = argv.first, matches(#"^[a-zA-Z_][a-zA-Z0-9_]*="#, first) {
            hasLeadingEnvAssignments = true; argv.removeFirst(); argvFullyQuoted.removeFirst(); argvHasExpansion.removeFirst()
        }
    }
}
