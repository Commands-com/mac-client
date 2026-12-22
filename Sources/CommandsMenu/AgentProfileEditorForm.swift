import SwiftUI
import CommandsCore

struct AgentProfileEditorForm: View {
    @Binding var draft: AgentProfileDraft
    @Binding var customPermissions: Bool
    let session: AgentProfileEditSession
    let section: String
    private var provider: LocalProvider? { LocalProvider.allCases.first { $0.runtimeID == draft.providerID } }

    var body: some View {
        VStack(alignment: .leading, spacing: 22) {
            switch section {
            case "access":
                if provider == .ollama { ProfileEditorNote(enforcementDescription, symbol: "info.circle") }
                else { access }
            case "instructions":
                textField("System instructions", key: "systemPrompt", value: binding(\.systemPrompt),
                          help: "Instructions included with this agent's requests.", multiline: true)
            case "integrations":
                if provider?.supportsProfileMCP == true {
                    textField("MCP configuration file", key: "mcpConfigPath", value: binding(\.mcpConfigPath),
                              help: "Path to the existing MCP configuration. Leave blank to use the saved inline configuration.", monospaced: true)
                }
                if provider == .ollama {
                    textField("Ollama server", key: "ollamaBaseURL", value: binding(\.ollamaBaseURL),
                              help: "The Ollama server used by this agent.", monospaced: true)
                }
                ProfileEditorNote("Credentials and unlisted integration settings are preserved.", symbol: "lock")
            case "configuration":
                if provider != .codex {
                    ProfileEditorNote("This provider uses the working directory in Overview. Additional sandbox folders apply to Codex agents.")
                } else if session.lockedFields.contains("sandboxPaths") {
                    ProfileEditorNote("Sandbox folders contain protected values and are preserved when you save.", symbol: "lock")
                } else {
                    ProfileStringListEditor(title: "Additional sandbox folders", values: $draft.sandboxPaths,
                        placeholder: "/path/to/folder", addTitle: "Add folder",
                        help: "Passes these folders to the provider. Access still follows the selected permission profile.")
                }
            default:
                textField("Agent name", key: "name", value: binding(\.name), help: "The name shown in your agent list.")
                VStack(alignment: .leading, spacing: 6) {
                    Text("Provider").font(.system(size: 12, weight: .medium))
                    Text(LocalProvider.allCases.first { $0.runtimeID == draft.providerID }?.title ?? draft.providerID)
                        .font(.system(size: 13)).foregroundStyle(.secondary)
                }
                if let provider = LocalProvider.allCases.first(where: { $0.runtimeID == draft.providerID }),
                   !session.lockedFields.contains("model") {
                    ProviderModelField(provider: provider, model: binding(\.model),
                                       executable: draft.executable.trimmingCharacters(in: .whitespacesAndNewlines),
                                       ollamaBaseURL: draft.ollamaBaseURL.trimmingCharacters(in: .whitespacesAndNewlines),
                                       labelSize: 12, fieldSize: 13, maxWidth: 420)
                } else {
                    textField("Model", key: "model", value: binding(\.model), help: "Leave blank to use the provider default.")
                }
                textField("Working directory", key: "workingDirectory", value: binding(\.workingDirectory),
                          help: "The folder where this agent starts its work.", monospaced: true)
                if provider != .ollama {
                    textField("Executable", key: "executable", value: binding(\.executable),
                              help: "Leave blank to use the installed provider command.", monospaced: true)
                }
                if provider?.supportsReasoningEffort == true {
                    textField("Reasoning effort", key: "effort", value: binding(\.effort),
                              help: "Use an effort value supported by this provider, or leave blank for its default.")
                }
            }
        }.frame(maxWidth: .infinity, alignment: .leading)
    }

    private var access: some View {
        VStack(alignment: .leading, spacing: 20) {
            VStack(alignment: .leading, spacing: 8) {
                Text("Permission profile").font(.system(size: 12, weight: .medium))
                Picker("Permission profile", selection: permissionSelection) {
                    ForEach(session.permissionOptions) { option in Text(option.name).tag(option.id) }
                    if provider == .claude {
                        Divider()
                        Text("Custom rules…").tag("__custom_rules__")
                    }
                }.labelsHidden().pickerStyle(.menu).frame(maxWidth: 320, alignment: .leading)
                if customPermissions && provider == .claude {
                    Text("Changes create a separate permission profile for this agent.")
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                }
            }
            ProfileEditorNote(enforcementDescription, symbol: "info.circle")
            if provider == .claude, customPermissions, let rules = draft.permissionRules {
                Divider()
                if session.lockedFields.contains("permissionRules") {
                    ProfileEditorNote("These rules contain protected values and cannot be edited here. Choose another permission profile to replace them.", symbol: "lock")
                } else {
                    AgentPermissionRulesForm(rules: Binding(get: { draft.permissionRules ?? rules }, set: { draft.permissionRules = $0 }))
                }
            } else if provider == .claude && customPermissions {
                ProfileEditorNote("Choose an available permission profile first, then select Custom rules to refine it.", symbol: "info.circle")
            }
        }
    }

    private var permissionSelection: Binding<String> {
        Binding(get: { customPermissions && provider == .claude ? "__custom_rules__" : draft.permissionProfileID }, set: { selected in
            if selected == "__custom_rules__" {
                if draft.permissionRules == nil {
                    draft.permissionRules = session.permissionOptions.first { $0.id == draft.permissionProfileID }?.rules
                }
                customPermissions = true
            } else if let option = session.permissionOptions.first(where: { $0.id == selected }) {
                draft.permissionProfileID = option.id
                draft.permissionRules = option.rules
                customPermissions = !option.builtIn
            }
        })
    }

    private var enforcementDescription: String {
        if draft.providerID == "ollama" { return "Ollama handles text-only requests. Tool permissions do not apply." }
        if !customPermissions && draft.permissionProfileID == "full" {
            return "Full Access allows provider tools without Commands policy restrictions."
        }
        switch draft.providerID {
        case "claude": return "This provider checks folder, shell, and MCP rules for each tool request."
        case "codex_cli": return "Codex applies its provider sandbox. Individual shell and MCP rules are not enforced by Codex."
        case "claude_cli", "gemini_cli": return "For this provider, Read-only turns tools off. Other profiles allow provider tools without per-tool Commands checks."
        case "ollama": return "Ollama handles text-only requests. Tool permissions do not apply."
        default: return "Permission enforcement depends on this provider. Review its supported access controls before changing rules."
        }
    }

    private func binding(_ keyPath: WritableKeyPath<AgentProfileDraft, String>) -> Binding<String> {
        Binding(get: { draft[keyPath: keyPath] }, set: { draft[keyPath: keyPath] = $0 })
    }

    @ViewBuilder private func textField(_ title: String, key: String, value: Binding<String>, help: String,
                                       monospaced: Bool = false, multiline: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(title).font(.system(size: 12, weight: .medium))
            if session.lockedFields.contains(key) {
                ProfileEditorNote("This field contains protected values and is preserved when you save.", symbol: "lock")
            } else if multiline {
                TextEditor(text: value).font(.system(size: 13)).lineSpacing(4)
                    .scrollContentBackground(.hidden).padding(8).frame(minHeight: 240)
                    .background(CommandsStyle.muted, in: RoundedRectangle(cornerRadius: 6))
                    .accessibilityLabel(title)
            } else {
                TextField(title, text: value).textFieldStyle(.roundedBorder)
                    .font(.system(size: 13, design: monospaced ? .monospaced : .default)).accessibilityLabel(title)
            }
            Text(help).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }

    private func rulesContainProtectedValues(_ rules: AgentPermissionRules) -> Bool {
        ([rules.basedOn] + rules.allowedCwdRoots + rules.blockedPathRoots + rules.shellAllowPrefixes.flatMap { $0 }
         + rules.shellDenyPrefixes.flatMap { $0 } + rules.mcpAllowServers + rules.mcpAllowTools + rules.mcpDenyTools)
            .contains { $0.contains("[REDACTED]") }
    }
}

private struct AgentPermissionRulesForm: View {
    @Binding var rules: AgentPermissionRules
    var body: some View {
        VStack(alignment: .leading, spacing: 24) {
            VStack(alignment: .leading, spacing: 8) {
                Text("Base permissions").font(.system(size: 12, weight: .medium))
                Picker("Base permissions", selection: $rules.basedOn) {
                    Text("Read-only").tag("read-only")
                    Text("Dev Safe").tag("dev-safe")
                    Text("Full Access").tag("full")
                }.labelsHidden().pickerStyle(.menu).frame(maxWidth: 240, alignment: .leading)
                Text("Base defaults apply first. The rules below refine them.").font(.system(size: 11)).foregroundStyle(.secondary)
            }
            ProfileStringListEditor(title: "Additional allowed folders", values: $rules.allowedCwdRoots,
                placeholder: "/path/to/folder", addTitle: "Add folder", help: "The working directory remains allowed. These folders add to it.")
            ProfileStringListEditor(title: "Additional blocked folders", values: $rules.blockedPathRoots,
                placeholder: "/path/to/private/folder", addTitle: "Add blocked folder", help: "Default credential folders remain blocked.")
            Divider()
            VStack(alignment: .leading, spacing: 12) {
                Toggle("Restrict shell commands", isOn: $rules.shellAllowPrefixesEnabled).toggleStyle(.checkbox)
                    .font(.system(size: 12, weight: .medium))
                if rules.shellAllowPrefixesEnabled {
                    ProfilePrefixEditor(title: "Allowed command prefixes", prefixes: $rules.shellAllowPrefixes,
                        emptyText: "No shell commands are allowed.", wildcardHelp: "A single * allows any command.")
                } else { Text("No command allow-list. Base tool permissions and blocked commands still apply.").font(.system(size: 11)).foregroundStyle(.secondary) }
                ProfilePrefixEditor(title: "Blocked command prefixes", prefixes: $rules.shellDenyPrefixes,
                    emptyText: "No additional command prefixes are blocked.", wildcardHelp: "A single * blocks every command.")
            }
            Divider()
            VStack(alignment: .leading, spacing: 12) {
                Toggle("Restrict MCP servers", isOn: $rules.mcpAllowServersEnabled).toggleStyle(.checkbox)
                    .font(.system(size: 12, weight: .medium))
                if rules.mcpAllowServersEnabled {
                    ProfileStringListEditor(title: "Allowed MCP servers", values: $rules.mcpAllowServers,
                        placeholder: "server-name", addTitle: "Add server", help: "An empty list allows no MCP servers. Use * to allow every server.")
                } else { Text("Any MCP server may be used unless blocked by tool rules.").font(.system(size: 11)).foregroundStyle(.secondary) }
                ProfileStringListEditor(title: "Allowed MCP tools", values: $rules.mcpAllowTools,
                    placeholder: "tool-name", addTitle: "Add tool", help: "An empty list adds no tool restriction.")
                ProfileStringListEditor(title: "Blocked MCP tools", values: $rules.mcpDenyTools,
                    placeholder: "tool-name", addTitle: "Add blocked tool", help: "These tools remain unavailable even when their server is allowed.")
            }
        }
    }
}

private struct ProfileStringListEditor: View {
    let title: String
    @Binding var values: [String]
    let placeholder: String
    let addTitle: String
    let help: String
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.system(size: 12, weight: .medium))
            Group {
                ForEach(values.indices, id: \.self) { index in
                    HStack(spacing: 7) {
                        TextField(placeholder, text: Binding(get: { values.indices.contains(index) ? values[index] : "" }, set: { if values.indices.contains(index) { values[index] = $0 } }))
                            .textFieldStyle(.roundedBorder).font(.system(size: 12, design: .monospaced))
                            .accessibilityLabel("\(title), entry \(index + 1)")
                        Button { if values.indices.contains(index) { values.remove(at: index) } } label: { Image(systemName: "minus.circle").foregroundStyle(.secondary) }
                            .buttonStyle(.plain).help("Remove entry").accessibilityLabel("Remove \(title) entry \(index + 1)")
                    }
                }
                Button { values.append("") } label: { Label(addTitle, systemImage: "plus") }
                    .buttonStyle(.link).font(.system(size: 11))
            }
            Text(help).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct ProfilePrefixEditor: View {
    let title: String
    @Binding var prefixes: [[String]]
    let emptyText: String
    let wildcardHelp: String
    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            Text(title).font(.system(size: 12, weight: .medium))
            if prefixes.isEmpty { Text(emptyText).font(.system(size: 11)).foregroundStyle(.secondary) }
            ForEach(prefixes.indices, id: \.self) { index in
                VStack(alignment: .leading, spacing: 7) {
                    HStack {
                        Text("Prefix \(index + 1)").font(.system(size: 10, weight: .medium)).foregroundStyle(.secondary)
                        Spacer()
                        Button { if prefixes.indices.contains(index) { prefixes.remove(at: index) } } label: { Image(systemName: "minus.circle").foregroundStyle(.secondary) }
                            .buttonStyle(.plain).help("Remove prefix").accessibilityLabel("Remove command prefix \(index + 1)")
                    }
                    ScrollView(.horizontal) {
                        HStack(spacing: 6) {
                            ForEach((prefixes.indices.contains(index) ? prefixes[index] : []).indices, id: \.self) { argument in
                                HStack(spacing: 2) {
                                TextField(argument == 0 ? "command" : "argument", text: Binding(
                                    get: { argumentValue(index, argument) }, set: { if contains(index, argument) { prefixes[index][argument] = $0 } }))
                                    .textFieldStyle(.roundedBorder).font(.system(size: 12, design: .monospaced))
                                    .frame(width: max(90, min(190, CGFloat(argumentValue(index, argument).count * 7 + 20))))
                                    .accessibilityLabel("Prefix \(index + 1), \(argument == 0 ? "command" : "argument \(argument)")")
                                    Button { if contains(index, argument) { prefixes[index].remove(at: argument) } } label: {
                                        Image(systemName: "xmark").font(.system(size: 9)).foregroundStyle(.secondary)
                                    }.buttonStyle(.borderless).help("Remove argument").accessibilityLabel("Remove argument \(argument + 1) from prefix \(index + 1)")
                                }
                            }
                            Button { if prefixes.indices.contains(index) { prefixes[index].append("") } } label: { Image(systemName: "plus") }
                                .buttonStyle(.borderless).help("Add argument").accessibilityLabel("Add argument to prefix \(index + 1)")
                        }.padding(.bottom, 3)
                    }
                }.padding(.vertical, 3)
            }
            Button { prefixes.append([""]) } label: { Label("Add command prefix", systemImage: "plus") }
                .buttonStyle(.link).font(.system(size: 11))
            Text("Each box is one argument; spaces stay inside that argument. \(wildcardHelp)")
                .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }

    private func contains(_ index: Int, _ argument: Int) -> Bool {
        prefixes.indices.contains(index) && prefixes[index].indices.contains(argument)
    }
    private func argumentValue(_ index: Int, _ argument: Int) -> String {
        contains(index, argument) ? prefixes[index][argument] : ""
    }
}

struct ProfileEditorNote: View {
    let text: String
    var symbol = "info.circle"
    init(_ text: String, symbol: String = "info.circle") { self.text = text; self.symbol = symbol }
    var body: some View {
        Label(text, systemImage: symbol).font(.system(size: 11)).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}
