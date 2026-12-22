import AppKit
import CommandsCore
import ServiceManagement
import SwiftUI

private func copyText(_ value: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(value, forType: .string)
}

private func activateApp() { NSApp.activate(ignoringOtherApps: true) }

private struct SectionLabel: View {
    var title: String
    var count: Int? = nil
    var body: some View {
        HStack {
            Text(title.uppercased()).tracking(1.2)
            Spacer()
            if let count { Text("\(count)").monospacedDigit() }
        }
        .font(.system(size: 10, weight: .semibold))
        .foregroundStyle(.secondary)
    }
}

private struct StatusDot: View {
    var online: Bool
    var reconnecting = false
    var size: CGFloat = 6
    var body: some View {
        Circle()
            .fill(reconnecting ? Color.orange : (online ? CommandsStyle.online : Color.secondary.opacity(0.4)))
            .frame(width: size, height: size)
            .accessibilityLabel(reconnecting ? "Reconnecting" : (online ? "Online" : "Offline"))
    }
}

private struct AgentAvatar: View {
    let agent: SharedAgent
    var size: CGFloat = 34
    var body: some View {
        Text(String(agent.name.prefix(1)).uppercased())
            .font(.system(size: size * 0.40, weight: .semibold, design: .rounded))
            .foregroundStyle(CommandsStyle.accent)
            .frame(width: size, height: size)
            .background(CommandsStyle.accent.opacity(0.09), in: RoundedRectangle(cornerRadius: size * 0.28))
            .accessibilityHidden(true)
    }
}

private struct AgentRow: View {
    let agent: SharedAgent
    var selected = false
    var compact = false
    let action: () -> Void
    @State private var hovered = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Button(action: action) {
            HStack(spacing: 11) {
                if compact {
                    StatusDot(online: agent.isOnline)
                    Text(agent.name).font(.system(size: 13, weight: .medium)).lineLimit(1)
                } else {
                    AgentAvatar(agent: agent)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(agent.name).font(.system(size: 13, weight: .medium)).lineLimit(1)
                        Text(agent.isOwned ? "Your agent" : (agent.owner.isEmpty ? "Shared with you" : agent.owner))
                            .font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
                Spacer(minLength: 8)
                if compact {
                    if !agent.isOwned, !agent.owner.isEmpty {
                        Text(agent.owner).font(.system(size: 10)).foregroundStyle(.secondary)
                            .lineLimit(1).frame(maxWidth: 105, alignment: .trailing)
                    }
                    Image(systemName: agent.isOwned ? "person.badge.plus" : "arrow.up.right")
                        .font(.system(size: 11)).foregroundStyle(.tertiary)
                } else {
                    StatusDot(online: agent.isOnline)
                }
            }
            .padding(.horizontal, 10).padding(.vertical, compact ? 0 : 11)
            .frame(height: compact ? 34 : nil)
            .contentShape(Rectangle())
            .background(selected ? CommandsStyle.accent.opacity(0.10) : (hovered ? CommandsStyle.muted : .clear), in: RoundedRectangle(cornerRadius: 9))
        }
        .buttonStyle(.plain)
        .onHover { hovered = $0 }
        .animation(reduceMotion ? nil : .easeOut(duration: 0.15), value: hovered)
        .animation(reduceMotion ? nil : .easeOut(duration: 0.15), value: selected)
        .accessibilityLabel("\(agent.name), \(agent.isOnline ? "online" : "offline"), \(agent.isOwned ? "manage sharing" : "open chat")")
        .help([agent.name, agent.owner, agent.isOnline ? "Online" : "Offline"].filter { !$0.isEmpty }.joined(separator: " · "))
    }
}

struct MenuPanel: View {
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow
    @Environment(\.colorScheme) private var colorScheme
    @State private var showAccept = false
    @State private var search = ""
    @State private var showOffline = false

    private var query: String { search.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var localIDs: Set<String> { Set(model.availableLocalAgents.map(\.id)) }
    private var remoteAgents: [SharedAgent] { model.agents.filter { !localIDs.contains($0.id) } }
    private var offlineCount: Int {
        remoteAgents.filter { !$0.isOnline }.count + model.availableLocalAgents.filter {
            !model.isAgentRunning(id: $0.id) && !model.localTransitions.contains($0.id)
        }.count
    }
    private var visibleRemoteAgents: [SharedAgent] {
        remoteAgents.filter {
            (showOffline || $0.isOnline) && (query.isEmpty || $0.name.localizedCaseInsensitiveContains(query) || $0.owner.localizedCaseInsensitiveContains(query))
        }.sorted {
            if $0.isOnline != $1.isOnline { return $0.isOnline }
            return $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }
    }
    private var visibleLocalCount: Int {
        model.availableLocalAgents.filter {
            (showOffline || model.isAgentRunning(id: $0.id) || model.localTransitions.contains($0.id)) &&
                (query.isEmpty || $0.name.localizedCaseInsensitiveContains(query))
        }.count
    }
    private var listHeight: CGFloat {
        let remotes = visibleRemoteAgents
        let groups = (visibleLocalCount > 0 ? 1 : 0) + (remotes.contains { !$0.isOwned } ? 1 : 0) + (remotes.contains { $0.isOwned } ? 1 : 0)
        let contentHeight = CGFloat(visibleLocalCount + remotes.count) * 36 + CGFloat(groups) * 36 + 20
        // Leave the pinned controls visible even on smaller laptop displays.
        let available = max(160, (NSScreen.main?.visibleFrame.height ?? 800) - 280 - (model.error == nil ? 0 : 76))
        return min(available, max(160, contentHeight))
    }

    var body: some View {
        // A sheet on a menu bar panel takes the panel down when it closes, so
        // the join form is drawn over the panel, which keeps its size and place.
        panel
            .disabled(showAccept)
            .accessibilityHidden(showAccept)
            .overlay(alignment: .top) {
                if showAccept {
                    ZStack(alignment: .top) {
                        Color.black.opacity(colorScheme == .dark ? 0.5 : 0.22).contentShape(Rectangle())
                        AcceptInviteView(model: model, width: 364, padding: 22) { showAccept = false }
                            .background(CommandsStyle.surface, in: RoundedRectangle(cornerRadius: 12))
                            .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.primary.opacity(0.08)))
                            .shadow(color: .black.opacity(0.3), radius: 18, y: 8)
                            .padding(.top, 68)
                            .accessibilityAddTraits(.isModal)
                    }
                }
            }
            .frame(width: 400)
            .background(CommandsStyle.sidebar)
    }

    private var panel: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                BrandMark()
                Text("Commands.com").font(CommandsStyle.wordmark(size: 18)).foregroundStyle(CommandsStyle.accent)
                Spacer()
                if model.isBusy { ProgressView().controlSize(.small).scaleEffect(0.75) }
                else {
                    Button { Task { await model.refresh() } } label: {
                        Image(systemName: "arrow.clockwise").font(.system(size: 12))
                    }.buttonStyle(.plain).foregroundStyle(.secondary).help("Refresh agents")
                        .disabled(!model.signedIn)
                }
            }.padding(.horizontal, 18).padding(.top, 18).padding(.bottom, 16)

            if model.signedIn {
                VStack(spacing: 12) {
                    StartAgentMenu(model: model) { importing, provider in
                        model.showAgentSetup(importExisting: importing, provider: provider)
                        openWindow(id: "agent-setup"); activateApp()
                    }
                    HStack(spacing: 8) {
                        Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                        TextField("Find an agent", text: $search).textFieldStyle(.plain)
                        if !search.isEmpty {
                            Button { search = "" } label: { Image(systemName: "xmark.circle.fill") }
                                .buttonStyle(.plain).foregroundStyle(.secondary).help("Clear search")
                        }
                    }.font(.system(size: 12)).padding(9)
                        .background(CommandsStyle.muted, in: RoundedRectangle(cornerRadius: 7))
                    HStack {
                        Text("\(visibleLocalCount + visibleRemoteAgents.count) agents")
                            .foregroundStyle(.secondary).monospacedDigit()
                        Spacer()
                        Toggle("Show offline\(offlineCount > 0 ? " (\(offlineCount))" : "")", isOn: $showOffline)
                            .toggleStyle(.checkbox).fixedSize()
                    }.font(.system(size: 11))
                }.padding(.horizontal, 20).padding(.bottom, 14)
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        LocalHostingList(model: model, compact: true, query: query, showStopped: showOffline)
                        agentGroup("Shared with you", agents: visibleRemoteAgents.filter { !$0.isOwned })
                        agentGroup("Your agents", agents: visibleRemoteAgents.filter { $0.isOwned })
                        if visibleLocalCount == 0 && visibleRemoteAgents.isEmpty {
                            VStack(alignment: .leading, spacing: 8) {
                                Text(query.isEmpty ? (showOffline ? "No agents yet" : "No agents online") : "No matching agents")
                                    .font(.system(size: 13, weight: .medium))
                                Text(query.isEmpty ? "Start an agent on this Mac or show offline agents." : "Try another name or turn on Show offline.")
                                    .font(.system(size: 12)).foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }.padding(.horizontal, 10).padding(.vertical, 24)
                        }
                    }.padding(.horizontal, 12).padding(.bottom, 12)
                }.frame(height: listHeight)
                Divider()
                HStack(spacing: 10) {
                    Image(systemName: "network").foregroundStyle(CommandsStyle.accent)
                    Text("Local API").font(.system(size: 11, weight: .medium))
                    StatusDot(online: model.bridgeRunning)
                    Spacer()
                    Text(model.bridgeRunning ? ":\(String(model.port))" : "Off")
                        .font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary)
                    CopyButton(value: "http://127.0.0.1:\(model.port)")
                        .disabled(!model.bridgeRunning)
                }.padding(.horizontal, 22).padding(.vertical, 11)
            } else {
                VStack(alignment: .leading, spacing: 13) {
                    Text("Your agents.\nOne quiet place.")
                        .font(.system(size: 25, weight: .medium)).lineSpacing(2)
                    Text("Share agents, chat with your team’s agents, and connect your favorite local tools.")
                        .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    Button { Task { await model.signIn() } } label: {
                        HStack { Text("Sign in"); Spacer(); Image(systemName: "arrow.up.right") }
                            .padding(.vertical, 5)
                    }.buttonStyle(.borderedProminent).controlSize(.large).disabled(model.isBusy)
                        .padding(.top, 7)
                    if model.isSigningIn {
                        Button("Cancel sign-in") { Task { await model.cancelSignIn() } }.buttonStyle(.link)
                    }
                }.padding(.horizontal, 24).padding(.top, 8).padding(.bottom, 26)
            }
            if let error = model.error {
                ErrorNotice(message: error, dismiss: { model.error = nil }).padding(.horizontal, 16).padding(.bottom, 10)
            }
            Divider()
            HStack(spacing: 17) {
                if model.signedIn {
                    Button { openWindow(id: "chat"); activateApp() } label: { Label("All agents", systemImage: "square.grid.2x2") }
                        .font(.system(size: 11)).buttonStyle(.plain)
                    Button { showAccept = true } label: { Label("Join share", systemImage: "link") }
                        .font(.system(size: 11)).buttonStyle(.plain)
                }
                Spacer()
                Button { model.settingsSection = .general; openWindow(id: "settings"); activateApp() } label: { Image(systemName: "slider.horizontal.3") }
                    .help("Settings and activity log")
                Menu {
                    Button("Open chat") { openWindow(id: "chat"); activateApp() }
                    Divider()
                    Button("Quit Commands.com") { NSApp.terminate(nil) }.keyboardShortcut("q")
                } label: { Image(systemName: "ellipsis") }
                    .menuStyle(.borderlessButton).fixedSize()
            }.buttonStyle(.plain).foregroundStyle(.secondary)
                .padding(.horizontal, 22).padding(.vertical, 13)
        }
    }

    @ViewBuilder private func agentGroup(_ title: String, agents: [SharedAgent]) -> some View {
        if !agents.isEmpty {
            VStack(spacing: 2) {
                SectionLabel(title: title, count: agents.count).padding(.horizontal, 10).padding(.bottom, 5)
                ForEach(agents) { agent in
                    AgentRow(agent: agent, compact: true) {
                        model.selectAgent(agent)
                        openWindow(id: "chat")
                        activateApp()
                    }.contextMenu {
                        if agent.isOwned { AgentLifecycleMenuItem(model: model, agentID: agent.id) }
                        Button("Audit trail…") {
                            model.showAgentAudit(id: agent.id); openWindow(id: "agent-audit"); activateApp()
                        }
                    }
                }
            }
        }
    }
}

private struct AgentLifecycleMenuItem: View {
    @ObservedObject var model: AppModel
    let agentID: String

    var body: some View {
        if model.isHostedElsewhere(id: agentID) {
            Label("Hosted elsewhere", systemImage: "desktopcomputer")
        } else {
            let running = model.isAgentRunning(id: agentID)
            let operation = model.localOperations[agentID]
            Button {
                Task {
                    if running { await model.stopLocalAgent(id: agentID) }
                    else { await model.startAgent(id: agentID) }
                }
            } label: {
                Label(operation?.title ?? (running ? "Stop agent" : "Start agent"),
                      systemImage: operation?.systemImage ?? (running ? "stop.fill" : "play.fill"))
            }.disabled(!model.signedIn || model.isBusy || operation != nil)
        }
    }
}

private struct StartAgentMenu: View {
    @ObservedObject var model: AppModel
    /// Whether to import a profile, and the provider a new agent starts on.
    let addAgent: (Bool, LocalProvider?) -> Void

    private var stoppedAgents: [LocalAgent] {
        model.availableLocalAgents.filter {
            model.localOperations[$0.id] == .starting || (!model.isAgentRunning(id: $0.id) && model.localOperations[$0.id] != .stopping)
        }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    var body: some View {
        Menu {
            if !stoppedAgents.isEmpty {
                Section("On this Mac") {
                    ForEach(stoppedAgents) { agent in
                        Button {
                            Task { await model.startAgent(id: agent.id) }
                        } label: {
                            Label {
                                Text("\(model.localOperations[agent.id] == .starting ? "Starting" : "Start") \(agent.name)")
                            } icon: {
                                if let brand = agent.brand { Image(nsImage: brand.menuImage) } else { Image(systemName: "play.fill") }
                            }
                        }.disabled(model.localTransitions.contains(agent.id))
                    }
                }
            }
            Section("New agent") {
                ForEach(ProviderBrand.allCases) { brand in
                    Button { addAgent(false, brand.provider) } label: {
                        Label { Text("\(brand.title)…") } icon: { Image(nsImage: brand.menuImage) }
                    }
                }
            }
            Divider()
            Button { addAgent(true, nil) } label: { Label("Import existing profile…", systemImage: "square.and.arrow.down") }
        } label: {
            Label("Start an agent", systemImage: "play.fill")
                .font(.system(size: 13, weight: .semibold))
        }.menuStyle(.borderlessButton).menuIndicator(.visible)
            .foregroundStyle(CommandsStyle.accent)
            .padding(.vertical, 9).frame(maxWidth: .infinity)
            .background(CommandsStyle.accent.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            .disabled(model.isBusy || !model.signedIn)
            .help("Start a saved agent, add one that runs on Claude, Codex, Gemini or Ollama, or import a profile")
    }
}

struct WorkspaceView: View {
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow
    @State private var showAccept = false
    @State private var search = ""
    @State private var showOffline = false

    private var filtered: [SharedAgent] {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        return query.isEmpty ? model.agents : model.agents.filter { $0.name.localizedCaseInsensitiveContains(query) || $0.owner.localizedCaseInsensitiveContains(query) }
    }
    private var sharedAgents: [SharedAgent] {
        filtered.filter { !$0.isOwned }.sorted {
            if $0.isOnline != $1.isOnline { return $0.isOnline }
            return $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }
    }
    /// Offline agents stay out of the way until asked for. The open agent always shows.
    private var visibleSharedAgents: [SharedAgent] {
        sharedAgents.filter { showOffline || $0.isOnline || $0.id == model.selectedAgentID }
    }

    var body: some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 8) {
                    BrandMark(size: 26)
                    Text("Commands.com").font(CommandsStyle.wordmark(size: 15)).foregroundStyle(CommandsStyle.accent)
                }.padding(.horizontal, 20).padding(.top, 40).padding(.bottom, 24)
                HStack(spacing: 7) {
                    Image(systemName: "magnifyingglass").font(.system(size: 11)).foregroundStyle(.tertiary)
                    TextField("Find an agent", text: $search).textFieldStyle(.plain).font(.system(size: 12))
                }.padding(9).background(CommandsStyle.muted, in: RoundedRectangle(cornerRadius: 7))
                    .padding(.horizontal, 18).padding(.bottom, 12)
                StartAgentMenu(model: model) { importing, provider in
                    model.showAgentSetup(importExisting: importing, provider: provider)
                    openWindow(id: "agent-setup"); activateApp()
                }.padding(.horizontal, 18).padding(.bottom, 22)
                ScrollView {
                    VStack(spacing: 22) {
                        sidebarGroup("Shared with you", agents: visibleSharedAgents, hiddenOffline: sharedAgents.count - visibleSharedAgents.count,
                                     offline: sharedAgents.filter { !$0.isOnline }.count)
                        if model.availableLocalAgents.isEmpty || filtered.contains(where: { $0.isOwned && !model.availableLocalAgents.map(\.id).contains($0.id) }) {
                            sidebarGroup("Your agents", agents: filtered.filter { $0.isOwned && !model.availableLocalAgents.map(\.id).contains($0.id) })
                        }
                        LocalHostingList(model: model, compact: false, query: search.trimmingCharacters(in: .whitespacesAndNewlines))
                    }.padding(.horizontal, 10)
                }
                Spacer(minLength: 12)
                Button { showAccept = true } label: {
                    Label("Join a shared agent", systemImage: "link").font(.system(size: 12))
                }.buttonStyle(.plain).foregroundStyle(.secondary).padding(.horizontal, 20).padding(.bottom, 22)
                    .disabled(!model.signedIn)
                Divider().padding(.horizontal, 18)
                HStack {
                    StatusDot(online: model.bridgeRunning)
                    Text(verbatim: model.bridgeRunning ? "Local API on :\(model.port)" : "Local API offline")
                        .font(.system(size: 10, design: .monospaced)).foregroundStyle(.secondary)
                    Spacer()
                    Button { model.settingsSection = .general; openWindow(id: "settings"); activateApp() } label: { Image(systemName: "gearshape") }
                        .buttonStyle(.plain).foregroundStyle(.secondary).help("Settings and activity log")
                }.padding(.horizontal, 20).padding(.vertical, 18)
            }.frame(width: 235).background(CommandsStyle.sidebar)
            Divider()
            VStack(spacing: 0) {
                if let error = model.error {
                    ErrorNotice(message: error, dismiss: { model.error = nil }).padding(16)
                }
                if let agent = model.selectedAgent {
                    if agent.isOwned { ShareManagementView(model: model, agent: agent).id(agent.id) }
                    else { ChatView(model: model, agent: agent).id(agent.id) }
                } else {
                    emptyWorkspace
                }
            }.frame(maxWidth: .infinity, maxHeight: .infinity).background(CommandsStyle.surface)
        }.frame(minWidth: 760, minHeight: 560)
            .sheet(isPresented: $showAccept) { AcceptInviteView(model: model) { showAccept = false } }
    }

    private var emptyWorkspace: some View {
        VStack(spacing: 16) {
            BrandMark(size: 54)
            Text(model.signedIn ? "Choose an agent" : "Welcome to Commands.com")
                .font(.system(size: 24, weight: .medium))
            Text(model.signedIn ? "Start a conversation or manage who can use your agents." : "Sign in to share your agents and find the agents shared with you.")
                .font(.system(size: 13)).foregroundStyle(.secondary).multilineTextAlignment(.center).frame(maxWidth: 300)
            if !model.signedIn {
                Button("Sign in") { Task { await model.signIn() } }.buttonStyle(.borderedProminent).disabled(model.isBusy)
                if model.isSigningIn { Button("Cancel sign-in") { Task { await model.cancelSignIn() } } }
            } else if model.agents.isEmpty {
                Button("Refresh agents") { Task { await model.refresh() } }.disabled(model.isBusy)
            }
        }.frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    /// `offline` counts the group's offline agents; `hiddenOffline` those not shown right now.
    private func sidebarGroup(_ title: String, agents: [SharedAgent], hiddenOffline: Int = 0, offline: Int = 0) -> some View {
        VStack(spacing: 5) {
            SectionLabel(title: title, count: agents.count).padding(.horizontal, 10).padding(.bottom, 5)
            ForEach(agents) { agent in
                AgentRow(agent: agent, selected: model.selectedAgentID == agent.id) { model.selectAgent(agent) }
                    .contextMenu {
                        if agent.isOwned { AgentLifecycleMenuItem(model: model, agentID: agent.id) }
                        Button("Audit trail…") {
                            model.showAgentAudit(id: agent.id); openWindow(id: "agent-audit"); activateApp()
                        }
                    }
            }
            if agents.isEmpty {
                Text(hiddenOffline > 0 ? "No one online right now" : (search.isEmpty ? "No agents yet" : "No matches"))
                    .font(.system(size: 11)).foregroundStyle(.tertiary)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 10).padding(.vertical, 7)
            }
            if hiddenOffline > 0 || (showOffline && offline > 0) {
                Button { showOffline.toggle() } label: {
                    HStack(spacing: 6) {
                        Image(systemName: showOffline ? "chevron.up" : "chevron.down").font(.system(size: 8, weight: .semibold))
                        Text(showOffline ? "Hide offline" : "Show \(hiddenOffline) offline")
                        Spacer()
                    }.font(.system(size: 11)).padding(.horizontal, 10).padding(.vertical, 7).contentShape(Rectangle())
                }.buttonStyle(.plain).foregroundStyle(.secondary)
                    .accessibilityLabel(showOffline ? "Hide offline agents" : "Show \(hiddenOffline) offline agents")
            }
        }
    }
}

private struct ChatView: View {
    @Environment(\.openWindow) private var openWindow
    @ObservedObject var model: AppModel
    let agent: SharedAgent
    @FocusState private var composerFocused: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private var canSend: Bool {
        !model.isSending && model.signedIn && agent.isOnline &&
        !model.draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 11) {
                AgentAvatar(agent: agent, size: 32)
                VStack(alignment: .leading, spacing: 4) {
                    Text(agent.name).font(.system(size: 14, weight: .semibold))
                    HStack(spacing: 5) {
                        StatusDot(online: agent.isOnline)
                        Text(agent.isOnline ? "Online" : "Offline")
                        Text("·")
                        Text(agent.owner.isEmpty ? "Shared agent" : agent.owner).lineLimit(1)
                    }.font(.system(size: 10)).foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    model.showAgentAudit(id: agent.id); openWindow(id: "agent-audit"); activateApp()
                } label: { Image(systemName: "clock.arrow.circlepath") }
                    .buttonStyle(.plain).foregroundStyle(.secondary).help("View agent audit trail")
                Button { model.newChat(); composerFocused = true } label: { Image(systemName: "square.and.pencil") }
                    .buttonStyle(.plain).foregroundStyle(.secondary).help("New conversation").keyboardShortcut("n")
            }.padding(.horizontal, 28).padding(.top, 30).padding(.bottom, 20)
            Divider()

            if model.messages.isEmpty {
                VStack(alignment: .leading, spacing: 14) {
                    Spacer()
                    Text(agent.isOnline ? "Talk to \(agent.name)." : "\(agent.name) is offline.")
                        .font(.system(size: 29, weight: .medium)).tracking(-0.6)
                    Text(agent.isOnline ? "Send a message to get started." : "Write a draft now and send it when the host reconnects.")
                        .font(.system(size: 14)).foregroundStyle(.secondary)
                    Spacer()
                }.frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 42)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 30) {
                            ForEach(model.messages) { message in
                                VStack(alignment: .leading, spacing: 9) {
                                    HStack(spacing: 8) {
                                        Text(message.role == "user" ? "You" : agent.name)
                                            .font(.system(size: 11, weight: .semibold))
                                            .foregroundStyle(message.role == "user" ? Color.secondary : CommandsStyle.accent)
                                        if message.role != "user" && model.isSending && message.id == model.messages.last?.id {
                                            ProgressView().controlSize(.mini).scaleEffect(0.7)
                                        }
                                    }
                                    Text(message.content.isEmpty ? "Thinking…" : message.content)
                                        .font(.system(size: 14)).lineSpacing(6)
                                        .foregroundStyle(message.content.isEmpty ? .secondary : .primary)
                                        .textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                                }.id(message.id)
                            }
                            Color.clear.frame(height: 1).id("end")
                        }.padding(.horizontal, 36).padding(.vertical, 30)
                    }
                    .onChange(of: model.messages.last?.content) { _, _ in
                        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.16)) { proxy.scrollTo("end", anchor: .bottom) }
                    }
                    .onChange(of: model.messages.count) { _, _ in proxy.scrollTo("end", anchor: .bottom) }
                }
            }

            VStack(spacing: 10) {
                HStack(alignment: .bottom, spacing: 12) {
                    TextField("Message \(agent.name)…", text: $model.draft, axis: .vertical)
                        .font(.system(size: 14)).textFieldStyle(.plain).lineLimit(1...7)
                        .focused($composerFocused).onSubmit { if canSend { Task { await model.send() } } }
                        .padding(.vertical, 8)
                    if model.isSending {
                        Button { model.cancel() } label: { Image(systemName: "stop.fill").font(.system(size: 12)).frame(width: 31, height: 31) }
                            .buttonStyle(.bordered).clipShape(RoundedRectangle(cornerRadius: 8)).help("Stop response")
                    } else {
                        Button { Task { await model.send() } } label: { Image(systemName: "arrow.up").font(.system(size: 14, weight: .semibold)).frame(width: 25, height: 25) }
                            .buttonStyle(.borderedProminent).clipShape(RoundedRectangle(cornerRadius: 8))
                            .disabled(!canSend)
                            .help("Send message")
                    }
                }.padding(12).background(CommandsStyle.muted, in: RoundedRectangle(cornerRadius: 13))
                HStack(spacing: 5) {
                    Image(systemName: agent.isOnline ? "lock.shield" : "wifi.slash").font(.system(size: 9))
                    Text(agent.isOnline ? "Encrypted in transit · Conversation recorded in your audit trail" : "Offline · Send your draft when the host reconnects.")
                        .font(.system(size: 10))
                    Spacer()
                }.foregroundStyle(.tertiary).padding(.horizontal, 3)
            }.padding(.horizontal, 28).padding(.bottom, 22).padding(.top, 10)
        }
    }
}

private struct ShareManagementView: View {
    @Environment(\.openWindow) private var openWindow
    @ObservedObject var model: AppModel
    let agent: SharedAgent
    @State private var email = ""
    @State private var loadingGrants = true
    @State private var showEnded = false

    private var currentGrants: [ShareGrant] { model.grants.filter { !$0.hasEnded } }
    private var endedGrants: [ShareGrant] { model.grants.filter(\.hasEnded) }
    /// "revoked", "expired", or both, as the hidden rows actually are.
    private var endedKinds: String {
        let kinds = Set(endedGrants.map { $0.status.lowercased() })
        return kinds.count == 1 ? kinds.first! : "revoked and expired"
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 28) {
                HStack(spacing: 13) {
                    AgentAvatar(agent: agent, size: 44)
                    VStack(alignment: .leading, spacing: 5) {
                        Text(agent.name).font(.system(size: 23, weight: .medium))
                        HStack(spacing: 6) {
                            if model.localOperations[agent.id] != nil { Image(systemName: "clock") }
                            else {
                                StatusDot(online: model.isAgentOnline(id: agent.id),
                                          reconnecting: model.isAgentReconnecting(id: agent.id), size: 7)
                            }
                            Text(model.agentStatusTitle(id: agent.id))
                        }.font(.system(size: 10)).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if !model.availableLocalAgents.contains(where: { $0.id == agent.id }) {
                        Button {
                            model.showAgentAudit(id: agent.id); openWindow(id: "agent-audit"); activateApp()
                        } label: { Image(systemName: "clock.arrow.circlepath") }
                            .buttonStyle(.plain).help("View agent audit trail")
                    }
                    LocalAgentRunButton(model: model, agentID: agent.id, prominent: true)
                }
                if model.availableLocalAgents.contains(where: { $0.id == agent.id }) {
                    HStack(spacing: 18) {
                        if model.availableLocalAgents.first(where: { $0.id == agent.id })?.usesExistingIdentity == true {
                            Button { model.showSourceProfile(id: agent.id); openWindow(id: "agent-profile"); activateApp() } label: {
                                Label("Open original profile", systemImage: "doc.text")
                            }
                        } else {
                            Button {
                                model.showAgentConfiguration(id: agent.id)
                                openWindow(id: "agent-setup"); activateApp()
                            } label: {
                                Label("Configure agent", systemImage: "slider.horizontal.3")
                            }.disabled(model.isBusy || model.localTransitions.contains(agent.id) || !model.signedIn)
                        }
                        Button { model.showAgentAudit(id: agent.id); openWindow(id: "agent-audit"); activateApp() } label: {
                            Label("Agent audit trail", systemImage: "clock.arrow.circlepath")
                        }
                    }.buttonStyle(.plain).font(.system(size: 11)).foregroundStyle(CommandsStyle.accent)
                }
                VStack(alignment: .leading, spacing: 10) {
                    Text("Share your agent").font(.system(size: 16, weight: .semibold))
                    Text("Create an invite for someone to use this agent through your connected gateway.")
                        .font(.system(size: 13)).foregroundStyle(.secondary)
                    HStack {
                        TextField("Email address", text: $email).textFieldStyle(.roundedBorder)
                            .onSubmit { createInvite() }
                        Button("Create invite") { createInvite() }.buttonStyle(.borderedProminent)
                            .disabled(email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.isBusy || !model.signedIn)
                    }.padding(.top, 5)
                    if let url = model.inviteURL {
                        HStack(spacing: 10) {
                            Image(systemName: "checkmark.circle.fill").foregroundStyle(CommandsStyle.accent)
                            Text("Invite ready").font(.system(size: 12))
                            Spacer()
                            CopyButton(value: url.absoluteString, label: "Copy link")
                        }.padding(.vertical, 10)
                        Text(url.absoluteString).font(.system(size: 10, design: .monospaced)).foregroundStyle(.secondary)
                            .textSelection(.enabled).lineLimit(3)
                    }
                }
                Divider()
                VStack(alignment: .leading, spacing: 16) {
                    HStack {
                        Text("People with access").font(.system(size: 14, weight: .semibold))
                        Spacer()
                        if loadingGrants { ProgressView().controlSize(.mini) }
                        else {
                            Button {
                                loadingGrants = true
                                Task { await model.loadGrants(agent: agent); loadingGrants = false }
                            } label: { Image(systemName: "arrow.clockwise") }
                                .buttonStyle(.plain).help("Refresh access")
                        }
                    }
                    if let error = model.grantsLoadError, !loadingGrants {
                        Label("Access could not be loaded: \(error)", systemImage: "exclamationmark.triangle")
                            .font(.system(size: 12)).foregroundStyle(.secondary)
                    } else if currentGrants.isEmpty && !loadingGrants && model.grantsLoaded {
                        Text("No one has access right now.").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 10)
                    }
                    ForEach(currentGrants) { grant in
                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(grant.email).font(.system(size: 13))
                                Text(grant.status.capitalized).font(.system(size: 11)).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Revoke", role: .destructive) { Task { await model.revokeGrant(id: grant.id) } }
                                .buttonStyle(.borderless).font(.system(size: 12)).disabled(model.isBusy || grant.status != "active")
                        }.padding(.vertical, 6)
                    }
                    // People whose access has ended stay out of the list until asked for.
                    if !endedGrants.isEmpty {
                        Button { showEnded.toggle() } label: {
                            HStack(spacing: 6) {
                                Image(systemName: showEnded ? "chevron.down" : "chevron.right").font(.system(size: 9, weight: .semibold))
                                    .frame(width: 10)
                                Text(showEnded ? "Hide \(endedKinds)" : "Show \(endedKinds) (\(endedGrants.count))")
                            }.font(.system(size: 12)).contentShape(Rectangle())
                        }.buttonStyle(.plain).foregroundStyle(.secondary).padding(.top, 2)
                        if showEnded {
                            ForEach(endedGrants) { grant in
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(grant.email).font(.system(size: 13)).foregroundStyle(.secondary)
                                    Text(grant.status.capitalized).font(.system(size: 11)).foregroundStyle(.tertiary)
                                }.padding(.vertical, 6).padding(.leading, 16)
                            }
                        }
                    }
                }
                VStack(alignment: .leading, spacing: 5) {
                    Text("The agent’s host must stay online to respond.").foregroundStyle(.secondary)
                    Button("View sharing and access changes in the activity log") {
                        model.settingsSection = .activity
                        openWindow(id: "settings"); activateApp()
                    }.buttonStyle(.link)
                }.font(.system(size: 11))
            }.padding(.horizontal, 36).padding(.vertical, 42)
        }.task { await model.loadGrants(agent: agent); loadingGrants = false }
    }

    private func createInvite() {
        guard model.signedIn, !model.isBusy, !email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        Task { await model.createInvite(agent: agent, email: email.trimmingCharacters(in: .whitespacesAndNewlines)) }
    }
}

private struct AcceptInviteView: View {
    @ObservedObject var model: AppModel
    var width: CGFloat = 410
    var padding: CGFloat = 28
    /// Closes this form and nothing else. The owner decides how it was shown.
    let onClose: () -> Void
    @State private var value = ""
    @FocusState private var linkFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 17) {
            Label("Join a shared agent", systemImage: "link").font(.system(size: 19, weight: .semibold))
            Text("Paste the invite link you received.").font(.system(size: 12)).foregroundStyle(.secondary)
            TextField("Invite link or token", text: $value).textFieldStyle(.roundedBorder).focused($linkFocused)
            if let error = model.error { Text(error).font(.system(size: 11)).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            HStack {
                Spacer()
                Button("Cancel") { onClose() }.keyboardShortcut(.cancelAction)
                Button("Join agent") {
                    Task {
                        if await model.acceptInvite(value: value) { onClose() }
                    }
                }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                    .disabled(value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.isBusy || !model.signedIn)
            }
        }.padding(padding).frame(width: width)
            .onAppear { linkFocused = true }
    }
}

struct SettingsView: View {
    static let width: CGFloat = 600
    /// Tall enough for General to show whole wherever the screen allows it.
    static var height: CGFloat { min(700, max(480, (NSScreen.main?.visibleFrame.height ?? 800) - 80)) }
    /// The gap between the content and the window edge. Scroll bars sit at the
    /// edge, so they never touch what is being scrolled.
    private static let inset: CGFloat = 28

    @ObservedObject var model: AppModel
    @State private var portText = ""
    @State private var launchAtLogin = SMAppService.mainApp.status == .enabled
    @State private var loginError: String?
    @State private var applyingGateway = false
    @State private var applyingPort = false
    @State private var gatewayFeedback: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 9) {
                    BrandMark(size: 30)
                    Text("Commands.com").font(CommandsStyle.wordmark(size: 20)).foregroundStyle(CommandsStyle.accent)
                    Spacer()
                }
                Picker("Settings section", selection: $model.settingsSection) {
                    Text("General").tag(SettingsSection.general)
                    Text("Activity log").tag(SettingsSection.activity)
                }.pickerStyle(.segmented).labelsHidden()
                if let error = model.error { ErrorNotice(message: error, dismiss: { model.error = nil }) }
            }.padding(.horizontal, Self.inset).padding(.top, 26).padding(.bottom, 18)
            if model.settingsSection == .general {
                ScrollView {
                    generalSettings.padding(.horizontal, Self.inset).padding(.top, 2).padding(.bottom, 24)
                }.scrollBounceBehavior(.basedOnSize)
            } else { activityLog.task { await model.refreshAudit() } }
        }.frame(width: Self.width, height: Self.height)
            .background(CommandsStyle.surface)
            .onAppear { portText = String(model.port) }
    }

    private var generalSettings: some View {
        VStack(alignment: .leading, spacing: 14) {
            SettingsCard {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Gateway").font(.system(size: 13, weight: .medium))
                    HStack {
                        TextField("https://api.commands.com", text: $model.gatewayURL)
                            .textFieldStyle(.roundedBorder).font(.system(size: 12))
                            .disabled(applyingGateway)
                            .onChange(of: model.gatewayURL) { _, _ in gatewayFeedback = nil }
                        Button(applyingGateway ? "Applying…" : "Apply") {
                            applyingGateway = true; gatewayFeedback = nil
                            let requested = model.gatewayURL.trimmingCharacters(in: .whitespacesAndNewlines)
                                .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
                            Task {
                                await model.applyGateway()
                                applyingGateway = false
                                if model.error == nil && model.connectedGatewayURL == requested {
                                    gatewayFeedback = model.signedIn ? "Gateway updated." : "Gateway updated. Sign in to connect."
                                } else if ProcessInfo.processInfo.arguments.contains("--preview") {
                                    gatewayFeedback = "Preview mode keeps the gateway unchanged."
                                }
                            }
                        }.disabled(model.isBusy || applyingGateway || applyingPort ||
                                   model.gatewayURL.trimmingCharacters(in: .whitespacesAndNewlines) == model.connectedGatewayURL)
                    }
                    Text("Active: \(model.connectedGatewayURL)")
                        .font(.system(size: 10, design: .monospaced)).foregroundStyle(.secondary)
                        .textSelection(.enabled).lineLimit(2)
                    Text("Use commands.com or your own HTTPS gateway. Local development gateways can use HTTP on localhost.")
                        .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    if let gatewayFeedback {
                        Text(gatewayFeedback).font(.system(size: 11)).foregroundStyle(CommandsStyle.accent)
                    }
                }
                Divider()
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Gateway account").font(.system(size: 13, weight: .medium))
                        Text(model.signedIn ? "Signed in" : "Not connected").font(.system(size: 12)).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(model.signedIn ? "Sign out" : "Sign in") {
                        Task { if model.signedIn { await model.signOut() } else { await model.signIn() } }
                    }.disabled(model.isBusy || applyingGateway || applyingPort)
                    if model.isSigningIn { Button("Cancel") { Task { await model.cancelSignIn() } } }
                }
            }
            SettingsCard {
                HStack(spacing: 6) {
                    Text("Local Ollama API").font(.system(size: 13, weight: .medium))
                    Spacer()
                    StatusDot(online: model.bridgeRunning)
                    Text(model.bridgeRunning ? "Running" : "Stopped").font(.system(size: 11)).foregroundStyle(.secondary)
                }
                Text("Use agents shared with you in apps that support Ollama. Set their Ollama server address to:")
                    .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Text(verbatim: "http://127.0.0.1:\(model.port)").font(.system(size: 12, design: .monospaced)).textSelection(.enabled)
                    Spacer()
                    CopyButton(value: "http://127.0.0.1:\(model.port)")
                        .disabled(!model.bridgeRunning)
                }.padding(.horizontal, 11).padding(.vertical, 8)
                    .background(CommandsStyle.surface, in: RoundedRectangle(cornerRadius: 7))
                HStack {
                    Text("Port").font(.system(size: 12))
                    TextField("11435", text: $portText).frame(width: 80).textFieldStyle(.roundedBorder).disabled(applyingPort)
                    Button(applyingPort ? "Applying…" : "Apply") {
                        guard let port = UInt16(portText), port > 1023 else { return }
                        applyingPort = true
                        Task {
                            await model.restartBridge(on: port)
                            if model.bridgeRunning, model.port == port { portText = String(model.port) }
                            applyingPort = false
                        }
                    }.disabled(model.isBusy || applyingGateway || applyingPort || (UInt16(portText).map { $0 <= 1023 } ?? true))
                    Spacer()
                }
                Text("Only this Mac can connect. Model names use commands/<agent-id>.")
                    .font(.system(size: 10)).foregroundStyle(.tertiary)
            }
            SettingsCard {
                HStack {
                    Text("Launch at login").font(.system(size: 13, weight: .medium))
                    Spacer()
                    Toggle("Launch at login", isOn: Binding(get: { launchAtLogin }, set: { enabled in
                        do {
                            if enabled { try SMAppService.mainApp.register() }
                            else { try SMAppService.mainApp.unregister() }
                            loginError = nil
                        } catch {
                            loginError = error.localizedDescription
                        }
                        launchAtLogin = SMAppService.mainApp.status == .enabled
                    })).labelsHidden().toggleStyle(.switch).controlSize(.small)
                        .disabled(ProcessInfo.processInfo.arguments.contains("--preview"))
                }
                if let loginError { Text(loginError).font(.system(size: 10)).foregroundStyle(.red) }
            }
            Text("Commands Menu · macOS native")
                .font(.system(size: 10)).foregroundStyle(.tertiary).padding(.top, 4)
        }
    }

    private var activityLog: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("Recent activity").font(.system(size: 13, weight: .medium))
                    Spacer()
                    Button { Task { await model.refreshAudit() } } label: { Image(systemName: "arrow.clockwise") }
                        .buttonStyle(.plain).help("Refresh activity")
                }
                Text("Recent sharing, access and API events on this Mac. Open an agent’s audit trail to read conversations.")
                    .font(.system(size: 11)).foregroundStyle(.secondary)
            }.padding(.horizontal, Self.inset).padding(.bottom, 14)
            Divider()
            if model.auditEvents.isEmpty {
                VStack(spacing: 10) {
                    Image(systemName: "clock.arrow.circlepath").font(.system(size: 25)).foregroundStyle(.tertiary)
                    Text("No activity yet").font(.system(size: 13)).foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                // The list runs edge to edge; its rows keep the window's inset.
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(model.auditEvents) { event in
                            VStack(alignment: .leading, spacing: 7) {
                                HStack {
                                    Text(event.kind.replacingOccurrences(of: ".", with: " ").replacingOccurrences(of: "_", with: " ").capitalized)
                                        .font(.system(size: 12, weight: .medium))
                                    Spacer()
                                    Text(event.source.rawValue.uppercased()).font(.system(size: 9, weight: .medium, design: .monospaced)).foregroundStyle(.tertiary)
                                }
                                Text(event.detail).font(.system(size: 11)).foregroundStyle(.secondary).textSelection(.enabled)
                                Text(event.timestamp).font(.system(size: 9, design: .monospaced)).foregroundStyle(.tertiary)
                                AuditEventDetails(event: event)
                            }.padding(.vertical, 13)
                            if event.id != model.auditEvents.last?.id { Divider() }
                        }
                    }.padding(.horizontal, Self.inset)
                }
            }
            Divider()
            HStack {
                Button {
                    NSWorkspace.shared.activateFileViewerSelecting([AuditStore.defaultURL])
                } label: { Label("Show log in Finder", systemImage: "folder") }
                    .buttonStyle(.plain).font(.system(size: 11))
                    .disabled(!FileManager.default.fileExists(atPath: AuditStore.defaultURL.path))
                Spacer()
                Text("JSONL · Append-only").font(.system(size: 10)).foregroundStyle(.tertiary)
            }.padding(.horizontal, Self.inset).padding(.vertical, 14)
        }
    }
}

/// One group of related settings.
private struct SettingsCard<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 13) { content }
            .padding(16).frame(maxWidth: .infinity, alignment: .leading)
            .background(CommandsStyle.muted.opacity(0.7), in: RoundedRectangle(cornerRadius: 10))
    }
}

private struct AuditEventDetails: View {
    let event: AuditEvent

    var body: some View {
        DisclosureGroup {
            ScrollView {
                VStack(alignment: .leading, spacing: 13) {
                    auditField("Event", value: event.id)
                    if let id = event.requestID { auditField("Request", value: id) }
                    if let id = event.agentID { auditField("Agent", value: id) }
                    ForEach(event.metadata.keys.sorted(), id: \.self) { key in
                        if key == "messages", let data = event.metadata[key]?.data(using: .utf8),
                           let messages = try? JSONDecoder().decode([ChatMessage].self, from: data) {
                            ForEach(Array(messages.enumerated()), id: \.offset) { _, message in
                                auditField(message.role.capitalized, value: message.content, monospaced: false)
                            }
                        } else if let value = event.metadata[key] {
                            auditField(key.replacingOccurrences(of: "_", with: " ").capitalized,
                                       value: value, monospaced: key != "content" && key != "prompt")
                        }
                    }
                    if !event.hash.isEmpty { auditField("Record hash", value: event.hash) }
                }.frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 10).padding(.trailing, 16)
            }.frame(height: 220)
        } label: {
            Text("Request details").font(.system(size: 10)).foregroundStyle(.secondary)
        }
    }

    private func auditField(_ title: String, value: String, monospaced: Bool = true) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title).font(.system(size: 10, weight: .medium)).foregroundStyle(.secondary)
            Text(value).font(.system(size: 11, design: monospaced ? .monospaced : .default))
                .lineSpacing(3).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct CopyButton: View {
    let value: String
    var label: String? = nil
    @State private var copied = false
    var body: some View {
        Button {
            copyText(value)
            copied = true
            Task { try? await Task.sleep(for: .seconds(1.5)); copied = false }
        } label: {
            HStack(spacing: 5) {
                Image(systemName: copied ? "checkmark" : "doc.on.doc")
                if let label { Text(copied ? "Copied" : label) }
            }.font(.system(size: 11))
        }.buttonStyle(.plain).foregroundStyle(copied ? CommandsStyle.accent : Color.secondary)
            .help(copied ? "Copied" : "Copy").accessibilityLabel(label ?? "Copy address")
    }
}

private struct ErrorNotice: View {
    let message: String
    let dismiss: () -> Void
    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.circle").foregroundStyle(.red)
            Text(message).font(.system(size: 11)).lineLimit(4).fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled).help(message)
            Spacer(minLength: 0)
            Button(action: dismiss) { Image(systemName: "xmark").font(.system(size: 9)) }.buttonStyle(.plain).help("Dismiss error")
        }.foregroundStyle(.secondary)
    }
}


private struct LocalHostingList: View {
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow
    var compact: Bool
    var query = ""
    var showStopped = true

    private var visibleAgents: [LocalAgent] {
        model.availableLocalAgents.filter {
            (showStopped || model.isAgentRunning(id: $0.id) || model.localTransitions.contains($0.id)) &&
                (query.isEmpty || $0.name.localizedCaseInsensitiveContains(query))
        }.sorted {
            let firstRunning = model.isAgentRunning(id: $0.id)
            let secondRunning = model.isAgentRunning(id: $1.id)
            if firstRunning != secondRunning { return firstRunning }
            return $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }
    }

    var body: some View {
        if !visibleAgents.isEmpty {
            VStack(alignment: .leading, spacing: compact ? 2 : 8) {
                SectionLabel(title: "On this Mac", count: visibleAgents.count)
                    .padding(.horizontal, 10).padding(.bottom, compact ? 5 : 0)
                ForEach(visibleAgents) { agent in
                    HStack(spacing: 9) {
                        Button {
                            model.selectAgent(SharedAgent(id: agent.id, name: agent.name,
                                                          status: model.isAgentOnline(id: agent.id) ? "online" : "offline", role: "owner"))
                            openWindow(id: "chat")
                            activateApp()
                        } label: {
                            HStack(spacing: compact ? 11 : 9) {
                                if compact {
                                    StatusDot(online: model.isAgentOnline(id: agent.id), reconnecting: model.isAgentReconnecting(id: agent.id))
                                    Text(agent.name).font(.system(size: 13, weight: .medium)).lineLimit(1)
                                    if model.isAgentReconnecting(id: agent.id) {
                                        Text("Reconnecting…").font(.system(size: 10)).foregroundStyle(.secondary).lineLimit(1)
                                    }
                                } else {
                                    if let brand = agent.brand { ProviderIcon(brand: brand, size: 18) }
                                    else { Image(systemName: "desktopcomputer").font(.system(size: 13)).foregroundStyle(.secondary) }
                                    VStack(alignment: .leading, spacing: 4) {
                                        Text(agent.name).font(.system(size: 12, weight: .medium)).lineLimit(1)
                                        Text("\(agent.providerTitle) · \(model.agentStatusTitle(id: agent.id))")
                                            .font(.system(size: 10)).foregroundStyle(.secondary).lineLimit(1)
                                    }
                                }
                            }.frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
                        }.buttonStyle(.plain).disabled(!model.signedIn)
                            .help("\(agent.name) · \(agent.providerTitle)")
                        LocalAgentRunButton(model: model, agentID: agent.id, compact: true)
                    }.padding(.horizontal, 10).padding(.vertical, compact ? 0 : 8)
                        .frame(height: compact ? 34 : nil)
                        .contentShape(Rectangle())
                        .contextMenu {
                            AgentLifecycleMenuItem(model: model, agentID: agent.id)
                            Divider()
                            if agent.usesExistingIdentity {
                                Button("Open original profile") { model.showSourceProfile(id: agent.id); openWindow(id: "agent-profile"); activateApp() }
                            } else {
                                Button("Configure agent…") {
                                    model.showAgentConfiguration(id: agent.id)
                                    openWindow(id: "agent-setup"); activateApp()
                                }
                                    .disabled(model.isBusy || model.localTransitions.contains(agent.id))
                            }
                            Button("Open agent audit trail") { model.showAgentAudit(id: agent.id); openWindow(id: "agent-audit"); activateApp() }
                        }
                }
            }
        }
    }
}

private struct LocalAgentRunButton: View {
    @ObservedObject var model: AppModel
    let agentID: String
    var compact = false
    var prominent = false

    private var running: Bool { model.isAgentRunning(id: agentID) }
    private var pending: Bool { model.localTransitions.contains(agentID) }
    private var title: String {
        if let operation = model.localOperations[agentID] { return operation.title }
        return running ? (compact ? "Stop" : "Stop agent") : (compact ? "Start" : "Start agent")
    }

    var body: some View {
        Group {
            if model.isHostedElsewhere(id: agentID) {
                Text(compact ? "Remote" : "Hosted elsewhere")
                    .font(.system(size: 11)).foregroundStyle(.secondary)
                    .help("Manage this agent on the Mac where it is running.")
            } else if prominent { control.buttonStyle(.borderedProminent) }
            else { control.buttonStyle(.borderless).foregroundStyle(CommandsStyle.accent) }
        }.controlSize(.small)
    }

    private var control: some View {
        Button {
            Task {
                if running { await model.stopLocalAgent(id: agentID) }
                else { await model.startAgent(id: agentID) }
            }
        } label: {
            HStack(spacing: 5) {
                if pending { ProgressView().controlSize(.mini) }
                else if !compact { Image(systemName: running ? "stop.fill" : "play.fill") }
                Text(title).lineLimit(1).fixedSize()
            }.font(.system(size: compact ? 11 : 12, weight: .medium))
        }.disabled(pending || model.isBusy || !model.signedIn)
            .help(model.localOperations[agentID]?.title ?? (running ? "Stop this agent and take it offline" : "Start this agent and make it available to your shares"))
            .accessibilityLabel("\(title) · \(model.availableLocalAgents.first { $0.id == agentID }?.name ?? "agent")")
    }
}

/// What the setup form knows about one provider's models.
enum ProviderCatalogState: Equatable {
    case loading
    case loaded(ProviderModelCatalog)
    case failed(String)
}

/// Remembers each provider's model list while the app runs, so reopening the
/// setup form does not launch every provider tool again.
@MainActor
final class ProviderCatalogStore: ObservableObject {
    static let shared = ProviderCatalogStore()

    typealias Key = ProviderCatalogRequest

    @Published private(set) var states: [Key: ProviderCatalogState] = [:]
    @Published private(set) var checking: Set<Key> = []
    /// Where each provider's tool was found. An empty path means it was not.
    @Published private(set) var tools: [ProviderBrand: String] = [:]
    private var loadedAt: [Key: Date] = [:]

    /// Asks the provider unless it answered in the last ten minutes.
    func load(_ key: Key, userInitiated: Bool = false) {
        guard userInitiated || !key.requiresExplicitLookup else { return }
        guard !checking.contains(key) else { return }
        if !userInitiated, let at = loadedAt[key], Date().timeIntervalSince(at) < 600 { return }
        // A list that is already showing stays up while it refreshes.
        if case .loaded = states[key] {} else { states[key] = .loading }
        checking.insert(key)
        Task {
            let state: ProviderCatalogState
            do {
                guard let result = try await key.lookup(userInitiated: userInitiated) else {
                    states[key] = nil; checking.remove(key); return
                }
                state = .loaded(result)
            } catch { state = .failed(error.localizedDescription) }
            states[key] = state
            if case .loaded = state { loadedAt[key] = Date() } else { loadedAt[key] = nil }
            checking.remove(key)
        }
    }

    func findTools() {
        Task {
            let found = await Task.detached(priority: .userInitiated) {
                Dictionary(uniqueKeysWithValues: ProviderBrand.allCases.filter { $0 != .ollama }.map {
                    ($0, ProviderModelDiscovery.installedExecutable(provider: $0.provider) ?? "")
                })
            }.value
            if tools != found { tools = found }
        }
    }
}

/// The Model field of agent setup and of the profile editor: the list the
/// provider's own tool reports, the provider's default, or a name typed by hand.
struct ProviderModelField: View {
    /// Picker tag for a model name the owner types.
    private static let other = "\u{1}other"

    let provider: LocalProvider
    @Binding var model: String
    var executable = ""
    var ollamaBaseURL = "http://127.0.0.1:11434"
    var labelSize: CGFloat = 11
    var fieldSize: CGFloat = 12
    var maxWidth: CGFloat = .infinity
    /// Runs when the owner picks or types a model, not when a form fills one in.
    var onChoice: () -> Void = {}
    @ObservedObject private var catalogs = ProviderCatalogStore.shared
    @State private var typing = false

    private var key: ProviderCatalogStore.Key {
        .init(provider: provider, executable: executable, ollamaBaseURL: ollamaBaseURL.isEmpty ? "http://127.0.0.1:11434" : ollamaBaseURL)
    }
    private var state: ProviderCatalogState? { catalogs.states[key] }
    private var catalog: ProviderModelCatalog? {
        if case .loaded(let catalog) = state { return catalog }
        return nil
    }
    private var value: String { model.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var selectedOption: ProviderModelOption? { typing ? nil : catalog?.models.first { $0.id == value } }

    /// The picker shows a listed model, the default, or "Other" for a typed name.
    private var choice: Binding<String> {
        Binding(get: {
            if typing { return Self.other }
            if value.isEmpty { return "" }
            return catalog?.models.contains { $0.id == value } == true ? value : Self.other
        }, set: { picked in
            onChoice()
            if picked == Self.other { typing = true }
            else { typing = false; model = picked }
        })
    }
    private var typed: Binding<String> { Binding(get: { model }, set: { model = $0; onChoice() }) }

    /// The tool that answers for this provider, as the setup tiles name it.
    private var toolLabel: String {
        switch provider.brand {
        case .claude: return "Claude Code"
        case .codex: return "Codex CLI"
        case .gemini:
            let path = executable.isEmpty ? catalogs.tools[.gemini] ?? "" : executable
            return path.isEmpty || URL(fileURLWithPath: path).lastPathComponent.lowercased() == "agy" ? "Antigravity" : "Gemini CLI"
        case .ollama: return "Ollama"
        }
    }

    private func defaultTitle(_ catalog: ProviderModelCatalog) -> String {
        if provider == .gemini { return "Antigravity’s default" }
        let id = ProviderModelDiscovery.runtimeDefaults[provider] ?? ""
        return "Default (\(catalog.models.first { $0.id == id }?.title ?? id))"
    }

    private var note: String? {
        if case .failed(let reason) = state { return "\(reason) You can still type a model name." }
        if key.requiresExplicitLookup, state == nil {
            return provider == .ollama ? "Load models to contact this server, or type a model name." :
                "Load models to run the selected executable, or type a model name."
        }
        guard let catalog else { return nil }
        if let selectedOption { return selectedOption.detail.isEmpty ? nil : selectedOption.detail }
        if !value.isEmpty { return "Not in the list from \(catalog.source). Type the name exactly as \(catalog.source) expects it." }
        if typing { return "Type the name exactly as \(catalog.source) expects it." }
        if provider == .gemini { return "Uses the model selected in Antigravity." }
        if provider == .ollama { return nil }
        return "Runs \(ProviderModelDiscovery.runtimeDefaults[provider] ?? "the provider default") until you choose a model."
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(spacing: 6) {
                Text("Model").font(.system(size: labelSize, weight: .medium))
                Spacer()
                Group {
                    if catalogs.checking.contains(key) {
                        ProgressView().controlSize(.mini)
                        Text("Asking \(toolLabel)…")
                    } else if key.requiresExplicitLookup, catalog == nil {
                        Button("Load models") { catalogs.load(key, userInitiated: true) }
                            .buttonStyle(.link)
                    } else {
                        if let catalog { Text("Listed by \(catalog.source)") }
                        Button { catalogs.load(key, userInitiated: true) } label: {
                            Image(systemName: "arrow.clockwise").font(.system(size: 10, weight: .semibold))
                        }.buttonStyle(.borderless)
                            .help("Ask \(toolLabel) for its models again")
                            .accessibilityLabel("Refresh models")
                    }
                }.font(.system(size: 11)).foregroundStyle(.secondary)
            }.frame(height: 14)
            if let catalog {
                Picker("Model", selection: choice) {
                    if provider != .ollama { Text(defaultTitle(catalog)).tag("") }
                    else if value.isEmpty { Text("Choose a model").tag("") }
                    ForEach(catalog.models.filter { !$0.isOlder }) { Text($0.title).tag($0.id) }
                    if catalog.models.contains(where: \.isOlder) {
                        Section("Earlier models") {
                            ForEach(catalog.models.filter(\.isOlder)) { Text($0.title).tag($0.id) }
                        }
                    }
                    Divider()
                    Text("Other…").tag(Self.other)
                }.pickerStyle(.menu).labelsHidden().frame(maxWidth: .infinity, alignment: .leading)
                if choice.wrappedValue == Self.other {
                    TextField("Model name", text: typed).textFieldStyle(.roundedBorder).font(.system(size: fieldSize))
                        .accessibilityLabel("Model name")
                }
            } else {
                // Until the provider answers, or if it cannot, a typed name still works.
                TextField(provider == .ollama ? "Installed Ollama model" : "Provider default", text: typed)
                    .textFieldStyle(.roundedBorder).font(.system(size: fieldSize)).accessibilityLabel("Model")
            }
            // The line keeps its place, so the form does not jump when the list arrives.
            Text(note ?? " ").font(.system(size: 11)).foregroundStyle(.secondary)
                .lineLimit(3).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
        }
        .frame(maxWidth: maxWidth, alignment: .leading)
        .task(id: key) {
            if catalogs.tools.isEmpty { catalogs.findTools() }
            guard !Task.isCancelled else { return }
            catalogs.load(key)
        }
        .onChange(of: provider) { previous, next in
            if previous.brand != next.brand { typing = false }
        }
    }
}

private extension LocalAgent {
    /// Nil when an imported profile names a provider this app has no logo for.
    var brand: ProviderBrand? { providerTitle == provider.title ? provider.brand : nil }
}

private struct SetupFormHeight: PreferenceKey {
    static let defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) { value = max(value, nextValue()) }
}

struct AddLocalAgentView: View {
    static let width: CGFloat = 520

    @ObservedObject var model: AppModel
    @ObservedObject private var catalogs = ProviderCatalogStore.shared
    let editingAgent: LocalAgent?
    let onClose: () -> Void
    @State private var name = ""
    @State private var provider: LocalProvider = .claude
    @State private var agentModel = ""
    @State private var executable = ""
    @State private var workingDirectory = ""
    @State private var sourceProfilePath = ""
    @State private var permissionSelection = "read-only"
    @State private var customPermissionID = ""
    @State private var systemPrompt = ""
    @State private var mcpConfigPath = ""
    @State private var importExisting = false
    @State private var optionsExpanded = false
    @State private var isSubmitting = false
    @State private var addedAgentID: String?
    @State private var submissionNotice: String?
    /// Until the owner picks a model, the form adopts the one the provider recommends.
    @State private var followsRecommendation: Bool
    @State private var formHeight: CGFloat = 500

    init(model: AppModel, editingAgent: LocalAgent? = nil, importExisting: Bool = false, initialProvider: LocalProvider? = nil,
         onClose: @escaping () -> Void) {
        self.model = model; self.editingAgent = editingAgent
        self.onClose = onClose
        _importExisting = State(initialValue: importExisting)
        _followsRecommendation = State(initialValue: editingAgent == nil)
        guard let agent = editingAgent else {
            if let initialProvider { _provider = State(initialValue: initialProvider) }
            return
        }
        _name = State(initialValue: agent.name)
        _provider = State(initialValue: agent.provider)
        _agentModel = State(initialValue: agent.model)
        _executable = State(initialValue: agent.executable)
        _workingDirectory = State(initialValue: agent.workingDirectory)
        _sourceProfilePath = State(initialValue: agent.sourceProfilePath)
        _permissionSelection = State(initialValue: ["read-only", "dev-safe", "full"].contains(agent.permissionProfileID) ? agent.permissionProfileID : "custom")
        _customPermissionID = State(initialValue: agent.permissionProfileID)
        _systemPrompt = State(initialValue: agent.systemPrompt)
        _mcpConfigPath = State(initialValue: agent.mcpConfigPath)
    }

    private var permissionID: String {
        if provider == .ollama {
            if let editingAgent, editingAgent.provider == .ollama { return editingAgent.permissionProfileID }
            return "read-only"
        }
        return permissionSelection == "custom" ? trimmed(customPermissionID) : permissionSelection
    }

    private var managedByProfile: Bool { editingAgent?.sourceProfilePath.isEmpty == false }

    private var addedAgentIsRunning: Bool {
        addedAgentID.map { model.localHosting[$0] == true } ?? false
    }

    private var canSubmit: Bool {
        guard !isSubmitting, !model.isBusy, model.signedIn else { return false }
        if let editingAgent, model.localTransitions.contains(editingAgent.id) { return false }
        if let editingAgent, proposedAgent == editingAgent { return false }
        if addedAgentID != nil { return true }
        if importExisting { return !trimmed(sourceProfilePath).isEmpty }
        if managedByProfile { return !trimmed(name).isEmpty }
        return !trimmed(name).isEmpty && !permissionID.isEmpty && (provider != .ollama || !trimmed(agentModel).isEmpty)
    }

    private var actionTitle: String {
        if let editingAgent { return model.profileRequiresRestart(id: editingAgent.id) ? "Save & restart" : "Save changes" }
        if addedAgentIsRunning { return "Done" }
        if addedAgentID != nil { return "Start sharing" }
        return importExisting ? "Import & start sharing" : "Add & start sharing"
    }

    // MARK: Models

    private var catalogKey: ProviderCatalogStore.Key {
        let ollama = editingAgent?.ollamaBaseURL ?? ""
        return .init(provider: provider, executable: trimmed(executable), ollamaBaseURL: ollama.isEmpty ? "http://127.0.0.1:11434" : ollama)
    }
    private var catalogState: ProviderCatalogState? { catalogs.states[catalogKey] }
    private var catalog: ProviderModelCatalog? {
        if case .loaded(let catalog) = catalogState { return catalog }
        return nil
    }

    private func adoptRecommendedModel() {
        guard followsRecommendation, !managedByProfile, trimmed(agentModel).isEmpty, let recommended = catalog?.recommendedID else { return }
        agentModel = recommended
    }

    // MARK: Layout

    /// The form is as tall as its fields, up to what the screen can show.
    private var formLimit: CGFloat { max(360, (NSScreen.main?.visibleFrame.height ?? 800) - 250) }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 12) {
                BrandMark(size: 30)
                VStack(alignment: .leading, spacing: 3) {
                    Text(editingAgent.map { "Configure \($0.name)" } ?? "Add an agent")
                        .font(.system(size: 19, weight: .semibold)).lineLimit(1)
                    Text("Share a local agent with the permissions you choose.")
                        .font(.system(size: 12)).foregroundStyle(.secondary)
                }
            }.padding(.horizontal, 28).padding(.top, 24).padding(.bottom, 18)
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    if editingAgent == nil {
                        Picker("Set up", selection: $importExisting) {
                            Text("New agent").tag(false)
                            Text("Import profile").tag(true)
                        }.pickerStyle(.segmented).labelsHidden()
                    }
                    if importExisting {
                        LocalPathField(title: "Agent profile", placeholder: "Choose an existing profile.json", value: $sourceProfilePath)
                        Text("Keeps the profile’s provider, permissions, instructions, and tools.")
                            .font(.system(size: 11)).foregroundStyle(.secondary)
                    } else {
                        agentFields
                        DisclosureGroup("Advanced", isExpanded: $optionsExpanded) {
                            advancedFields.padding(.top, 14)
                        }.font(.system(size: 12))
                    }
                }.padding(.horizontal, 28).padding(.top, 2).padding(.bottom, 22)
                    .disabled(isSubmitting || addedAgentID != nil)
                    .background(GeometryReader { proxy in
                        Color.clear.preference(key: SetupFormHeight.self, value: proxy.size.height)
                    })
            }
            .scrollBounceBehavior(.basedOnSize)
            .frame(height: min(max(formHeight, 80), formLimit))
            .onPreferenceChange(SetupFormHeight.self) { height in
                if height > 0, abs(height - formHeight) > 0.5 { formHeight = height }
            }
            Divider()
            VStack(alignment: .leading, spacing: 12) {
                if let notice = model.setupNavigationNotice {
                    Label(notice, systemImage: "info.circle").font(.system(size: 11)).foregroundStyle(.secondary)
                }
                if let error = model.error {
                    ErrorNotice(message: error, dismiss: { model.error = nil })
                }
                if let submissionNotice {
                    Text(submissionNotice).font(.system(size: 11)).foregroundStyle(.secondary)
                }
                HStack {
                    if isSubmitting { ProgressView().controlSize(.small) }
                    Spacer()
                    Button(addedAgentID == nil ? "Cancel" : "Close") { onClose() }
                        .keyboardShortcut(.cancelAction).disabled(isSubmitting)
                    Button(actionTitle) { submit() }
                        .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(!canSubmit)
                }
            }.padding(.horizontal, 28).padding(.vertical, 18)
        }.frame(width: Self.width).background(CommandsStyle.surface)
            .interactiveDismissDisabled(isSubmitting)
            .task {
                catalogs.findTools()
                // Every provider answers in the background, so switching tiles is instant.
                if !managedByProfile { for brand in ProviderBrand.allCases { catalogs.load(.init(provider: brand.provider)) } }
            }
            .onChange(of: catalogKey, initial: true) { _, _ in adoptRecommendedModel() }
            .onChange(of: catalogState) { _, _ in adoptRecommendedModel() }
            .onChange(of: provider) { previous, next in
                // A model or tool path belongs to the provider it was chosen for.
                guard previous.brand != next.brand else { return }
                agentModel = ""; executable = ""; followsRecommendation = true
                adoptRecommendedModel()
            }
    }

    private var agentFields: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 7) {
                Text("Name").font(.system(size: 11, weight: .medium))
                TextField("My research agent", text: $name).textFieldStyle(.roundedBorder).font(.system(size: 12))
            }
            Group {
                VStack(alignment: .leading, spacing: 7) {
                    Text("Runs on").font(.system(size: 11, weight: .medium))
                    HStack(spacing: 10) {
                        ForEach(ProviderBrand.allCases) { brand in
                            ProviderTile(brand: brand, caption: tileCaption(brand), found: catalogs.tools[brand] != "",
                                         selected: provider.brand == brand) {
                                if provider.brand != brand { provider = brand.provider }
                            }
                        }
                    }
                }
                modelSection
                if provider != .ollama {
                    VStack(alignment: .leading, spacing: 7) {
                        Text("Permissions").font(.system(size: 11, weight: .medium))
                        Picker("Permissions", selection: $permissionSelection) {
                            Text("Read-Only").tag("read-only")
                            Text("Dev Safe").tag("dev-safe")
                            Text("Full Access").tag("full")
                            Text("Custom profile").tag("custom")
                        }.pickerStyle(.menu).labelsHidden().frame(maxWidth: .infinity, alignment: .leading)
                        if permissionSelection == "custom" {
                            TextField("Permission profile ID", text: $customPermissionID).textFieldStyle(.roundedBorder)
                        }
                    }
                }
            }.disabled(managedByProfile)
            VStack(alignment: .leading, spacing: 6) {
                if managedByProfile { Text("Agent settings are managed in the original profile.") }
                else if provider == .ollama { Text("Ollama handles text only. Agent tools are disabled.") }
                else { Text("Uses the same permission profiles as your Commands agent runtime.") }
                if !managedByProfile && provider == .gemini && usesAntigravity {
                    Text("Read-Only blocks commands, file changes and MCP tools in Antigravity. Dev Safe and writable custom profiles use Full Access.")
                } else if !managedByProfile && (provider == .claudeCLI || provider == .gemini) {
                    Text("This CLI supports tools off or full tool access. Dev Safe and writable custom profiles use Full Access, matching the existing app.")
                }
            }.font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                .padding(.top, -8)
        }.font(.system(size: 12))
    }

    /// Gemini runs through Antigravity unless an older Gemini CLI is the only one found or chosen.
    private var usesAntigravity: Bool {
        let path = trimmed(executable).isEmpty ? catalogs.tools[.gemini] ?? "" : trimmed(executable)
        return URL(fileURLWithPath: path).lastPathComponent.lowercased() == "agy"
    }

    private func tileCaption(_ brand: ProviderBrand) -> String {
        if brand == .ollama { return "On this Mac" }
        // Blank while the tools are still being located.
        guard let path = catalogs.tools[brand] else { return " " }
        if path.isEmpty { return "Not installed" }
        switch brand {
        case .claude: return "Claude Code"
        case .codex: return "Codex CLI"
        case .gemini: return URL(fileURLWithPath: path).lastPathComponent == "agy" ? "Antigravity" : "Gemini CLI"
        case .ollama: return "On this Mac"
        }
    }

    @ViewBuilder private var modelSection: some View {
        if managedByProfile {
            // The original profile owns this value; it is shown, not edited.
            VStack(alignment: .leading, spacing: 7) {
                Text("Model").font(.system(size: 11, weight: .medium)).frame(height: 14)
                TextField(provider == .ollama ? "Installed Ollama model" : "Provider default", text: $agentModel)
                    .textFieldStyle(.roundedBorder).font(.system(size: 12))
            }
        } else {
            ProviderModelField(provider: provider, model: $agentModel, executable: trimmed(executable),
                               ollamaBaseURL: catalogKey.ollamaBaseURL, onChoice: { followsRecommendation = false })
        }
    }

    private var advancedFields: some View {
        VStack(alignment: .leading, spacing: 16) {
            if !importExisting {
                Group {
                if provider.brand == .claude {
                    VStack(alignment: .leading, spacing: 7) {
                        Text("Claude runtime").font(.system(size: 11, weight: .medium))
                        Picker("Claude runtime", selection: $provider) {
                            Text("Built-in (recommended)").tag(LocalProvider.claude)
                            Text("Claude Code CLI").tag(LocalProvider.claudeCLI)
                        }.pickerStyle(.menu).labelsHidden().frame(maxWidth: .infinity, alignment: .leading)
                        Text("Built-in checks every tool call against the permission profile. The CLI runtime only turns tools fully on or off.")
                            .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                LocalPathField(title: "Working directory", placeholder: "Optional", value: $workingDirectory, directory: true)
                if provider != .ollama {
                    LocalPathField(title: "Provider executable", placeholder: "Find installed provider", value: $executable)
                }
                if provider.supportsProfileMCP {
                    LocalPathField(title: "MCP configuration", placeholder: "Optional MCP config file", value: $mcpConfigPath)
                }
                VStack(alignment: .leading, spacing: 7) {
                    Text("System instructions").font(.system(size: 11, weight: .medium))
                    TextEditor(text: $systemPrompt).font(.system(size: 12)).scrollContentBackground(.hidden)
                        .padding(6).frame(height: 100)
                        .background(CommandsStyle.background, in: RoundedRectangle(cornerRadius: 7))
                }
                }.disabled(managedByProfile)
                if !sourceProfilePath.isEmpty {
                    VStack(alignment: .leading, spacing: 5) {
                        Text("Imported profile").font(.system(size: 11, weight: .medium))
                        Text(sourceProfilePath).font(.system(size: 10, design: .monospaced)).foregroundStyle(.secondary)
                            .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
    }

    private func submit() {
        if addedAgentIsRunning { onClose(); return }
        isSubmitting = true; submissionNotice = nil
        let restartConsent = editingAgent.map { model.profileRequiresRestart(id: $0.id) } ?? false
        Task {
            if let agent = proposedAgent {
                let saved = await model.updateLocalAgent(agent, restartIfRunning: restartConsent)
                isSubmitting = false
                if saved { onClose() }
                return
            }
            if let id = addedAgentID { await model.startLocalAgent(id: id) }
            else {
                if importExisting {
                    addedAgentID = await model.importLocalAgentProfile(path: trimmed(sourceProfilePath))
                } else {
                    addedAgentID = await model.addLocalAgent(name: trimmed(name), provider: provider, model: trimmed(agentModel),
                        executable: trimmed(executable), workingDirectory: trimmed(workingDirectory),
                        permissionProfileID: permissionID,
                        systemPrompt: systemPrompt, mcpConfigPath: provider.supportsProfileMCP ? trimmed(mcpConfigPath) : "")
                }
            }
            isSubmitting = false
            if addedAgentIsRunning { onClose() }
            else if addedAgentID != nil {
                submissionNotice = addedAgentIsRunning ? "Agent saved. Sharing is enabled." : "Agent saved. Retry starting it when the connection is ready."
            } else if ProcessInfo.processInfo.arguments.contains("--preview") {
                submissionNotice = "Preview mode does not create agents. Launch normally to connect a local agent."
            }
        }
    }

    private var proposedAgent: LocalAgent? {
        guard var agent = editingAgent else { return nil }
        agent.name = trimmed(name); agent.provider = provider; agent.model = trimmed(agentModel)
        agent.executable = trimmed(executable); agent.workingDirectory = trimmed(workingDirectory)
        agent.permissionProfileID = permissionID; agent.systemPrompt = systemPrompt
        if !managedByProfile, provider != .ollama || editingAgent?.provider != .ollama {
            agent.mcpConfigPath = provider.supportsProfileMCP ? trimmed(mcpConfigPath) : ""
        }
        return agent
    }

    private func trimmed(_ value: String) -> String { value.trimmingCharacters(in: .whitespacesAndNewlines) }
}

/// One provider choice: its logo, its name, and the tool it runs through.
private struct ProviderTile: View {
    let brand: ProviderBrand
    let caption: String
    let found: Bool
    let selected: Bool
    let action: () -> Void
    @State private var hovered = false
    @Environment(\.isEnabled) private var enabled

    var body: some View {
        Button(action: action) {
            VStack(spacing: 0) {
                ProviderIcon(brand: brand, size: 30).opacity(found ? 1 : 0.4).padding(.bottom, 9)
                Text(brand.title).font(.system(size: 12, weight: .semibold)).lineLimit(1)
                Text(caption).font(.system(size: 10)).foregroundStyle(.secondary).lineLimit(1).padding(.top, 2)
            }
            .padding(.vertical, 12).padding(.horizontal, 6).frame(maxWidth: .infinity)
            .background(selected ? CommandsStyle.accent.opacity(0.10) : (hovered ? CommandsStyle.muted : CommandsStyle.background),
                        in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10)
                .strokeBorder(selected ? CommandsStyle.accent : Color.primary.opacity(0.08), lineWidth: selected ? 1.5 : 1))
            .contentShape(RoundedRectangle(cornerRadius: 10))
            .opacity(enabled ? 1 : 0.6)
        }
        .buttonStyle(.plain)
        .onHover { hovered = $0 }
        .accessibilityLabel("\(brand.title), \(caption.trimmingCharacters(in: .whitespaces).isEmpty ? "checking" : caption)")
        .accessibilityAddTraits(selected ? .isSelected : [])
        .help(found ? "Run this agent on \(brand.title)" : "\(brand.title) isn’t installed on this Mac. Choose its executable under Advanced.")
    }
}

private struct LocalPathField: View {
    let title: String
    let placeholder: String
    @Binding var value: String
    var directory = false

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(title).font(.system(size: 11, weight: .medium))
            HStack(spacing: 8) {
                TextField(placeholder, text: $value).textFieldStyle(.roundedBorder).font(.system(size: 12))
                Button {
                    let panel = NSOpenPanel()
                    panel.canChooseDirectories = directory; panel.canChooseFiles = !directory
                    panel.allowsMultipleSelection = false; panel.prompt = "Choose"
                    if panel.runModal() == .OK, let url = panel.url { value = url.path }
                } label: { Image(systemName: "folder") }.help("Choose \(title.lowercased())")
            }
        }
    }
}
