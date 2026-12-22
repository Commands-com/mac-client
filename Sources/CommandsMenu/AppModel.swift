import AppKit
import SwiftUI
import CommandsCore
import UniformTypeIdentifiers

// The model can be exercised without an app launch, Keychain, or live agents.
protocol MenuGateway: Sendable {
    var baseURL: URL { get }
    func isSignedIn() async -> Bool
    func signIn(openURL: @escaping @Sendable (URL) async -> Void) async throws
    func cancelSignIn() async
    func signOut() async throws
    func disconnect() async
    func devices() async throws -> [SharedAgent]
    func chatUpdates(agent: SharedAgent, messages: [ChatMessage], context: ChatContext, onUpdate: @escaping @Sendable (ChatResponseUpdate) async throws -> Void) async throws
    func createInvite(deviceID: String, email: String) async throws -> URL
    func grants(deviceID: String) async throws -> [ShareGrant]
    func acceptInvite(token: String) async throws
    func revokeGrant(id: String) async throws
}
extension MenuGateway { func cancelSignIn() async {} }
extension GatewayClient: MenuGateway {}

protocol MenuRuntime: Sendable {
    func runtimeAuditURL(agentID: String) -> URL
    func hostingState() async -> RuntimeHostingState
    func start(agent: LocalAgent) async throws
    func start(agent: LocalAgent, allowCredentialInteraction: Bool) async throws
    @discardableResult func stop(id: String) async -> Bool
    func stopAll() async
}
extension MenuRuntime {
    func start(agent: LocalAgent, allowCredentialInteraction: Bool) async throws { try await start(agent: agent) }
}

extension CommandsRuntimeHost: MenuRuntime {}

enum AgentLifecycleOperation {
    case starting, stopping, configuring

    var title: String {
        switch self { case .starting: return "Starting…"; case .stopping: return "Stopping…"; case .configuring: return "Saving…" }
    }
    var systemImage: String {
        switch self { case .starting: return "play.fill"; case .stopping: return "stop.fill"; case .configuring: return "slider.horizontal.3" }
    }
}

enum SettingsSection { case general, activity }

struct ChatEntry: Identifiable {
    let id: UUID
    var role: String
    var content: String
    init(id: UUID = UUID(), role: String, content: String) { self.id = id; self.role = role; self.content = content }
}

struct AgentAuditTarget: Identifiable {
    let presentationID = UUID()
    let agentID: String
    let name: String
    let gateway: URL
    let sources: [AgentAuditSource]
    var id: String { presentationID.uuidString }
}

struct AgentProfileTarget: Identifiable {
    let agent: LocalAgent
    let gateway: URL
    var id: String { gateway.absoluteString + ":" + agent.id }
}

struct AgentSetupTarget: Identifiable {
    let id = UUID()
    let agent: LocalAgent?
    let importExisting: Bool
    /// The provider a new agent's form opens on; nil keeps the form's default.
    var provider: LocalProvider? = nil
}

@MainActor
final class AppModel: ObservableObject {
    @Published var agents: [SharedAgent] = []
    @Published var signedIn = false
    @Published var isBusy = false
    @Published private(set) var isSigningIn = false
    @Published var isSending = false
    @Published var selectedAgentID: String? {
        didSet { if oldValue != selectedAgentID { grantsReadID = UUID() } }
    }
    @Published var messages: [ChatEntry] = []
    @Published var draft = ""
    @Published var error: String?
    @Published var bridgeRunning = false
    @Published var port: UInt16 = 11435
    @Published var auditEvents: [AuditEvent] = []
    @Published var settingsSection: SettingsSection = .general
    @Published var inviteURL: URL?
    @Published var grants: [ShareGrant] = []
    @Published private(set) var grantsLoadError: String?
    @Published private(set) var grantsLoaded = false
    @Published var localAgents: [LocalAgent] = []
    @Published private(set) var existingLocalAgents: [LocalAgent] = []
    @Published var localHosting: [String: Bool] = [:]
    @Published private(set) var localConnected: Set<String> = []
    @Published private(set) var localOperations: [String: AgentLifecycleOperation] = [:]
    @Published var gatewayURL: String
    @Published var connectedGatewayURL: String
    @Published private(set) var auditTarget: AgentAuditTarget?
    @Published private(set) var profileTarget: AgentProfileTarget?
    @Published private(set) var pendingProfileTarget: AgentProfileTarget?
    @Published private(set) var agentSetupTarget: AgentSetupTarget?
    @Published private(set) var setupNavigationNotice: String?
    @Published private(set) var profileNavigationNotice: String?
    private var profileHasUnsavedChanges = false
    private var profileIsSaving = false
    private var profileSaveTargetID: String?
    private var signInTask: Task<Void, Error>?
    private var signInAttempt: UUID?
    private var localConfigurationLoadFailure: String?
    private var lastRefreshError: String?
    private var restoreErrors: [String: String] = [:]

    private var gateway: any MenuGateway
    private let audit: AuditStore
    private var chat: AuditedChat
    private var bridge: OllamaBridge
    private var host: any MenuRuntime
    private var started = false
    private var sendingTask: Task<Void, Never>?
    private var sendingID: UUID?
    private var serviceGeneration = UUID() {
        didSet {
            grantsReadID = UUID()
            agentSetupTarget = nil
        }
    }
    private var grantsReadID = UUID()
    private var grantsMutation: (id: UUID, agentID: String?)?
    private var refreshTask: Task<Void, Never>?
    private var refreshSequence: UInt64 = 0
    private var conversations: [String: [ChatEntry]] = [:]
    private var conversationDrafts: [String: String] = [:]
    private var conversationIDs: [String: String] = [:]
    private var startedLocalAgentIDs: Set<String> = []
    private var existingProcessIDs: Set<String> = []
    private let resumeStore: AgentResumeStore
    private var restoreTask: Task<Void, Never>?
    private var restoreTaskID: UUID?
    private var restorationSuspensionID: UUID?
    private var restorationSuspended: Bool { restorationSuspensionID != nil }
    private var resumeDiscoveryGeneration: UUID?
    private var resumeRetryAfter: [String: Date] = [:]
    private var restoreSkipReasons: [String: String] = [:]
    private var suppressedResumeIDs: [String: Set<String>] = [:]
    private var restoreExcludedIDs: Set<String> {
        startedLocalAgentIDs.union(suppressedResumeIDs[connectedGatewayURL] ?? [])
    }
    private let preview: Bool
    private let configURL: URL
    private let automaticRefresh: Bool
    private let discoverProfiles: (URL) throws -> [LocalAgent]

    var hasUnsavedProfileChanges: Bool { profileHasUnsavedChanges }
    var isSavingProfile: Bool { profileIsSaving || profileSaveTargetID != nil }

    func closeProfile(discardChanges: Bool = false) -> Bool {
        guard !isSavingProfile, discardChanges || !profileHasUnsavedChanges else { return false }
        profileHasUnsavedChanges = false; profileTarget = nil; pendingProfileTarget = nil
        profileNavigationNotice = nil
        return true
    }

    var localTransitions: Set<String> { Set(localOperations.keys) }

    var availableLocalAgents: [LocalAgent] {
        let created = localAgents.filter { !$0.usesExistingIdentity }
        let createdIDs = Set(created.map(\.id))
        let ownedIDs = Set(agents.filter(\.isOwned).map(\.id))
        return created + existingLocalAgents.filter { ownedIDs.contains($0.id) && !createdIDs.contains($0.id) }
    }

    func isAgentOnline(id: String) -> Bool {
        if localHosting[id] == true { return localConnected.contains(id) }
        if existingProcessIDs.contains(id) { return true }
        if let local = availableLocalAgents.first(where: { $0.id == id }), !local.usesExistingIdentity { return false }
        return agents.first { $0.id == id }?.isOnline == true
    }

    func isAgentRunning(id: String) -> Bool {
        localHosting[id] == true || startedLocalAgentIDs.contains(id) || isAgentOnline(id: id)
    }

    /// Gateway presence alone does not confer control over another Mac.
    func isHostedElsewhere(id: String) -> Bool {
        isAgentOnline(id: id) && !profileRequiresRestart(id: id)
    }

    func isAgentReconnecting(id: String) -> Bool {
        (localHosting[id] == true || startedLocalAgentIDs.contains(id)) && !localConnected.contains(id)
    }

    func agentStatusTitle(id: String) -> String {
        if let operation = localOperations[id] { return operation.title }
        if isAgentReconnecting(id: id) { return "Reconnecting…" }
        return isAgentOnline(id: id) ? "Online" : "Offline"
    }

    var selectedAgent: SharedAgent? {
        if let local = availableLocalAgents.first(where: { $0.id == selectedAgentID }) {
            return SharedAgent(id: local.id, name: local.name, owner: "You",
                               status: isAgentOnline(id: local.id) ? "online" : "offline", role: "owner")
        }
        return agents.first { $0.id == selectedAgentID }
    }

    convenience init() {
        let address = UserDefaults.standard.string(forKey: "gatewayURL") ?? "https://api.commands.com"
        let gateway = GatewayClient(baseURL: URL(string: address) ?? URL(string: "https://api.commands.com")!)
        let audit = AuditStore()
        self.init(gateway: gateway, host: CommandsRuntimeHost(gateway: gateway, audit: audit), audit: audit,
                  configURL: AuditStore.defaultURL.deletingLastPathComponent().appendingPathComponent("agents.json"),
                  resumeStore: AgentResumeStore(), preview: ProcessInfo.processInfo.arguments.contains("--preview"))
        let savedPort = UserDefaults.standard.integer(forKey: "localAPIPort")
        if let valid = UInt16(exactly: savedPort), valid >= 1024 { port = valid }
    }

    init(gateway: any MenuGateway, host: any MenuRuntime, audit: AuditStore, configURL: URL,
         resumeStore: AgentResumeStore, preview: Bool = false, automaticRefresh: Bool = true,
         discoverProfiles: @escaping (URL) throws -> [LocalAgent] = { try ExistingAgentProfiles.discover(gatewayURL: $0) }) {
        let address = gateway.baseURL.absoluteString
        gatewayURL = address; connectedGatewayURL = address
        self.gateway = gateway; self.host = host; self.audit = audit
        self.configURL = configURL; self.resumeStore = resumeStore; self.preview = preview
        self.automaticRefresh = automaticRefresh; self.discoverProfiles = discoverProfiles
        let services = Self.services(gateway: gateway, audit: audit)
        chat = services.0; bridge = services.1
    }

    private static func services(gateway: any MenuGateway, audit: AuditStore) -> (AuditedChat, OllamaBridge) {
        let chat = AuditedChat(updateCompletion: { agent, messages, context, onUpdate in
            try await gateway.chatUpdates(agent: agent, messages: messages, context: context, onUpdate: onUpdate)
        }, audit: audit, gatewayURL: gateway.baseURL.absoluteString)
        let bridge = OllamaBridge(updateChat: { agent, messages, onUpdate in
            try await chat.sendUpdates(agent: agent, messages: messages, source: .ollama, context: .stateless, onUpdate: onUpdate)
        }, agents: { try await gateway.devices().filter { !$0.isOwned } })
        return (chat, bridge)
    }

    func applyGateway() async {
        guard !preview, !isBusy, !restorationSuspended else { return }
        let input = gatewayURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: input), let canonical = try? GatewayEndpoint.canonicalURL(url) else {
            error = "Enter an HTTPS gateway URL, or an HTTP localhost URL for development."; return
        }
        if let current = URL(string: connectedGatewayURL), (try? GatewayEndpoint.canonicalURL(current)) == canonical {
            gatewayURL = connectedGatewayURL; return
        }
        let normalized = canonical.absoluteString
        guard normalized != connectedGatewayURL else { gatewayURL = normalized; return }
        isBusy = true; error = nil
        let suspension = suspendAgentRestoration()
        defer { isBusy = false; resumeAgentRestoration(suspension) }
        do {
            try await audit.append(AuditEvent(kind: "gateway.changed", source: .account,
                detail: "Connect to \(normalized)", metadata: ["previous_gateway": connectedGatewayURL, "gateway": normalized]))
            serviceGeneration = UUID()
            cancel(); await host.stopAll(); await bridge.stop(); await gateway.disconnect()
            bridgeRunning = false; localHosting = [:]; localConnected = []; agents = []; messages = []; conversations = [:]; conversationIDs = [:]; conversationDrafts = [:]
            existingLocalAgents = []; existingProcessIDs = []; startedLocalAgentIDs = []
            resumeRetryAfter = [:]; restoreSkipReasons = [:]
            selectedAgentID = nil; inviteURL = nil; grants = []
            let newGateway = GatewayClient(baseURL: URL(string: normalized)!)
            gateway = newGateway
            let services = Self.services(gateway: gateway, audit: audit)
            chat = services.0; bridge = services.1; host = CommandsRuntimeHost(gateway: newGateway, audit: audit)
            connectedGatewayURL = normalized; gatewayURL = normalized
            UserDefaults.standard.set(normalized, forKey: "gatewayURL")
            signedIn = await gateway.isSignedIn()
            await restartBridge()
            await refresh()
        } catch { self.error = error.localizedDescription }
    }

    func start() async {
        guard !started else { return }; started = true
        if preview { loadPreview(); return }
        do {
            localAgents = try JSONDecoder().decode([LocalAgent].self, from: Data(contentsOf: configURL))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            localAgents = []
        } catch {
            localConfigurationLoadFailure = error.localizedDescription
            self.error = "Saved agent settings could not be read and have been preserved. Repair agents.json and relaunch before saving agents. \(error.localizedDescription)"
        }
        signedIn = await gateway.isSignedIn()
        await refreshAudit()
        await restartBridge()
        if signedIn { await refresh() }
        guard automaticRefresh else { return }
        refreshTask = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(30)) } catch { return }
                guard let self else { return }
                if self.signedIn { await self.refresh() }
            }
        }
    }

    func shutdown() async {
        guard !preview else { return }
        if isSigningIn { await cancelSignIn() }
        suspendAgentRestoration()
        serviceGeneration = UUID()
        refreshTask?.cancel()
        let current = sendingTask
        cancel()
        await bridge.stop()
        await host.stopAll()
        await gateway.disconnect()
        await current?.value
        try? await audit.append(AuditEvent(kind: "app.stopped", source: .system, detail: "Commands Menu stopped"))
    }

    func signIn() async {
        guard !preview, !isBusy, !restorationSuspended else { return }
        isBusy = true; isSigningIn = true; error = nil
        let attempt = UUID(), target = gateway
        signInAttempt = attempt
        let task = Task { try await target.signIn { url in _ = await MainActor.run { NSWorkspace.shared.open(url) } } }
        signInTask = task
        defer {
            if signInAttempt == attempt {
                signInAttempt = nil; signInTask = nil; isBusy = false; isSigningIn = false
                scheduleAgentRestoration()
            }
        }
        do {
            try await task.value
            guard signInAttempt == attempt else { return }
            signedIn = true
            try await audit.append(AuditEvent(kind: "account.signed_in", source: .account, detail: "Signed in to \(connectedGatewayURL)"))
            if !bridgeRunning { await restartBridge() }
            await refresh()
        } catch { if signInAttempt == attempt, !(error is CancellationError) { self.error = error.localizedDescription } }
    }

    func cancelSignIn() async {
        guard isSigningIn else { return }
        let target = gateway
        signInAttempt = nil; isSigningIn = false
        signInTask?.cancel()
        signInTask = nil
        await target.cancelSignIn()
        signedIn = await target.isSignedIn()
        isBusy = false
    }

    func signOut() async {
        guard !preview, !isBusy, !restorationSuspended else { return }
        isBusy = true
        let suspension = suspendAgentRestoration()
        defer { isBusy = false; resumeAgentRestoration(suspension) }
        serviceGeneration = UUID()
        cancel(); await host.stopAll(); localHosting = [:]; localConnected = []
        existingLocalAgents = []; existingProcessIDs = []; startedLocalAgentIDs = []
        await bridge.stop(); bridgeRunning = false
        do {
            try await gateway.signOut()
            signedIn = false; agents = []; messages = []; conversations = [:]; conversationIDs = [:]; conversationDrafts = [:]; selectedAgentID = nil
            inviteURL = nil; grants = []
            try await audit.append(AuditEvent(kind: "account.signed_out", source: .account, detail: "Signed out of \(connectedGatewayURL)"))
            await refreshAudit()
        } catch {
            let failure = error.localizedDescription
            signedIn = await gateway.isSignedIn()
            if signedIn {
                await restartBridge(); await refresh()
                self.error = "Sign-out failed. Your account connection was restored. \(failure)"
            } else {
                agents = []; messages = []; conversations = [:]; conversationIDs = [:]; conversationDrafts = [:]; selectedAgentID = nil
                inviteURL = nil; grants = []
                self.error = "Signed out, but account cleanup could not finish: \(failure)"
            }
        }
    }

    func refresh() async {
        guard !preview else { return }
        refreshSequence &+= 1
        let sequence = refreshSequence
        let generation = serviceGeneration
        let target = gateway
        let runtime = host
        var failures: [String] = []
        var fetched: [SharedAgent]?
        if signedIn {
            do { fetched = try await target.devices().sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending } }
            catch {
                let failure = error.localizedDescription
                let accountIsValid = await target.isSignedIn()
                guard generation == serviceGeneration, sequence == refreshSequence else { return }
                if !accountIsValid {
                    await handleLostAccount(gateway: target, runtime: runtime, generation: generation, failure: failure)
                    return
                }
                failures.append(failure)
            }
        }
        do {
            guard generation == serviceGeneration, sequence == refreshSequence else { return }
            let hosting = await runtime.hostingState()
            guard generation == serviceGeneration, sequence == refreshSequence else { return }
            if let fetched {
                agents = fetched
                do { try discoverExistingAgents() } catch { failures.append(error.localizedDescription) }
            }
            startedLocalAgentIDs = hosting.managedIDs
            localHosting = Dictionary(uniqueKeysWithValues: availableLocalAgents.map { ($0.id, hosting.managedIDs.contains($0.id)) })
            localConnected = hosting.connectedIDs
            try await loadAudit()
            guard generation == serviceGeneration, sequence == refreshSequence else { return }
            if fetched != nil {
                resumeDiscoveryGeneration = generation
                scheduleAgentRestoration()
            }
        } catch { failures.append(error.localizedDescription) }
        guard generation == serviceGeneration, sequence == refreshSequence else { return }
        if failures.isEmpty {
            if error == lastRefreshError { error = nil }
            lastRefreshError = nil
        } else {
            lastRefreshError = failures.joined(separator: "\n")
            error = lastRefreshError
        }
    }

    private func handleLostAccount(gateway target: any MenuGateway, runtime: any MenuRuntime,
                                   generation: UUID, failure: String) async {
        guard generation == serviceGeneration, signedIn else { return }
        let suspension = suspendAgentRestoration()
        let ownsBusyState = !isBusy
        isBusy = true
        serviceGeneration = UUID()
        let teardownGeneration = serviceGeneration
        defer {
            if ownsBusyState { isBusy = false }
            resumeAgentRestoration(suspension)
        }
        // The account manager has already invalidated terminally rejected
        // credentials. Keep saved restart intent so a fresh sign-in can resume.
        signedIn = false
        cancel()
        agents = []; messages = []; draft = ""; conversations = [:]; conversationIDs = [:]; conversationDrafts = [:]
        selectedAgentID = nil; inviteURL = nil; grants = []; grantsLoaded = false; grantsLoadError = nil
        existingLocalAgents = []; existingProcessIDs = []; startedLocalAgentIDs = []
        localHosting = [:]; localConnected = []; bridgeRunning = false
        let localBridge = bridge
        await localBridge.stop()
        guard teardownGeneration == serviceGeneration else { return }
        await runtime.stopAll()
        await target.disconnect()
        guard teardownGeneration == serviceGeneration else { return }
        let hosting = await runtime.hostingState()
        guard teardownGeneration == serviceGeneration else { return }
        startedLocalAgentIDs = hosting.managedIDs
        localHosting = Dictionary(uniqueKeysWithValues: availableLocalAgents.map { ($0.id, hosting.managedIDs.contains($0.id)) })
        localConnected = hosting.connectedIDs
        var message = "Your gateway session ended. Sign in again to reconnect. " + failure
        do { try await loadAudit() } catch { message += " " + error.localizedDescription }
        guard teardownGeneration == serviceGeneration else { return }
        lastRefreshError = message; error = message
    }

    @discardableResult private func suspendAgentRestoration() -> UUID {
        let suspension = UUID()
        restorationSuspensionID = suspension
        resumeDiscoveryGeneration = nil
        restoreTask?.cancel(); restoreTask = nil; restoreTaskID = nil
        return suspension
    }

    private func resumeAgentRestoration(_ suspension: UUID) {
        guard restorationSuspensionID == suspension else { return }
        restorationSuspensionID = nil
        scheduleAgentRestoration()
    }

    func waitForPendingRestoration() async { await restoreTask?.value }

    private func scheduleAgentRestoration() {
        guard !preview, signedIn, !isBusy, !restorationSuspended,
              resumeDiscoveryGeneration == serviceGeneration, restoreTask == nil else { return }
        let generation = serviceGeneration
        let taskID = UUID()
        restoreTaskID = taskID
        restoreTask = Task { [weak self] in
            guard let self else { return }
            defer {
                if self.restoreTaskID == taskID { self.restoreTask = nil; self.restoreTaskID = nil }
            }
            do {
                let url = URL(string: self.connectedGatewayURL)!
                let saved = try self.resumeStore.agentIDs(gatewayURL: url)
                let candidates = AgentResumePolicy.candidates(savedIDs: saved, localAgents: self.availableLocalAgents,
                    devices: self.agents, managedIDs: self.restoreExcludedIDs, pendingIDs: self.localTransitions)
                let eligible = Set(candidates.map(\.id))
                for id in saved.subtracting(eligible).subtracting(self.restoreExcludedIDs).subtracting(self.localTransitions).sorted() {
                    let device = self.agents.first { $0.id == id }
                    let reason = device == nil ? "Agent is unavailable on this gateway" :
                        device?.isOwned != true ? "Agent is no longer owned by this account" :
                        device?.status != "offline" ? "Agent is online or its status is uncertain" : "Local profile is unavailable"
                    try await self.recordRestoreSkip(id: id, reason: reason, generation: generation)
                }
                for agent in candidates {
                    guard !Task.isCancelled, generation == self.serviceGeneration,
                          !self.restorationSuspended, self.signedIn else { return }
                    if self.isBusy { return }
                    if let retry = self.resumeRetryAfter[agent.id], retry > Date() { continue }
                    // A manual stop or a refresh may have changed intent/presence
                    // while another agent was being restored.
                    let current = try self.resumeStore.agentIDs(gatewayURL: url)
                    guard AgentResumePolicy.candidates(savedIDs: current, localAgents: self.availableLocalAgents,
                        devices: self.agents, managedIDs: self.restoreExcludedIDs,
                        pendingIDs: self.localTransitions).contains(where: { $0.id == agent.id }) else { continue }
                    self.resumeRetryAfter[agent.id] = Date().addingTimeInterval(30)
                    await self.startLocalAgent(id: agent.id, restoring: true)
                    if generation == self.serviceGeneration {
                        // Initial connection failures retry on a later refresh.
                        // Connected runtimes own their existing reconnect loop.
                        self.resumeRetryAfter[agent.id] = Date().addingTimeInterval(30)
                    }
                }
            } catch {
                if generation == self.serviceGeneration, !Task.isCancelled {
                    self.error = "Unable to restore agents: \(error.localizedDescription)"
                }
            }
        }
    }

    private func recordRestoreSkip(id: String, reason: String, generation: UUID) async throws {
        guard generation == serviceGeneration, !Task.isCancelled, restoreSkipReasons[id] != reason else { return }
        try await audit.append(AuditEvent(kind: "agent.restore_skipped", source: .system, agentID: id,
            detail: reason, metadata: ["gateway": connectedGatewayURL]))
        if generation == serviceGeneration { restoreSkipReasons[id] = reason }
    }

    private func discoverExistingAgents() throws {
        let url = URL(string: connectedGatewayURL)!
        let owned = Dictionary(agents.filter(\.isOwned).map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var found = try discoverProfiles(url)
        // Explicitly located profiles outside the standard directory remain
        // references; revalidate their device and gateway on every refresh.
        for saved in localAgents where saved.usesExistingIdentity && owned[saved.id] != nil {
            guard let bound = try? ExistingAgentProfiles.bind(path: saved.sourceProfilePath, deviceID: saved.id, gatewayURL: url) else { continue }
            found.removeAll { $0.id == saved.id }
            found.append(bound)
        }
        // The original profile is authoritative, including edits to its name.
        // The next native registration publishes that name to the gateway.
        existingLocalAgents = found.filter { owned[$0.id] != nil }
        existingProcessIDs = Set(existingLocalAgents.compactMap {
            (try? ExistingAgentProcess.isRunning(agent: $0)) == true ? $0.id : nil
        })
    }

    /// All owner rows use this path, including devices created by the original
    /// desktop app. A missing local profile is located explicitly, never guessed.
    func startAgent(id: String) async {
        guard !preview, signedIn, !isBusy, !localTransitions.contains(id) else { return }
        if availableLocalAgents.contains(where: { $0.id == id }) {
            await startLocalAgent(id: id); return
        }
        guard let device = agents.first(where: { $0.id == id && $0.isOwned }) else { return }
        isBusy = true
        defer { isBusy = false }
        let generation = serviceGeneration
        error = nil
        do {
            try discoverExistingAgents()
            if !availableLocalAgents.contains(where: { $0.id == id }) {
                try requireWritableAgentSettings()
                guard let path = await locateProfile(for: device), generation == serviceGeneration else { return }
                let bound = try ExistingAgentProfiles.bind(path: path, deviceID: id, gatewayURL: URL(string: connectedGatewayURL)!)
                try await audit.append(AuditEvent(kind: "agent.profile_linked", source: .sharing, agentID: id,
                    detail: "Linked existing agent profile", metadata: ["gateway": connectedGatewayURL, "profile": bound.sourceProfilePath]))
                guard generation == serviceGeneration else { return }
                let previous = localAgents
                localAgents.removeAll { $0.id == id }; localAgents.append(bound)
                do { try saveLocalAgents() } catch { localAgents = previous; throw error }
                try discoverExistingAgents()
            }
            await startLocalAgent(id: id)
        } catch { if generation == serviceGeneration { self.error = error.localizedDescription } }
    }

    private func locateProfile(for agent: SharedAgent) async -> String? {
        let panel = NSOpenPanel()
        panel.title = "Locate \(agent.name)"
        panel.message = "Choose this agent’s existing profile.json. Its agent ID, permissions, and sharing will be preserved."
        panel.prompt = "Use profile"
        panel.allowedContentTypes = [.json]
        panel.canChooseDirectories = false; panel.allowsMultipleSelection = false
        panel.directoryURL = ExistingAgentProfiles.defaultWorkspaceRoot.appendingPathComponent("profiles")
        NSApp.activate(ignoringOtherApps: true)
        return await withCheckedContinuation { continuation in
            panel.begin { response in continuation.resume(returning: response == .OK ? panel.url?.path : nil) }
        }
    }

    func showSourceProfile(id: String) {
        guard let agent = availableLocalAgents.first(where: { $0.id == id }), !agent.sourceProfilePath.isEmpty else { return }
        let target = AgentProfileTarget(agent: agent, gateway: URL(string: connectedGatewayURL)!)
        guard target.id != profileTarget?.id else { return }
        guard !isSavingProfile else {
            profileNavigationNotice = "Wait for the profile save to finish before opening another profile."
            return
        }
        profileNavigationNotice = nil
        if profileHasUnsavedChanges { pendingProfileTarget = target }
        else { profileTarget = target; pendingProfileTarget = nil }
    }

    // Keep the form's identity outside the tray popover. Reopening its window
    // focuses the current draft instead of replacing it with a new setup.
    func showAgentSetup(importExisting: Bool = false, provider: LocalProvider? = nil) {
        guard signedIn, !isBusy else { return }
        if let target = agentSetupTarget {
            if target.agent != nil || target.importExisting != importExisting {
                setupNavigationNotice = "Finish or close \(target.agent.map { "the configuration for “\($0.name)”" } ?? "the current agent setup") before opening another setup."
            }
            return
        }
        setupNavigationNotice = nil
        agentSetupTarget = AgentSetupTarget(agent: nil, importExisting: importExisting, provider: provider)
    }

    func showAgentConfiguration(id: String) {
        guard signedIn, !isBusy, !localTransitions.contains(id),
              let agent = availableLocalAgents.first(where: { $0.id == id && !$0.usesExistingIdentity }) else { return }
        if let target = agentSetupTarget {
            if target.agent?.id != id {
                setupNavigationNotice = "Finish or close \(target.agent.map { "the configuration for “\($0.name)”" } ?? "the current agent setup") before configuring “\(agent.name)”."
            }
            return
        }
        setupNavigationNotice = nil
        agentSetupTarget = AgentSetupTarget(agent: agent, importExisting: false)
    }

    func closeAgentSetup(id: UUID) {
        guard agentSetupTarget?.id == id else { return }
        agentSetupTarget = nil
        setupNavigationNotice = nil
    }

    func reportProfileEditingState(targetID: String, hasChanges: Bool, isSaving: Bool) {
        // A disappearing old view must not clear the newly opened editor's state.
        guard targetID == profileTarget?.id else { return }
        if profileSaveTargetID == nil { profileHasUnsavedChanges = hasChanges }
        profileIsSaving = isSaving || profileSaveTargetID != nil
        if !hasChanges && !isSaving { pendingProfileTarget = nil }
    }

    func cancelProfileNavigation() { pendingProfileTarget = nil }

    func discardProfileChangesAndNavigate(to confirmedTarget: AgentProfileTarget? = nil) {
        guard !isSavingProfile, let target = confirmedTarget ?? pendingProfileTarget else { return }
        guard pendingProfileTarget == nil || pendingProfileTarget?.id == target.id else { return }
        profileHasUnsavedChanges = false
        profileTarget = target; pendingProfileTarget = nil
    }

    func profileRequiresRestart(id: String) -> Bool {
        localHosting[id] == true || startedLocalAgentIDs.contains(id) || existingProcessIDs.contains(id)
    }

    /// Configuration maintenance preserves restart intent. A successful disk
    /// commit is reported as saved even if restarting or a later audit fails.
    func saveSourceProfile(session: AgentProfileEditSession, draft: AgentProfileDraft,
                           restartIfRunning: Bool) async throws -> String? {
        let id = session.agent.id
        guard !preview, signedIn, !isBusy, !restorationSuspended,
              !localTransitions.contains(id), connectedGatewayURL == session.gatewayURL.absoluteString,
              let original = availableLocalAgents.first(where: { $0.id == id && $0.usesExistingIdentity }),
              original.sourceProfilePath == session.agent.sourceProfilePath else {
            throw CommandsError("Reconnect to this agent’s gateway and wait for any current operation before saving.")
        }
        isBusy = true; error = nil; localOperations[id] = .configuring
        let editingTargetID = profileTarget?.id
        profileSaveTargetID = editingTargetID ?? session.gatewayURL.absoluteString + ":" + id
        profileIsSaving = true
        let suspension = suspendAgentRestoration()
        let generation = serviceGeneration, runtime = host, gatewayAddress = connectedGatewayURL
        var stopped = false
        var externalStopAttempted = false
        defer {
            profileSaveTargetID = nil; profileIsSaving = false
            localOperations.removeValue(forKey: id); isBusy = false
            resumeAgentRestoration(suspension)
        }
        func checkCurrent() throws {
            guard generation == serviceGeneration, !Task.isCancelled else {
                throw CommandsError("The app connection changed before the profile could be saved.")
            }
        }
        do {
            let devices = try await gateway.devices()
            try checkCurrent()
            guard devices.contains(where: { $0.id == id && $0.isOwned }) else {
                throw CommandsError("You must own this agent on the connected gateway to edit its profile.")
            }
            try await AgentProfileEditor.validate(session: session, draft: draft)
            try checkCurrent()
            let fields = AgentProfileEditor.changedFieldNames(session: session, draft: draft)
            guard !fields.isEmpty else { return "No changes to save." }
            let managed = await runtime.hostingState().managedIDs.contains(id)
            try checkCurrent()
            let external = try !managed && ExistingAgentProcess.isRunning(agent: original)
            let wasRunning = managed || external
            if managed { startedLocalAgentIDs.insert(id); localHosting[id] = true }
            if external { existingProcessIDs.insert(id) }
            guard !wasRunning || restartIfRunning else {
                throw CommandsError("This agent started while you were editing. Use Save & restart to apply these changes.")
            }
            if wasRunning {
                try await AgentProfileEditor.validateNativeConfiguration(session: session, draft: draft)
                try checkCurrent()
            }
            try await audit.append(AuditEvent(kind: "agent.profile_update_requested", source: .sharing, agentID: id,
                detail: "Update original agent profile", metadata: ["gateway": gatewayAddress,
                    "changed_fields": fields.sorted().joined(separator: ", "), "restart": String(wasRunning)]))
            try checkCurrent()
            if external {
                externalStopAttempted = true
                try await ExistingAgentProcess.stop(agent: original)
                stopped = true
            } else if managed {
                stopped = await runtime.stop(id: id)
                guard stopped else { throw CommandsError("The agent’s runtime changed before it could be stopped. Try saving again.") }
            }
            try checkCurrent()
            if stopped {
                startedLocalAgentIDs.remove(id); existingProcessIDs.remove(id)
                localHosting[id] = false; localConnected.remove(id)
                if let index = agents.firstIndex(where: { $0.id == id }) { agents[index].status = "offline" }
            }
            let result = try await AgentProfileEditor.save(session: session, draft: draft)
            let updated = result.agent
            // From this point on, failures must not imply the edit was lost.
            var notices = result.warnings
            var canRestart = result.canRestart
            do {
                try await audit.append(AuditEvent(kind: "agent.profile_updated", source: .sharing, agentID: id,
                    detail: "Saved original agent profile", metadata: ["gateway": gatewayAddress,
                        "changed_fields": fields.sorted().joined(separator: ", "),
                        "permission_profile": updated.permissionProfileID]))
            } catch { canRestart = false; notices.append("The completion audit could not be written: \(error.localizedDescription)") }
            guard generation == serviceGeneration, !Task.isCancelled else {
                return "Profile saved. Start the agent again to apply the changes."
            }
            existingLocalAgents.removeAll { $0.id == id }; existingLocalAgents.append(updated)
            if let index = localAgents.firstIndex(where: { $0.id == id && $0.usesExistingIdentity }) {
                localAgents[index] = updated
                do { try saveLocalAgents() }
                catch { notices.append("The local display settings could not be refreshed: \(error.localizedDescription)") }
            }
            if profileTarget?.id == editingTargetID {
                profileTarget = AgentProfileTarget(agent: updated, gateway: session.gatewayURL)
            }
            var restarted = false
            if wasRunning && canRestart {
                do {
                    try await runtime.start(agent: updated)
                    guard generation == serviceGeneration, !Task.isCancelled else {
                        await runtime.stop(id: id)
                        return "Profile saved. Start the agent again to apply the changes."
                    }
                    restarted = true; startedLocalAgentIDs.insert(id); localHosting[id] = true
                    localConnected = await runtime.hostingState().connectedIDs
                    suppressedResumeIDs[gatewayAddress]?.remove(id)
                } catch { notices.append("The agent could not finish restarting: \(error.localizedDescription)") }
                if restarted {
                    do { try resumeStore.setResumes(true, agentID: id, gatewayURL: session.gatewayURL) }
                    catch { notices.append("The agent restarted, but its relaunch setting could not be saved: \(error.localizedDescription)") }
                }
            }
            if !notices.isEmpty {
                if wasRunning && !restarted {
                    suppressedResumeIDs[gatewayAddress, default: []].insert(id)
                    notices.append("Use Start agent to retry.")
                }
                return "Profile saved. " + notices.joined(separator: " ")
            }
            await refresh()
            return restarted ? "Profile saved and agent restarted." : "Profile saved. Changes apply the next time this agent starts on this Mac."
        } catch {
            var message = error.localizedDescription
            if stopped, generation == serviceGeneration, !Task.isCancelled {
                // A concurrent original-app edit may have caused the conflict.
                // Do not restart a configuration the user has not reloaded.
                suppressedResumeIDs[gatewayAddress, default: []].insert(id)
                message += " The agent is stopped. Reload the profile, then use Start agent when ready."
            } else if externalStopAttempted, generation == serviceGeneration {
                // SIGTERM may have been delivered even when waiting for the
                // original runtime to exit failed. Never race it with restore.
                suppressedResumeIDs[gatewayAddress, default: []].insert(id)
                if let running = try? ExistingAgentProcess.isRunning(agent: original), !running {
                    existingProcessIDs.remove(id)
                    if let index = agents.firstIndex(where: { $0.id == id }) { agents[index].status = "offline" }
                    message += " The original runtime has stopped. Reload the profile before retrying."
                } else {
                    message += " The original runtime may still be stopping. Check its status before retrying."
                }
            }
            try? await audit.append(AuditEvent(kind: "agent.profile_update_failed", source: .sharing, agentID: id,
                detail: message, metadata: ["gateway": gatewayAddress]))
            throw CommandsError(message)
        }
    }

    func restartBridge(on requestedPort: UInt16? = nil) async {
        guard !preview else { return }
        let candidate = requestedPort ?? port
        let generation = serviceGeneration, target = bridge
        if bridgeRunning, candidate == port { return }
        do {
            guard candidate >= 1024 else { throw CommandsError("Choose a port between 1024 and 65535.") }
            try await audit.append(AuditEvent(kind: "api.starting", source: .system, detail: "Local API · 127.0.0.1:\(candidate)"))
            guard generation == serviceGeneration else { return }
            try await target.start(port: candidate)
            guard generation == serviceGeneration else { return }
            port = candidate; bridgeRunning = true
            if error?.hasPrefix("Local API:") == true { error = nil }
            UserDefaults.standard.set(Int(candidate), forKey: "localAPIPort")
        } catch {
            guard generation == serviceGeneration else { return }
            let active = bridgeRunning ? " Still running on port \(port)." : ""
            self.error = "Local API: \(error.localizedDescription)\(active)"
        }
    }

    func selectAgent(_ agent: SharedAgent) {
        guard selectedAgentID != agent.id else { return }
        cancel()
        if let id = selectedAgentID { conversations[id] = messages; conversationDrafts[id] = draft }
        selectedAgentID = agent.id; messages = conversations[agent.id] ?? []
        draft = conversationDrafts[agent.id] ?? ""; inviteURL = nil; grants = []; grantsLoaded = false; grantsLoadError = nil; error = nil
    }

    func newChat() {
        cancel(); messages = []
        if let id = selectedAgentID { conversations[id] = []; conversationIDs.removeValue(forKey: id) }
    }

    func cancel() {
        sendingTask?.cancel(); sendingTask = nil; sendingID = nil; isSending = false
        messages.removeAll { $0.role == "assistant" && $0.content.isEmpty }
    }

    func send() async {
        guard let agent = selectedAgent, !agent.isOwned, agent.isOnline, signedIn, !isSending else { return }
        let text = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        guard !preview else { error = "Preview mode. Sign in from a normal launch to send messages."; return }
        draft = ""; error = nil; isSending = true
        messages.append(ChatEntry(role: "user", content: text))
        let history = messages.map { ChatMessage(role: $0.role, content: $0.content) }
        let conversationID = conversationIDs[agent.id] ?? "conv_" + UUID().uuidString.lowercased()
        conversationIDs[agent.id] = conversationID
        let entryID = UUID()
        sendingID = entryID
        messages.append(ChatEntry(id: entryID, role: "assistant", content: ""))
        let task = Task { [weak self, chat] in
            do {
                try await chat.sendUpdates(agent: agent, messages: history, source: .chat, context: .conversation(id: conversationID)) { [weak self] update in
                    await self?.applyResponse(update, entryID: entryID, agentID: agent.id)
                }
            } catch {
                if !Task.isCancelled, self?.sendingID == entryID { self?.error = error.localizedDescription }
            }
            guard let self else { return }
            if self.sendingID == entryID && self.selectedAgentID == agent.id {
                self.isSending = false
                self.sendingID = nil
                // Never leave an empty assistant message in the next history request.
                self.messages.removeAll { $0.id == entryID && $0.content.isEmpty }
                self.conversations[agent.id] = self.messages
            }
            await self.refreshAudit()
        }
        sendingTask = task
        await task.value
    }

    private func applyResponse(_ update: ChatResponseUpdate, entryID: UUID, agentID: String) {
        if sendingID == entryID, selectedAgentID == agentID, let index = messages.firstIndex(where: { $0.id == entryID }) {
            switch update {
            case .delta(let value): messages[index].content += value
            case .replace(let value): messages[index].content = value
            }
        }
    }

    func createInvite(agent: SharedAgent, email: String) async {
        guard !preview, !isBusy else { return }
        let generation = serviceGeneration
        let target = gateway
        if selectedAgentID == agent.id { inviteURL = nil }
        let grantMutationID = UUID()
        grantsMutation = (grantMutationID, agent.id)
        if selectedAgentID == agent.id { grantsReadID = UUID() }
        defer { if grantsMutation?.id == grantMutationID { grantsMutation = nil } }
        var link: URL?
        await mutation(kind: "share.invite", agentID: agent.id, detail: "Invite \(email)", afterSuccess: {
            self.grantsMutation = nil
            if generation == self.serviceGeneration && self.selectedAgentID == agent.id { self.inviteURL = link }
            await self.refreshGrants(agentID: agent.id, gateway: target, generation: generation,
                failurePrefix: "Invite created, but the access list could not be refreshed")
        }) {
            link = try await target.createInvite(deviceID: agent.id, email: email)
        }
    }

    @discardableResult func acceptInvite(value: String) async -> Bool {
        guard !preview else { return false }
        return await mutation(kind: "share.accept", detail: "Accept shared agent") {
            try await self.gateway.acceptInvite(token: value)
            await self.refresh()
        }
    }

    func loadGrants(agent: SharedAgent) async {
        // The mutation's post-operation read owns this agent's access state.
        // A refresh during the mutation could otherwise observe its old grants.
        guard !preview, grantsMutation?.agentID != agent.id else { return }
        await refreshGrants(agentID: agent.id, gateway: gateway, generation: serviceGeneration)
    }

    private func refreshGrants(agentID: String, gateway: any MenuGateway, generation: UUID,
                               failurePrefix: String? = nil) async {
        guard generation == serviceGeneration, selectedAgentID == agentID else { return }
        let readID = UUID()
        grantsReadID = readID
        do {
            let result = try await gateway.grants(deviceID: agentID)
            guard generation == serviceGeneration, selectedAgentID == agentID, grantsReadID == readID else { return }
            grants = result
            grantsLoaded = true; grantsLoadError = nil
        } catch {
            guard generation == serviceGeneration, selectedAgentID == agentID, grantsReadID == readID else { return }
            self.error = (failurePrefix.map { $0 + ": " } ?? "") + error.localizedDescription
            grantsLoaded = false; grantsLoadError = error.localizedDescription
        }
    }

    func revokeGrant(id: String) async {
        guard !preview, !isBusy else { return }
        let agentID = selectedAgentID
        let generation = serviceGeneration
        let target = gateway
        let grantMutationID = UUID()
        grantsMutation = (grantMutationID, agentID)
        grantsReadID = UUID()
        defer { if grantsMutation?.id == grantMutationID { grantsMutation = nil } }
        await mutation(kind: "share.revoke", agentID: agentID, detail: "Revoke access · \(id)", afterSuccess: {
            self.grantsMutation = nil
            if let agentID {
                if generation == self.serviceGeneration && self.selectedAgentID == agentID {
                    self.grants.removeAll { $0.id == id }
                    self.inviteURL = nil
                }
                await self.refreshGrants(agentID: agentID, gateway: target, generation: generation,
                    failurePrefix: "Access revoked, but the access list could not be refreshed")
            }
        }) {
            try await target.revokeGrant(id: id)
        }
    }

    @discardableResult func addLocalAgent(name: String, provider: LocalProvider, model: String, executable: String, workingDirectory: String,
                       permissionProfileID: String = "read-only",
                       systemPrompt: String = "", mcpConfigPath: String = "") async -> String? {
        guard !preview, signedIn, !isBusy else { return nil }
        isBusy = true; error = nil
        defer { isBusy = false }
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { error = "Enter an agent name."; return nil }
        let agent = LocalAgent(name: name, provider: provider, model: model.trimmingCharacters(in: .whitespacesAndNewlines),
                               executable: executable, workingDirectory: workingDirectory,
                               permissionProfileID: permissionProfileID,
                               systemPrompt: systemPrompt, mcpConfigPath: mcpConfigPath)
        do {
            try requireWritableAgentSettings()
            try CommandsRuntimeHost.validateConfiguration(agent: agent)
            try await audit.append(AuditEvent(kind: "agent.added", source: .sharing, agentID: agent.id, detail: "Add \(name) · \(provider.title)", metadata: ["gateway": connectedGatewayURL]))
            localAgents.append(agent)
            do { try saveLocalAgents() } catch { localAgents.removeAll { $0.id == agent.id }; throw error }
            selectAgent(SharedAgent(id: agent.id, name: agent.name, owner: "You", role: "owner"))
            await startLocalAgent(id: agent.id)
            return agent.id
        } catch { self.error = error.localizedDescription; return nil }
    }

    @discardableResult func importLocalAgentProfile(path: String) async -> String? {
        guard !preview, signedIn, !isBusy else { return nil }
        isBusy = true; error = nil
        defer { isBusy = false }
        do {
            try requireWritableAgentSettings()
            let agent = try LocalProfileImport.load(path: path)
            try CommandsRuntimeHost.validateConfiguration(agent: agent)
            try await audit.append(AuditEvent(kind: "agent.imported", source: .sharing, agentID: agent.id,
                detail: "Import settings · \(agent.name)", metadata: ["gateway": connectedGatewayURL, "permission_profile": agent.permissionProfileID]))
            localAgents.append(agent)
            do { try saveLocalAgents() } catch { localAgents.removeAll { $0.id == agent.id }; throw error }
            selectAgent(SharedAgent(id: agent.id, name: agent.name, owner: "You", role: "owner"))
            await startLocalAgent(id: agent.id)
            return agent.id
        } catch { self.error = error.localizedDescription; return nil }
    }

    @discardableResult func updateLocalAgent(_ agent: LocalAgent, restartIfRunning: Bool = false) async -> Bool {
        guard !preview else { return false }
        guard signedIn, !isBusy, !restorationSuspended, !localTransitions.contains(agent.id),
              !agent.usesExistingIdentity,
              let index = localAgents.firstIndex(where: { $0.id == agent.id && !$0.usesExistingIdentity }) else {
            error = "Wait for the agent’s current operation to finish before saving its configuration."
            return false
        }
        let previous = localAgents[index]
        guard previous != agent else { return true }
        isBusy = true; error = nil; localOperations[agent.id] = .configuring
        let suspension = suspendAgentRestoration()
        let generation = serviceGeneration, runtime = host, gatewayAddress = connectedGatewayURL
        var stopped = false, saved = false, restarted = false
        defer {
            localOperations.removeValue(forKey: agent.id); isBusy = false
            resumeAgentRestoration(suspension)
        }
        func checkCurrent() throws {
            guard generation == serviceGeneration, !Task.isCancelled else {
                throw CommandsError("The app connection changed before the configuration update finished.")
            }
        }
        do {
            try requireWritableAgentSettings()
            // Resolve the same workspace, permissions, and integrations that
            // hosting uses before interrupting a working runtime or saving.
            try CommandsRuntimeHost.validateConfiguration(agent: agent)
            try checkCurrent()
            let restart = await runtime.hostingState().managedIDs.contains(agent.id)
            try checkCurrent()
            guard !restart || restartIfRunning else {
                throw CommandsError("This agent is running. Use Save & restart to apply the configuration.")
            }
            try await audit.append(AuditEvent(kind: "agent.configuration_update_requested", source: .sharing, agentID: agent.id,
                detail: "Update \(agent.name)", metadata: ["gateway": gatewayAddress, "permission_profile": agent.permissionProfileID]))
            try checkCurrent()
            if restart {
                stopped = await runtime.stop(id: agent.id)
                guard stopped else { throw CommandsError("The agent’s runtime changed before it could be stopped. Try saving again.") }
                try checkCurrent()
                localHosting[agent.id] = false
                startedLocalAgentIDs.remove(agent.id); localConnected.remove(agent.id)
            }
            localAgents[index] = agent
            do { try saveLocalAgents() } catch { localAgents[index] = previous; throw error }
            saved = true
            try await audit.append(AuditEvent(kind: "agent.configured", source: .sharing, agentID: agent.id,
                detail: "Update \(agent.name)", metadata: ["gateway": gatewayAddress, "permission_profile": agent.permissionProfileID]))
            try checkCurrent()
            if restart {
                // Retain the configuring lock through restart. A normal Start
                // correctly refuses to run while this transaction owns it.
                try await runtime.start(agent: agent)
                guard generation == serviceGeneration, !Task.isCancelled else {
                    await runtime.stop(id: agent.id)
                    throw CommandsError("The app connection changed after the configuration was saved.")
                }
                restarted = true; startedLocalAgentIDs.insert(agent.id); localHosting[agent.id] = true
                localConnected = await runtime.hostingState().connectedIDs
                try checkCurrent()
                suppressedResumeIDs[gatewayAddress]?.remove(agent.id)
                try resumeStore.setResumes(true, agentID: agent.id, gatewayURL: URL(string: gatewayAddress)!)
            }
            await refresh()
        } catch {
            guard generation == serviceGeneration else { return saved }
            if stopped && !restarted { suppressedResumeIDs[gatewayAddress, default: []].insert(agent.id) }
            if saved {
                self.error = "Agent configuration saved. " + error.localizedDescription +
                    (stopped && !restarted ? " The agent is stopped. Use Start agent to retry." : "")
            } else {
                self.error = error.localizedDescription + (stopped ? " The previous configuration is preserved. Use Start agent to retry." : "")
                try? await audit.append(AuditEvent(kind: "agent.configuration_update_failed", source: .sharing, agentID: agent.id,
                    detail: self.error ?? error.localizedDescription, metadata: ["gateway": gatewayAddress]))
            }
        }
        return saved
    }

    func showAgentAudit(id: String) {
        let gateway = URL(string: connectedGatewayURL)!
        let name = availableLocalAgents.first { $0.id == id }?.name ?? agents.first { $0.id == id }?.name ?? id
        var sources = [AgentAuditSource(id: "native", title: "Swift runtime", url: host.runtimeAuditURL(agentID: id), format: .runtime, agentID: id),
                       AgentAuditSource(id: "application", title: "App activity", url: audit.fileURL, format: .application, agentID: id, gatewayURL: gateway)]
        let existing = availableLocalAgents.first { $0.id == id && $0.usesExistingIdentity }
        if let existing, let original = try? ExistingAgentProfiles.auditLogURL(agent: existing) {
            sources.insert(AgentAuditSource(id: "original", title: "Original runtime", url: original, format: .runtime, agentID: id), at: 0)
        }
        auditTarget = AgentAuditTarget(agentID: id, name: name, gateway: gateway, sources: sources)
    }

    func startLocalAgent(id: String, restoring: Bool = false) async {
        guard !preview, signedIn, (!restoring || !restorationSuspended), !Task.isCancelled,
              !localTransitions.contains(id), localHosting[id] != true, !startedLocalAgentIDs.contains(id),
              let agent = availableLocalAgents.first(where: { $0.id == id }) else { return }
        localOperations[id] = .starting
        defer { localOperations.removeValue(forKey: id) }
        if !restoring { error = nil }
        let generation = serviceGeneration
        let target = host
        var requestedRuntimeStart = false
        do {
            if agent.usesExistingIdentity || restoring {
                let devices = try await gateway.devices()
                guard generation == serviceGeneration, (!restoring || !restorationSuspended), !Task.isCancelled else { return }
                if restoring {
                    guard !AgentResumePolicy.candidates(savedIDs: [id], localAgents: [agent], devices: devices,
                        managedIDs: restoreExcludedIDs, pendingIDs: []).isEmpty else { return }
                }
                guard let device = devices.first(where: { $0.id == id && $0.isOwned }) else {
                    throw CommandsError("You must own this agent on the connected gateway to start it.")
                }
                guard !device.isOnline else {
                    throw CommandsError("This agent is already online. Stop its current runtime before starting it here.")
                }
            }
            if restoring {
                guard try resumeStore.agentIDs(gatewayURL: URL(string: connectedGatewayURL)!).contains(id),
                      !startedLocalAgentIDs.contains(id) else { return }
                if agent.usesExistingIdentity, try ExistingAgentProcess.isRunning(agent: agent) {
                    try await recordRestoreSkip(id: id, reason: "Agent is already running in its original local runtime", generation: generation)
                    return
                }
                try await audit.append(AuditEvent(kind: "agent.restoring", source: .system, agentID: id,
                    detail: "Restore previously running agent", metadata: ["gateway": connectedGatewayURL]))
                guard generation == serviceGeneration, !restorationSuspended, !Task.isCancelled else { return }
            }
            requestedRuntimeStart = true
            try await target.start(agent: agent, allowCredentialInteraction: !restoring)
            guard generation == serviceGeneration else { await target.stop(id: id); return }
            startedLocalAgentIDs.insert(id)
            localHosting[id] = true
            let hosting = await target.hostingState()
            guard generation == serviceGeneration else { return }
            localConnected = hosting.connectedIDs
            try resumeStore.setResumes(true, agentID: id, gatewayURL: URL(string: connectedGatewayURL)!)
            suppressedResumeIDs[connectedGatewayURL]?.remove(id)
            restoreSkipReasons.removeValue(forKey: id)
            if error == restoreErrors.removeValue(forKey: id) { error = nil }
            await refresh()
        } catch {
            if generation == serviceGeneration, !Task.isCancelled {
                self.error = restoring ? "Could not restore \(agent.name): \(error.localizedDescription)" : error.localizedDescription
                if restoring { restoreErrors[id] = self.error }
                if !requestedRuntimeStart {
                    try? await audit.append(AuditEvent(kind: "agent.start_refused", source: restoring ? .system : .sharing,
                        agentID: id, detail: error.localizedDescription, metadata: ["gateway": connectedGatewayURL]))
                }
            }
        }
    }

    func stopLocalAgent(id: String) async {
        guard !preview, signedIn, !localTransitions.contains(id) else { return }
        localOperations[id] = .stopping
        defer { localOperations.removeValue(forKey: id) }
        let generation = serviceGeneration
        let target = host
        error = nil
        var resumeSaveError: String?
        var confirmedLocal = false
        do {
            let managed = await target.hostingState().managedIDs
            guard generation == serviceGeneration else { return }
            var existing: LocalAgent?
            if !managed.contains(id) {
                try discoverExistingAgents()
                guard let agent = availableLocalAgents.first(where: { $0.id == id }), agent.usesExistingIdentity,
                      try ExistingAgentProcess.isRunning(agent: agent) else {
                    throw CommandsError("This agent is running on another host. Stop it on the Mac where its runtime is running.")
                }
                existing = agent
            }
            confirmedLocal = true
            // Record the explicit stop before awaiting network/process work.
            // Normal app shutdown uses host.stopAll() and preserves this intent.
            suppressedResumeIDs[connectedGatewayURL, default: []].insert(id)
            do { try resumeStore.setResumes(false, agentID: id, gatewayURL: URL(string: connectedGatewayURL)!) }
            catch { resumeSaveError = error.localizedDescription }
            resumeRetryAfter.removeValue(forKey: id)
            if let existing {
                try? await audit.append(AuditEvent(kind: "agent.stopping", source: .sharing, agentID: id,
                    detail: "Stop existing local runtime", metadata: ["gateway": connectedGatewayURL, "profile": existing.sourceProfilePath]))
                guard generation == serviceGeneration else { return }
                try await ExistingAgentProcess.stop(agent: existing)
            } else { await target.stop(id: id) }
            guard generation == serviceGeneration else { return }
            startedLocalAgentIDs.remove(id); existingProcessIDs.remove(id); localHosting[id] = false
            localConnected.remove(id)
            if existing != nil {
                try? await audit.append(AuditEvent(kind: "agent.stopped", source: .sharing, agentID: id,
                    detail: "Stopped sharing local agent", metadata: ["gateway": connectedGatewayURL]))
            }
            await refresh()
            guard generation == serviceGeneration else { return }
            if let index = agents.firstIndex(where: { $0.id == id }) { agents[index].status = "offline" }
            if let resumeSaveError {
                error = "Agent stopped, but its restart setting could not be saved. It may restart on the next launch. \(resumeSaveError)"
            }
        } catch {
            if generation == serviceGeneration {
                self.error = error.localizedDescription
                try? await audit.append(AuditEvent(kind: confirmedLocal ? "agent.stop_failed" : "agent.stop_refused",
                    source: .sharing, agentID: id, detail: error.localizedDescription,
                    metadata: ["gateway": connectedGatewayURL]))
            }
        }
    }

    private func saveLocalAgents() throws {
        try requireWritableAgentSettings()
        try FileManager.default.createDirectory(at: configURL.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        try JSONEncoder().encode(localAgents).write(to: configURL, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: configURL.path)
    }

    private func requireWritableAgentSettings() throws {
        if let failure = localConfigurationLoadFailure {
            throw CommandsError("Saved agent settings could not be read and were not overwritten. Repair agents.json and relaunch before saving. \(failure)")
        }
    }

    @discardableResult private func mutation(kind: String, agentID: String? = nil, detail: String,
                          afterSuccess: (() async -> Void)? = nil, operation: () async throws -> Void) async -> Bool {
        guard !isBusy else { return false }; isBusy = true; error = nil
        defer { isBusy = false }
        let id = UUID().uuidString
        let metadata = ["gateway": connectedGatewayURL]
        var acknowledged = false
        do {
            try await audit.append(AuditEvent(kind: kind + ".started", source: .sharing, agentID: agentID, requestID: id, detail: detail, metadata: metadata))
            do {
                try await operation()
                acknowledged = true
            } catch {
                try await audit.append(AuditEvent(kind: kind + ".failed", source: .sharing, agentID: agentID, requestID: id, detail: error.localizedDescription, metadata: metadata))
                throw error
            }
            // The gateway has acknowledged the change. Neither a completion
            // audit failure nor a display refresh may relabel it as failed.
            do {
                try await audit.append(AuditEvent(kind: kind + ".completed", source: .sharing, agentID: agentID, requestID: id, detail: detail, metadata: metadata))
            } catch {
                throw CommandsError("The access change succeeded, but its completion audit could not be saved: \(error.localizedDescription)")
            }
            await afterSuccess?()
        } catch { self.error = error.localizedDescription }
        await refreshAudit()
        return acknowledged
    }

    private func loadAudit() async throws { auditEvents = try await audit.recentActivity() }
    func refreshAudit() async {
        guard !preview else { return }
        do { try await loadAudit() } catch { self.error = error.localizedDescription }
    }

    private func loadPreview() {
        signedIn = true
        agents = [
            SharedAgent(id: "research", name: "Research partner", owner: "maya@example.com", status: "online"),
            SharedAgent(id: "review", name: "Code reviewer", owner: "alex@example.com", status: "online"),
            SharedAgent(id: "writing", name: "Writing room", owner: "jules@example.com", status: "offline"),
            SharedAgent(id: "my-codex", name: "My Codex", owner: "You", status: "online", role: "owner")
        ]
        selectedAgentID = "research"
        messages = [ChatEntry(role: "user", content: "What should we focus on for the lightweight app?"),
            ChatEntry(role: "assistant", content: "Three things: sharing, conversation, and trust.\n\nKeep your agents one click away in the menu bar. Give each shared agent a quiet place to chat. And keep a clear audit trail of every request.\n\nThe local API means the same agents are available in the tools you already use.")]
        auditEvents = [AuditEvent(kind: "request.completed", source: .chat, agentID: "research", detail: "Completed · Research partner")]
    }
}
