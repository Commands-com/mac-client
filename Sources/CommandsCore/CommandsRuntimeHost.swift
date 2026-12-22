import CryptoKit
import Foundation
import Security

public struct RuntimeHostingState: Sendable {
    public var managedIDs: Set<String>
    public var connectedIDs: Set<String>
    public init(managedIDs: Set<String> = [], connectedIDs: Set<String> = []) {
        self.managedIDs = managedIDs; self.connectedIDs = connectedIDs
    }
}

/// Native owner-side hosting. The menu app speaks the gateway protocol itself;
/// installed provider CLIs are the only optional external processes.
public actor CommandsRuntimeHost {
    private let gatewayURL: URL
    private let audit: AuditStore
    private let rootDirectory: URL
    private let tokenProvider: @Sendable (Bool) async throws -> String
    private let http: NativeGatewayRequest
    private let socketFactory: NativeSocketFactory
    private let execute: NativeExecute
    private let identityProvider: @Sendable (String, URL, Bool) throws -> RuntimeIdentity
    private let postQuantumIdentityProvider: @Sendable (RuntimeIdentity, String, URL, Bool) throws -> RuntimeIdentity
    private var hosts: [String: NativeRelayHost] = [:]
    private var starting = Set<String>()
    private var startTokens: [String: UUID] = [:]
    private var hosted = Set<String>()

    public init(gateway: GatewayClient, audit: AuditStore) {
        gatewayURL = gateway.baseURL; self.audit = audit
        rootDirectory = AuditStore.defaultURL.deletingLastPathComponent().appendingPathComponent("runtime")
        tokenProvider = { try await gateway.accessToken(forceRefresh: $0) }
        http = { try await gateway.request(path: $0, method: $1, body: $2) }
        socketFactory = { try await NativeWebSocket.connect(request: $0) }
        let runner = NativeProviderRunner()
        execute = { try await runner.run(profile: $0, request: $1, audit: $2, onProgress: $3) }
        identityProvider = { try Self.identity(deviceID: $0, gateway: $1, allowInteraction: $2) }
        postQuantumIdentityProvider = { try RuntimePostQuantumIdentityStore.loadOrCreate(
            identity: $0, deviceID: $1, gateway: $2, allowInteraction: $3) }
    }

    init(gatewayURL: URL, audit: AuditStore, rootDirectory: URL,
         tokenProvider: @escaping @Sendable (Bool) async throws -> String,
         http: @escaping NativeGatewayRequest, socketFactory: @escaping NativeSocketFactory,
         execute: @escaping NativeExecute,
         identityProvider: @escaping @Sendable (String, URL) throws -> RuntimeIdentity,
         postQuantumIdentityProvider: @escaping @Sendable (RuntimeIdentity, String, URL, Bool) throws -> RuntimeIdentity =
            { identity, _, _, _ in try identity.withEphemeralPQ() }) {
        self.gatewayURL = gatewayURL; self.audit = audit; self.rootDirectory = rootDirectory
        self.tokenProvider = tokenProvider; self.http = http; self.socketFactory = socketFactory
        self.execute = execute; self.identityProvider = { id, gateway, _ in try identityProvider(id, gateway) }
        self.postQuantumIdentityProvider = postQuantumIdentityProvider
    }

    public nonisolated func runtimeAuditURL(agentID: String) -> URL { profileDirectory(id: agentID).appendingPathComponent("audit.log") }

    /// Resolve the same configuration as startup before replacing a working
    /// agent. This does not write runtime state or acquire a device identity.
    public nonisolated static func validateConfiguration(agent: LocalAgent) throws {
        guard safeID(agent.id) else { throw CommandsError("This agent's identifier is invalid.") }
        // Resolution needs a root for its returned value, but validation never
        // creates it or persists the runtime policy.
        let unusedRoot = FileManager.default.temporaryDirectory.appendingPathComponent("commands-validation-" + UUID().uuidString)
        _ = try NativeAgentProfile.load(agent: agent, profileRoot: unusedRoot, persistPolicy: false)
    }

    public func runningAgentIDs() async -> Set<String> {
        await hostingState().connectedIDs
    }

    public func managedAgentIDs() -> Set<String> { hosted.intersection(hosts.keys) }

    public func hostingState() async -> RuntimeHostingState {
        var result = RuntimeHostingState()
        for (id, host) in hosts where hosted.contains(id) {
            let connected = await host.isConnected
            guard hosts[id] === host, hosted.contains(id) else { continue }
            result.managedIDs.insert(id)
            if connected { result.connectedIDs.insert(id) }
        }
        return result
    }

    public func start(agent: LocalAgent) async throws {
        try await start(agent: agent, allowCredentialInteraction: true)
    }

    public func start(agent: LocalAgent, allowCredentialInteraction: Bool) async throws {
        guard Self.safeID(agent.id), !starting.contains(agent.id) else { throw CommandsError("This agent is already starting, or its identifier is invalid.") }
        // A disconnected host still owns admitted work and its reconnect loop.
        if hosted.contains(agent.id), hosts[agent.id] != nil { return }
        starting.insert(agent.id)
        let attempt = UUID(); startTokens[agent.id] = attempt
        defer { starting.remove(agent.id); if startTokens[agent.id] == attempt { startTokens.removeValue(forKey: agent.id) } }
        if let previous = hosts.removeValue(forKey: agent.id) { await previous.stop() }
        hosted.remove(agent.id)
        var launched: NativeRelayHost?
        do {
            try await audit.append(AuditEvent(kind: "agent.starting", source: .system, agentID: agent.id,
                detail: "Starting \(agent.name)", metadata: ["gateway": gatewayURL.absoluteString,
                    "provider": agent.provider.runtimeID, "runtime_audit": runtimeAuditURL(agentID: agent.id).path]))
            guard startTokens[agent.id] == attempt, !Task.isCancelled else { throw CancellationError() }
            let displayName = agent.name
            var agent = agent.usesExistingIdentity
                ? try ExistingAgentProfiles.bind(path: agent.sourceProfilePath, deviceID: agent.id, gatewayURL: gatewayURL)
                : agent
            agent.name = displayName
            let root = profileDirectory(id: agent.id)
            let profile = try NativeAgentProfile.load(agent: agent, profileRoot: root, allowCredentialInteraction: allowCredentialInteraction)
            let existing = agent.usesExistingIdentity ? try ExistingAgentCredentials.load(agent: agent, gatewayURL: gatewayURL, allowInteraction: allowCredentialInteraction) : nil
            let runtimeAudit = NativeRuntimeAudit(url: runtimeAuditURL(agentID: agent.id))
            let conversations = NativeConversationStore(root: root.appendingPathComponent(".commands-com/conversations"), audit: runtimeAudit, settings: profile.conversationSettings)
            let legacyIdentity = try existing?.identity ?? identityProvider(agent.id, gatewayURL, allowCredentialInteraction)
            // Imported agents keep their existing Ed25519 identity. The additional
            // ML-DSA identity uses the same gateway/device scope in a new service.
            let identity = try postQuantumIdentityProvider(legacyIdentity, agent.id, gatewayURL, allowCredentialInteraction)
            if let existing {
                try await runtimeAudit.append(["event": "runtime.existing_agent_attached", "device_id": agent.id,
                    "event_id": "native.existing_agent:\(agent.id):\(AuditStore.digest(existing.identity.publicRaw))",
                    "at": NativeFileIO.timestamp(), "source_profile": agent.sourceProfilePath,
                    "previous_audit_path": existing.previousAuditURL.path,
                    "previous_conversations_path": existing.previousConversationsURL.path,
                    "previous_state_preserved": true])
            }
            let host = NativeRelayHost(profile: profile, gatewayURL: gatewayURL, identity: identity,
                audit: runtimeAudit, conversations: conversations, tokenProvider: tokenProvider,
                http: http, socketFactory: socketFactory, execute: execute)
            hosts[agent.id] = host; launched = host
            try await host.start()
            try Task.checkCancellation()
            guard startTokens[agent.id] == attempt, hosts[agent.id] === host else { throw CancellationError() }
            try await audit.append(AuditEvent(kind: "agent.started", source: .system, agentID: agent.id,
                detail: "Hosting \(agent.name)", metadata: ["gateway": gatewayURL.absoluteString,
                    "provider": profile.provider.runtimeID, "runtime_audit": runtimeAuditURL(agentID: agent.id).path]))
            guard startTokens[agent.id] == attempt, hosts[agent.id] === host else { throw CancellationError() }
            hosted.insert(agent.id)
        } catch {
            if let launched { await launched.stop(); if hosts[agent.id] === launched { hosts.removeValue(forKey: agent.id) } }
            try? await audit.append(AuditEvent(kind: "agent.start_failed", source: .system, agentID: agent.id,
                detail: error is CancellationError ? "Agent start cancelled" : error.localizedDescription,
                metadata: ["gateway": gatewayURL.absoluteString]))
            throw error
        }
    }

    @discardableResult public func stop(id: String) async -> Bool {
        let pending = startTokens.removeValue(forKey: id) != nil
        hosted.remove(id)
        let host = hosts.removeValue(forKey: id)
        guard host != nil || pending else { return false }
        await host?.stop()
        try? await audit.append(AuditEvent(kind: "agent.stopped", source: .system, agentID: id,
            detail: "Agent stopped", metadata: ["gateway": gatewayURL.absoluteString]))
        return true
    }

    public func stopAll() async {
        await withTaskGroup(of: Void.self) { group in
            for id in Set(hosts.keys).union(starting) { group.addTask { _ = await self.stop(id: id) } }
        }
    }

    private nonisolated func profileDirectory(id: String) -> URL {
        let gateway = String(AuditStore.digest(Data(gatewayURL.absoluteString.utf8)).prefix(16))
        return rootDirectory.appendingPathComponent(gateway).appendingPathComponent(Self.safeID(id) ? id : AuditStore.digest(Data(id.utf8)))
    }

    static func safeID(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= 128 && value.unicodeScalars.allSatisfy {
            CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_.:" )).contains($0)
        } && value != "." && value != ".."
    }

    private static func identity(deviceID: String, gateway: URL, allowInteraction: Bool) throws -> RuntimeIdentity {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.commands.lite.identity", kSecAttrAccount as String: gateway.absoluteString + ":" + deviceID]
        var read = query; read[kSecReturnData as String] = true; read[kSecMatchLimit as String] = kSecMatchLimitOne
        let (status, result) = NativeKeychain.copyMatching(read, allowInteraction: allowInteraction)
        if status == errSecSuccess, let data = result as? Data { return RuntimeIdentity(key: try Curve25519.Signing.PrivateKey(rawRepresentation: data)) }
        guard status == errSecItemNotFound else { throw CommandsError("Unable to read the agent identity from Keychain. Use Start agent to authorize access.") }
        let key = Curve25519.Signing.PrivateKey()
        var insert = query; insert[kSecValueData as String] = key.rawRepresentation
        insert[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard NativeKeychain.add(insert, allowInteraction: allowInteraction) == errSecSuccess else { throw CommandsError("Unable to save the agent identity in Keychain.") }
        return RuntimeIdentity(key: key)
    }
}

struct RuntimeIdentity: Sendable {
    let publicRaw: Data
    let pqPublicRaw: Data?
    private let privateRaw: Data
    fileprivate let pqPrivateRepresentation: Data?

    init(key: Curve25519.Signing.PrivateKey) {
        publicRaw = key.publicKey.rawRepresentation; privateRaw = key.rawRepresentation
        pqPublicRaw = nil; pqPrivateRepresentation = nil
    }

    private init(legacy: RuntimeIdentity, pqPublicRaw: Data, pqPrivateRepresentation: Data) {
        publicRaw = legacy.publicRaw; privateRaw = legacy.privateRaw
        self.pqPublicRaw = pqPublicRaw; self.pqPrivateRepresentation = pqPrivateRepresentation
    }

    func sign(_ data: Data) throws -> Data { try Curve25519.Signing.PrivateKey(rawRepresentation: privateRaw).signature(for: data) }

    func withEphemeralPQ() throws -> RuntimeIdentity {
        try RelayCrypto.requirePostQuantumSupport()
        if pqPublicRaw != nil, pqPrivateRepresentation != nil { return self }
        guard #available(macOS 26.0, *) else { throw GatewayError.security("Post-quantum relay encryption requires macOS 26 or later.") }
        return try attachingPQ(MLDSA65.PrivateKey().integrityCheckedRepresentation)
    }

    fileprivate func attachingPQ(_ representation: Data) throws -> RuntimeIdentity {
        try RelayCrypto.requirePostQuantumSupport()
        guard #available(macOS 26.0, *) else { throw GatewayError.security("Post-quantum relay encryption requires macOS 26 or later.") }
        guard representation.count == 64 else { throw GatewayError.security("Invalid stored post-quantum identity.") }
        let key = try MLDSA65.PrivateKey(integrityCheckedRepresentation: representation)
        return RuntimeIdentity(legacy: self, pqPublicRaw: key.publicKey.rawRepresentation, pqPrivateRepresentation: representation)
    }

    func signPQ(_ digest: Data) throws -> Data {
        try RelayCrypto.requirePostQuantumSupport()
        guard #available(macOS 26.0, *) else { throw GatewayError.security("Post-quantum relay encryption requires macOS 26 or later.") }
        guard digest.count == 64, let representation = pqPrivateRepresentation else {
            throw GatewayError.security("The agent's post-quantum signing identity is unavailable.")
        }
        return try MLDSA65.PrivateKey(integrityCheckedRepresentation: representation).signature(for: digest)
    }
}

/// A separate versioned item preserves the original Ed25519 Keychain format.
/// Bind the new key to that identity so an unexpected replacement fails closed.
enum RuntimePostQuantumIdentityStore {
    static let service = "com.commands.lite.identity.mldsa65.v2"
    private struct Record: Codable {
        let version: Int
        let edPublic: Data
        let privateRepresentation: Data
    }

    static func loadOrCreate(identity: RuntimeIdentity, deviceID: String, gateway: URL, allowInteraction: Bool,
                             read: ([String: Any], Bool) -> (OSStatus, CFTypeRef?) = { NativeKeychain.copyMatching($0, allowInteraction: $1) },
                             add: ([String: Any], Bool) -> OSStatus = { NativeKeychain.add($0, allowInteraction: $1) }) throws -> RuntimeIdentity {
        try RelayCrypto.requirePostQuantumSupport()
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: gateway.absoluteString + ":" + deviceID]
        var request = query; request[kSecReturnData as String] = true; request[kSecMatchLimit as String] = kSecMatchLimitOne

        func restored(_ result: CFTypeRef?) throws -> RuntimeIdentity {
            guard let data = result as? Data, data.count <= 4096,
                  let record = try? JSONDecoder().decode(Record.self, from: data), record.version == 2,
                  record.edPublic == identity.publicRaw else {
                throw GatewayError.security("The stored post-quantum identity is invalid or belongs to another agent identity. It was not replaced.")
            }
            return try identity.attachingPQ(record.privateRepresentation)
        }

        let (status, result) = read(request, allowInteraction)
        if status == errSecSuccess { return try restored(result) }
        guard status == errSecItemNotFound else {
            throw CommandsError("Unable to read the agent's post-quantum identity from Keychain. Use Start agent to authorize access.")
        }
        let generated = try identity.withEphemeralPQ()
        guard let representation = generated.pqPrivateRepresentation else { throw GatewayError.security("Unable to create the post-quantum identity.") }
        let record = Record(version: 2, edPublic: identity.publicRaw, privateRepresentation: representation)
        var insert = query; insert[kSecValueData as String] = try JSONEncoder().encode(record)
        insert[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let added = add(insert, allowInteraction)
        if added == errSecDuplicateItem {
            // Another starter may win creation. Reuse its key; never overwrite it.
            let (rereadStatus, winner) = read(request, allowInteraction)
            guard rereadStatus == errSecSuccess else { throw CommandsError("Unable to read the agent's post-quantum identity from Keychain.") }
            return try restored(winner)
        }
        guard added == errSecSuccess else { throw CommandsError("Unable to save the agent's post-quantum identity in Keychain.") }
        return generated
    }
}
