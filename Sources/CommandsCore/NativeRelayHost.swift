import CryptoKit
import Foundation

// These seams exercise the wire protocol with in-memory peers in tests. They
// never require a provider account, gateway account, subprocess, or Node runtime.
typealias NativeGatewayRequest = @Sendable (String, String, [String: Any]?) async throws -> Data
typealias NativeSocketFactory = @Sendable (URLRequest) async throws -> any NativeRelaySocket
typealias NativeProgressSink = @Sendable ([String: Any]) async throws -> Void
typealias NativeExecute = @Sendable (NativeAgentProfile, NativeRunRequest, NativeRuntimeAudit, @escaping NativeProgressSink) async throws -> NativeRunResult

protocol NativeRelaySocket: Sendable {
    func send(_ data: Data) async throws
    func receive() async throws -> Data
    func close() async
}

actor NativeWebSocket: NativeRelaySocket {
    private let session: URLSession
    private let task: URLSessionWebSocketTask
    private let opening: NativeWebSocketOpening
    private var sendTail: Task<Void, Error>?
    private init(request: URLRequest) {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 30
        let opening = NativeWebSocketOpening()
        self.opening = opening
        session = URLSession(configuration: config, delegate: opening, delegateQueue: nil)
        task = session.webSocketTask(with: request)
        task.maximumMessageSize = 2 * 1024 * 1024
    }
    static func connect(request: URLRequest, timeout: Duration = .seconds(30)) async throws -> NativeWebSocket {
        let socket = NativeWebSocket(request: request)
        try await socket.open(timeout: timeout)
        return socket
    }
    private func open(timeout: Duration) async throws {
        task.resume()
        do {
            // Match the desktop runtime's `open` event. Waiting for a pong
            // before returning prevents the caller from sending agent.hello
            // and starting its receive loop, even after the gateway is online.
            try await opening.wait(timeout: timeout)
            try Task.checkCancellation()
        } catch { task.cancel(with: .goingAway, reason: nil); session.invalidateAndCancel(); throw error }
    }
    func send(_ data: Data) async throws {
        let previous = sendTail, task = task
        // Preserve ordering, but a failed predecessor must not become the
        // error for every later write. The host retires a failed transport.
        let operation = Task {
            _ = try? await previous?.value
            try Task.checkCancellation()
            try await task.send(.string(String(decoding: data, as: UTF8.self)))
        }
        sendTail = operation
        try await operation.value
    }
    func receive() async throws -> Data {
        switch try await task.receive() {
        case .data(let data): return data
        case .string(let value): return Data(value.utf8)
        @unknown default: throw CommandsError("Unsupported gateway frame.")
        }
    }
    func close() { sendTail?.cancel(); task.cancel(with: .goingAway, reason: nil); session.invalidateAndCancel() }
}

actor NativeRelayHost {
    private let profile: NativeAgentProfile
    private let gatewayURL: URL
    private let identity: RuntimeIdentity
    private let audit: NativeRuntimeAudit
    private let conversations: NativeConversationStore
    private let uploads: NativeRelayUploads
    private let tokenProvider: @Sendable (Bool) async throws -> String
    private let http: NativeGatewayRequest
    private let socketFactory: NativeSocketFactory
    private let execute: NativeExecute
    private var socket: (any NativeRelaySocket)?
    private var generation: UInt64 = 0
    private var stopped = false
    private var connected = false
    private var reader: Task<Void, Never>?
    private var heartbeat: Task<Void, Never>?
    private var reconnect: Task<Void, Never>?
    private var inboundTasks: [UUID: Task<Void, Never>] = [:]
    private var inboundTails: [String: (id: UUID, task: Task<Void, Never>)] = [:]
    private var inboundBytes = 0
    private var transportToken: String?
    private var transportSequence: UInt64 = 1
    private var sessions: [String: RelaySession] = [:]
    private var jobs: [String: RelayJob] = [:]
    private var pendingResults: [String: (job: RelayJob, result: NativeRunResult)] = [:]
    private var queue: [String] = []
    private var queueReservations = Set<String>()
    private var activeConversations = Set<String>()
    private var admissions: [String: [UUID]] = [:]
    private var ownerID: String?
    private var maintaining = false
    private let maximumConcurrent = 3
    private let maximumQueue = 10
    var isConnected: Bool { connected && !stopped }

    init(profile: NativeAgentProfile, gatewayURL: URL, identity: RuntimeIdentity,
         audit: NativeRuntimeAudit, conversations: NativeConversationStore,
         tokenProvider: @escaping @Sendable (Bool) async throws -> String,
         http: @escaping NativeGatewayRequest, socketFactory: @escaping NativeSocketFactory,
         execute: @escaping NativeExecute) {
        self.profile = profile; self.gatewayURL = gatewayURL; self.identity = identity
        self.audit = audit; self.conversations = conversations; self.tokenProvider = tokenProvider
        self.http = http; self.socketFactory = socketFactory; self.execute = execute
        uploads = NativeRelayUploads(profile: profile, audit: audit)
    }

    func start() async throws {
        guard !stopped else { throw CancellationError() }
        try await maintenance()
        try await connect()
    }

    private func connect() async throws {
        try Task.checkCancellation()
        guard !stopped else { throw CancellationError() }
        let attempt = generation + 1; generation = attempt
        guard let pqPublic = identity.pqPublicRaw else {
            throw GatewayError.security("Post-quantum encryption is required. Upgrade to macOS 26 or later and restart the agent to create its secure identity.")
        }
        _ = try await http("/gateway/v1/devices/\(Self.segment(profile.id))/identity-key", "PUT", [
            "algorithm": "ed25519", "public_key": identity.publicRaw.base64EncodedString(),
            "pq_algorithm": "ml-dsa-65", "pq_public_key": pqPublic.base64EncodedString(), "display_name": profile.name])
        let token = try await tokenProvider(false)
        ownerID = Self.ownerID(fromTrustedToken: token)
        guard !stopped, attempt == generation else { throw CancellationError() }
        var components = URLComponents(url: try GatewayEndpoint.url(baseURL: gatewayURL, path: "/gateway/v1/agent/connect"), resolvingAgainstBaseURL: false)!
        components.scheme = gatewayURL.scheme == "https" ? "wss" : "ws"
        components.queryItems = [URLQueryItem(name: "device_id", value: profile.id)]
        var request = URLRequest(url: components.url!); request.timeoutInterval = 30
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue(profile.id, forHTTPHeaderField: "X-Device-Id")
        let opened = try await socketFactory(request)
        guard !stopped, attempt == generation else { await opened.close(); throw CancellationError() }
        socket = opened; transportToken = nil; transportSequence = 1
        do {
        try await send(["type": "agent.hello", "device_id": profile.id, "agent_version": "0.1.0-swift",
            "capabilities": ["plaintext_prompt_execution": false, "handshake_ack_http": true,
                "handshake_protocol_versions": [2], "crypto_suites": [RelayCrypto.pqSuite], "post_quantum_required": true,
                "encrypted_frames": true, "encrypted_algorithms": ["aes-256-gcm"], "conversation_continuity": true,
                "compaction": true, "attachments": true, "session_control_frames": true]])
        try await audit.append(["event": "runtime.connected", "device_id": profile.id, "at": Self.now()])
        } catch { await opened.close(); socket = nil; throw error }
        guard !stopped, attempt == generation else { await opened.close(); throw CancellationError() }
        connected = true
        reader = Task { [weak self] in
            do {
                while !Task.isCancelled {
                    let frame = try await opened.receive()
                    guard !Task.isCancelled else { break }
                    await self?.receive(frame, generation: attempt)
                }
            } catch { await self?.disconnected(generation: attempt) }
        }
        heartbeat = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(20)); try Task.checkCancellation(); try await self?.beat(generation: attempt) }
                catch { if !Task.isCancelled { await self?.disconnected(generation: attempt) }; return }
            }
        }
    }

    private func beat(generation: UInt64) async throws {
        guard generation == self.generation, !stopped else { return }
        try await send(["type": "heartbeat", "device_id": profile.id, "at": Self.now()])
        let ttl = Self.bounded(profile.conversationSettings["session_idle_ttl_ms"], fallback: 7_200_000, minimum: 900_000, maximum: 86_400_000)
        for session in sessions.values where Date().timeIntervalSince(session.lastActivity) * 1000 > Double(ttl) {
            await cancel(sessionID: session.id, handshakeID: session.handshakeID, reason: "idle_timeout")
        }
        try await maintenance()
    }

    private func maintenance() async throws {
        guard !maintaining, !stopped else { return }
        maintaining = true; defer { maintaining = false }
        await retryPendingResults()
        try await uploads.expirePending()
        let deleted = try await conversations.sweepRetention(settings: profile.conversationSettings)
        let cleaned = try await uploads.purge(conversationIDs: deleted)
        try await conversations.confirmUploadCleanup(conversationIDs: cleaned)
    }

    private func disconnected(generation: UInt64) async {
        guard generation == self.generation, !stopped, connected else { return }
        connected = false; heartbeat?.cancel(); reader?.cancel()
        let oldSocket = socket; socket = nil; sessions.removeAll()
        cancelInboundFrames()
        await oldSocket?.close()
        // Admitted work completes durably after a relay disconnect. A logical
        // retry can bind its eventual result to a fresh authenticated session.
        try? await audit.append(["event": "runtime.disconnected", "device_id": profile.id, "at": Self.now()])
        guard generation == self.generation, !stopped, !connected else { return }
        reconnect = Task { [weak self] in
            var delay = 1
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: .seconds(delay)); try Task.checkCancellation()
                    guard let self else { return }
                    try await self.connect(); return
                } catch is CancellationError { return }
                catch { delay = min(delay * 2, 30) }
            }
        }
    }

    func stop() async {
        guard !stopped else { return }
        stopped = true; connected = false; generation += 1
        reader?.cancel(); heartbeat?.cancel(); reconnect?.cancel()
        let incoming = Array(inboundTasks.values)
        cancelInboundFrames()
        let oldSocket = socket; socket = nil
        await oldSocket?.close()
        // Finish any already admitted frame before taking the final job
        // snapshot and releasing conversation locks. No new frames can enter.
        for task in incoming { await task.value }
        let all = Array(jobs.values)
        queue.removeAll(); all.forEach { $0.expiry?.cancel(); $0.task?.cancel() }
        for job in all {
            if let task = job.task { await task.value }
            else { try? await recordFailure(job, error: "inbound_turn_cancelled") }
        }
        await retryPendingResults()
        sessions.removeAll(); jobs.removeAll(); activeConversations.removeAll()
        try? await conversations.close()
        try? await audit.append(["event": "runtime.stopped", "device_id": profile.id, "at": Self.now()])
    }

    private func send(_ payload: [String: Any], encryptedSession: RelaySession? = nil) async throws {
        guard let socket, !stopped else { throw CancellationError() }
        var frame = payload
        if let transportToken, !["heartbeat", "ping"].contains(frame["type"] as? String ?? "") {
            guard transportSequence < 9_007_199_254_740_991 else { throw CommandsError("transport_sequence_exhausted") }
            frame["transport_token"] = transportToken; frame["t_seq"] = transportSequence
        }
        let data = try NativeJSON.data(withJSONObject: frame, options: [.sortedKeys, .withoutEscapingSlashes])
        // The gateway bounds the complete agent frame, not just its decoded
        // payload. Reject locally before consuming either sequence number.
        guard data.count <= Self.maximumFrameBytes else { throw CommandsError("relay_payload_too_large") }
        if frame["t_seq"] != nil { transportSequence += 1 }
        encryptedSession?.outgoing += 1
        let attempt = generation
        do { try await socket.send(data) }
        catch {
            // Do not wait for the reader or heartbeat to notice a broken write.
            // Retire its crypto sequences before admitting another transport.
            await disconnected(generation: attempt)
            throw error
        }
    }

    private func receive(_ data: Data, generation: UInt64) async {
        guard generation == self.generation, !stopped, connected else { return }
        guard data.count <= 2 * 1024 * 1024,
              let frame = (try? NativeJSON.parse( data)) as? [String: Any],
              let type = Self.string(frame, "type", "event") else {
            try? await send(["type": "agent.error", "error": "invalid_message_shape"]); return
        }
        if ["session.handshake.request", "session.message", "session.cancel"].contains(type),
           let id = Self.string(frame, "session_id", "sessionId"), CommandsRuntimeHost.safeID(id) {
            // A slow HTTP handshake ACK must not stall another session's
            // cancellation or transport maintenance. Each session remains FIFO,
            // including its authentication handshake and encrypted sequences.
            guard inboundTasks.count < 256, inboundBytes + data.count <= 16 * 1024 * 1024 else {
                await disconnected(generation: generation); return
            }
            let previous = inboundTails[id]?.task
            let taskID = UUID(), bytes = data.count
            inboundBytes += bytes
            let task = Task { [weak self] in
                await previous?.value
                if !Task.isCancelled { await self?.handle(frame, type: type, generation: generation) }
                await self?.finishInboundFrame(id: id, taskID: taskID, bytes: bytes)
            }
            inboundTasks[taskID] = task
            inboundTails[id] = (taskID, task)
        } else {
            await handle(frame, type: type, generation: generation)
        }
    }

    private func finishInboundFrame(id: String, taskID: UUID, bytes: Int) {
        if inboundTasks.removeValue(forKey: taskID) != nil { inboundBytes -= bytes }
        if inboundTails[id]?.id == taskID { inboundTails.removeValue(forKey: id) }
    }

    private func cancelInboundFrames() {
        inboundTasks.values.forEach { $0.cancel() }
        // Keep cancelled work accounted for until it actually exits. Otherwise
        // repeated reconnects could exceed the frame/task bounds while an HTTP
        // acknowledgement is still unwinding.
        inboundTails.removeAll()
    }

    private func handle(_ frame: [String: Any], type: String, generation: UInt64) async {
        guard generation == self.generation, !stopped, connected else { return }
        do {
            switch type {
            case "gateway.connected", "heartbeat": return
            case "transport.init":
                guard let token = frame["transport_token"] as? String, !token.isEmpty, token.utf8.count <= 16_384 else { return }
                transportToken = token
                transportSequence = UInt64(Self.bounded(frame["t_seq_start"], fallback: 1, minimum: 1, maximum: 9_007_199_254_740_990))
            case "transport.renew":
                guard let token = frame["transport_token"] as? String, !token.isEmpty, token.utf8.count <= 16_384 else { return }
                transportToken = token
            case "ping": try await send(["type": "heartbeat", "device_id": profile.id, "at": Self.now()])
            case "session.handshake.request": try await handshake(frame)
            case "session.message": await message(frame)
            case "session.cancel":
                if let id = Self.string(frame, "session_id", "sessionId") {
                    await cancel(sessionID: id, handshakeID: Self.string(frame, "handshake_id", "handshakeId"), reason: "cancelled")
                }
            default: try await send(["type": "agent.error", "error": "unsupported_type", "received_type": String(type.prefix(128))])
            }
        } catch {
            guard generation == self.generation, !stopped, connected, !Task.isCancelled else { return }
            try? await send(["type": "agent.error", "error": "gateway_frame_failed"])
        }
    }

    private func handshake(_ frame: [String: Any]) async throws {
        guard let version = frame["protocol_version"] as? NSNumber,
              CFGetTypeID(version) != CFBooleanGetTypeID(), version.doubleValue == 2,
              frame["crypto_suite"] as? String == RelayCrypto.pqSuite else {
            try await send(["type": "session.handshake.ack", "status": "error",
                "session_id": Self.string(frame, "session_id", "sessionId") ?? "",
                "handshake_id": Self.string(frame, "handshake_id", "handshakeId") ?? "",
                "error": "post_quantum_upgrade_required: Update the client and gateway; this agent requires post-quantum encryption."])
            return
        }
        guard let id = Self.string(frame, "session_id", "sessionId"), CommandsRuntimeHost.safeID(id),
              let handshakeID = Self.string(frame, "handshake_id", "handshakeId"), CommandsRuntimeHost.safeID(handshakeID),
              let clientKey = frame["client_ephemeral_public_key"] as? String,
              let nonce = frame["client_session_nonce"] as? String, nonce.utf8.count <= 1024 else {
            try await send(["type": "session.handshake.ack", "status": "error", "error": "missing_handshake_fields"]); return
        }
        let conversationID = Self.string(frame, "conversation_id", "conversationId")
        let requester = Self.requester(frame)
        let input: [String: Any] = ["session": id, "handshake": handshakeID, "client": clientKey,
            "protocol_version": 2, "crypto_suite": RelayCrypto.pqSuite,
            "nonce": nonce, "conversation": conversationID ?? "", "requester": requester ?? ""]
        let fingerprint = AuditStore.digest(try NativeJSON.data(withJSONObject: input, options: [.sortedKeys]))
        if let existing = sessions[id] {
            guard existing.handshakeFingerprint == fingerprint else {
                try await send(["type": "session.handshake.ack", "status": "error", "session_id": id, "handshake_id": handshakeID, "error": "handshake_conflict"]); return
            }
            try await send(existing.ack); return
        }
        guard sessions.count < 256 else { throw CommandsError("handshake_capacity_exceeded") }
        guard let pqPublic = identity.pqPublicRaw else { throw GatewayError.security("Post-quantum agent identity is unavailable.") }
        _ = try RelayCrypto.decodeCanonicalBase64(nonce, count: 16, label: "client nonce")
        let kem = try RelayCrypto.encapsulatePQ(publicKey: clientKey)
        let transcript = try RelayCrypto.transcriptV2(sessionID: id, handshakeID: handshakeID, deviceID: profile.id,
            conversationID: conversationID, clientKey: clientKey, nonce: nonce, kemCiphertext: kem.ciphertext,
            edIdentity: identity.publicRaw.base64EncodedString(), pqIdentity: pqPublic.base64EncodedString())
        let keys = try RelayCrypto.keysV2(sharedSecret: kem.sharedSecret, transcript: transcript)
        let signature = try identity.sign(transcript).base64EncodedString()
        let pqSignature = try identity.signPQ(transcript).base64EncodedString()
        var ack: [String: Any] = ["type": "session.handshake.ack", "status": "ok", "session_id": id,
            "handshake_id": handshakeID, "protocol_version": 2, "crypto_suite": RelayCrypto.pqSuite,
            "agent_kem_ciphertext": kem.ciphertext, "agent_pq_identity_signature": pqSignature,
            "agent_identity_signature": signature, "transcript_hash": transcript.base64EncodedString(), "gateway_ack_posted": false]
        if let conversationID { ack["conversation_id"] = conversationID }
        // Install before awaiting HTTP: identical retries share the key schedule.
        let session = RelaySession(id: id, handshakeID: handshakeID, conversationID: conversationID,
            requesterID: requester, keys: keys, fingerprint: fingerprint, ack: ack)
        session.requesterEmail = Self.observedRequesterField(frame, keys: ["requester_email", "requesterEmail"], nestedKeys: ["email"])
        session.requesterDisplayName = Self.observedRequesterField(frame, keys: ["requester_display_name", "requesterDisplayName"], nestedKeys: ["display_name", "displayName", "name"])
        sessions[id] = session
        do {
            try await audit.append(["event": "session.handshake.acknowledged", "event_id": "handshake:\(id):\(handshakeID)",
                "at": Self.now(), "device_id": profile.id, "session_id": id, "handshake_id": handshakeID])
        } catch { if sessions[id] === session { sessions.removeValue(forKey: id) }; throw error }
        do {
            _ = try await http("/gateway/v1/sessions/\(Self.segment(id))/handshake/agent-ack", "POST", [
                "device_id": profile.id, "handshake_id": handshakeID,
                "protocol_version": 2, "crypto_suite": RelayCrypto.pqSuite,
                "agent_kem_ciphertext": kem.ciphertext, "agent_pq_identity_signature": pqSignature,
                "agent_identity_signature": signature, "transcript_hash": transcript.base64EncodedString()])
            session.ack["gateway_ack_posted"] = true
        } catch {
            // HTTP acknowledgement is redundant with the authenticated socket ACK.
        }
        guard sessions[id] === session else { return }
        try await send(session.ack)
    }

    private func message(_ frame: [String: Any]) async {
        guard let id = Self.string(frame, "session_id", "sessionId"), let session = sessions[id] else { return }
        let messageID = Self.string(frame, "message_id", "messageId") ?? ""
        guard !messageID.isEmpty, messageID.utf8.count <= 512 else { return }
        var encrypted = true
        do {
            if let incomingHandshake = Self.string(frame, "handshake_id", "handshakeId"), incomingHandshake != session.handshakeID { throw CommandsError("handshake_mismatch") }
            let cryptoFields = ["alg", "nonce", "iv", "ciphertext", "tag", "auth_tag", "authTag", "aad", "direction", "seq"]
            let hasCrypto = cryptoFields.contains { frame[$0] != nil }
            if let explicit = frame["encrypted"], !(explicit is NSNumber && CFGetTypeID(explicit as! NSNumber) == CFBooleanGetTypeID()) { throw CommandsError("missing_encrypted_fields") }
            if (frame["encrypted"] as? Bool) == false && hasCrypto { throw CommandsError("missing_encrypted_fields") }
            encrypted = hasCrypto || (frame["encrypted"] as? Bool == true)
            guard encrypted else { throw CommandsError("post_quantum_encryption_required") }
            let payload: [String: Any]
            let conversationID: String
            if encrypted {
                var canonical = frame
                if canonical["tag"] == nil { canonical["tag"] = frame["auth_tag"] ?? frame["authTag"] }
                let plain = try RelayCrypto.decrypt(canonical, key: session.keys.clientToAgent, sessionID: id,
                    messageID: messageID, expectedSequence: session.incoming, direction: "client_to_agent")
                session.incoming += 1 // Consume every authenticated frame, even invalid payloads.
                guard let inner = try NativeJSON.parse( plain) as? [String: Any],
                      Self.string(inner, "session_id", "sessionId") == id,
                      Self.string(inner, "message_id", "messageId") == messageID,
                      let conversation = Self.string(inner, "conversation_id", "conversationId") else { throw CommandsError("identifier_mismatch") }
                if let outer = Self.string(frame, "conversation_id", "conversationId"), outer != conversation { throw CommandsError("conversation_id_mismatch") }
                if let pinned = session.conversationID, pinned != conversation { throw CommandsError("conversation_id_mismatch") }
                payload = inner; conversationID = conversation
            } else {
                payload = frame
                guard (Self.string(frame, "kind", "message_kind") ?? "prompt") == "prompt" else { throw CommandsError("encryption_required") }
                conversationID = session.legacyConversationID
            }
            guard let requesterID = Self.requester(frame) ?? session.requesterID, !requesterID.isEmpty, requesterID.utf8.count <= 512 else { throw CommandsError("requester_identity_missing") }
            if let pinned = session.requesterID, requesterID != pinned { throw CommandsError("requester_identity_mismatch") }
            session.requesterID = requesterID; session.lastActivity = Date()
            if !encrypted {
                try await legacyPrompt(session, messageID: messageID, requesterID: requesterID, payload: payload)
                return
            }
            if encrypted { session.conversationID = conversationID }
            let kind = Self.string(payload, "kind") ?? "prompt"
            let ticket = ["prompt", "compact"].contains(kind) ? UUID() : nil
            let compactWasBusy = kind == "compact" && (!(admissions[conversationID] ?? []).isEmpty ||
                jobs.values.contains { $0.conversationID == conversationID && $0.messageID != messageID } ||
                pendingResults.values.contains { $0.job.conversationID == conversationID && $0.job.messageID != messageID })
            if let ticket { admissions[conversationID, default: []].append(ticket) }
            defer {
                if let ticket {
                    admissions[conversationID]?.removeAll { $0 == ticket }
                    if admissions[conversationID]?.isEmpty == true { admissions.removeValue(forKey: conversationID) }
                }
            }
            let conversation = try await conversations.bind(id: conversationID, requesterID: requesterID, deviceID: profile.id,
                cwd: profile.workingDirectory, provider: profile.provider.runtimeID, model: profile.model, isOwner: requesterID == ownerID)
            guard sessions[id] === session, !stopped else { return }
            if !session.bound && encrypted {
                session.bound = true
                try await sendPayload(session, messageID: messageID, type: "session.control", payload: [
                    "kind": "conversation.state", "conversation_id": conversationID, "status": "active",
                    "resumable": conversation.providerSessionID != nil, "provider_id": profile.provider.runtimeID,
                    "compaction_supported": true, "capabilities": ["stateless.v1"], "uploads": await uploads.info(conversationID: conversationID)])
            }
            var stateless = false
            if let value = payload["stateless"] {
                guard let flag = value as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID(),
                      encrypted, kind == "prompt" else { throw CommandsError("invalid_stateless") }
                stateless = flag.boolValue
                if stateless && !session.statelessNegotiated { throw CommandsError("stateless_not_negotiated") }
            }
            if kind == "history.request" {
                try await history(session, messageID: messageID, conversationID: conversationID, payload: payload); return
            }
            if kind == "context.request" {
                // Capability confirmation is encrypted with this session's
                // authenticated key; plaintext or handshake metadata cannot
                // negotiate independent requests.
                session.statelessNegotiated = true
                try await context(session, messageID: messageID, conversationID: conversationID); return
            }
            if kind.hasPrefix("attachment.") {
                let ack = try await uploads.handle(kind: kind, conversationID: conversationID, requesterID: requesterID,
                    payload: payload, messageID: messageID)
                try await sendPayload(session, messageID: messageID, type: "session.control", payload: ack); return
            }
            guard kind == "prompt" || kind == "compact" else { throw CommandsError("unsupported_kind") }
            if compactWasBusy { throw CommandsError("conversation_busy") }
            // Reserve admission order before the first store await. Otherwise a
            // later session can append a prompt before this compact's cutoff.
            if let ticket {
                while admissions[conversationID]?.first != ticket {
                    try await Task.sleep(for: .milliseconds(2))
                }
                try Task.checkCancellation()
            }
            let prompt = kind == "compact" ? String((Self.string(payload, "instructions") ?? "").prefix(2000)) : (Self.string(payload, "prompt", "text", "message") ?? "")
            guard kind == "compact" || !prompt.isEmpty else { throw CommandsError("missing_prompt") }
            if let violation = profile.policy.promptViolation(prompt) { throw CommandsError(violation) }
            let attachments = payload["attachments"] as? [[String: Any]] ?? []
            var fingerprintFields: [String: Any] = ["kind": kind, "prompt": prompt,
                "requester": requesterID, "attachments": attachments]
            if stateless { fingerprintFields["stateless"] = true }
            let fingerprint = AuditStore.digest(try NativeJSON.data(withJSONObject: fingerprintFields, options: [.sortedKeys]))
            let key = conversationID + ":" + messageID
            if let job = jobs[key] ?? pendingResults[key]?.job {
                guard job.fingerprint == fingerprint else { throw CommandsError("message_id_conflict") }
                job.sessionID = id; job.encrypted = encrypted
                try await sendPayload(session, messageID: messageID, type: "session.progress", payload: ["status": "queued"], encrypted: encrypted)
                return
            }
            guard queue.count + queueReservations.count < maximumQueue else { throw CommandsError("conversation_queue_full") }
            queueReservations.insert(key)
            defer { queueReservations.remove(key) }
            let admission = try await conversations.begin(conversationID: conversationID, messageID: messageID, fingerprint: fingerprint, prompt: prompt, executionDeferred: true)
            switch admission {
            case .replay(let result):
                if kind == "compact" {
                    try await conversations.compact(conversationID: conversationID, summary: result.text, messageID: messageID)
                    let summary = NativeConversationStore.normalizedResult(result, forCompaction: true).text
                    try await sendCompact(session, messageID: messageID, summary: summary, durationMS: result.usage["native_compact_duration_ms"] ?? 0)
                } else { try await sendResult(session, messageID: messageID, result: result, encrypted: encrypted) }
            case .replayError(let error):
                if kind == "compact", error == "not_enough_history" {
                    try await sendPayload(session, messageID: messageID, type: "session.control", payload: ["kind": "compact.result", "conversation_id": conversationID,
                        "ok": true, "strategy": "skipped", "reason": "not_enough_history", "duration_ms": 0])
                } else { throw CommandsError(error) }
            case .pending:
                guard let job = jobs[key] ?? pendingResults[key]?.job, job.fingerprint == fingerprint else { throw CommandsError("conversation_outcome_unknown") }
                job.sessionID = id; job.encrypted = encrypted
                try await sendPayload(session, messageID: messageID, type: "session.progress", payload: ["status": "queued"], encrypted: encrypted)
            case .new(let auditID):
                do {
                    let email = Self.observedRequesterField(frame, keys: ["requester_email", "requesterEmail"], nestedKeys: ["email"]) ?? session.requesterEmail
                    let displayName = Self.observedRequesterField(frame, keys: ["requester_display_name", "requesterDisplayName"], nestedKeys: ["display_name", "displayName", "name"]) ?? session.requesterDisplayName
                    let receivedAt = Self.observedString(Self.string(frame, "received_at", "receivedAt"), maximumBytes: 128) ?? Self.now()
                    try await audit.append(["event": "session.message.received", "event_id": "request:\(auditID):\(id)", "at": Self.now(),
                        "device_id": profile.id, "session_id": id, "handshake_id": session.handshakeID,
                        "conversation_id": conversationID, "message_id": messageID, "requester_uid": requesterID,
                        "received_at": receivedAt, "requester_email": email as Any? ?? NSNull(),
                        "requester_display_name": displayName as Any? ?? NSNull(),
                        "requester": ["uid": requesterID, "email": email as Any? ?? NSNull(), "display_name": displayName as Any? ?? NSNull()],
                        "cwd": profile.workingDirectory, "encrypted": encrypted, "stateless": stateless, "prompt": prompt])
                } catch {
                    try? await conversations.fail(conversationID: conversationID, messageID: messageID, error: "audit_unavailable")
                    throw CommandsError("audit_unavailable")
                }
                let job = RelayJob(key: key, auditID: auditID, conversationID: conversationID, messageID: messageID, sessionID: id,
                    requesterID: requesterID, fingerprint: fingerprint, prompt: prompt, kind: kind, attachments: attachments,
                    encrypted: encrypted, stateless: stateless, timeouts: Self.timeouts(provider: profile.provider, providerConfig: profile.providerConfig, payload: payload, kind: kind))
                queueReservations.remove(key); jobs[key] = job; queue.append(key)
                job.expiry = Task { [weak self] in
                    do { try await Task.sleep(for: .seconds(job.queueSeconds)); try Task.checkCancellation(); await self?.expireQueued(job) }
                    catch { }
                }
                try? await sendPayload(session, messageID: messageID, type: "session.progress", payload: ["status": "queued"], encrypted: encrypted)
                pump()
            }
        } catch {
            let code = Self.errorCode(error)
            try? await sendPayload(session, messageID: messageID, type: "session.error", payload: ["error": code], encrypted: encrypted)
        }
    }

    private func legacyPrompt(_ session: RelaySession, messageID: String, requesterID: String, payload: [String: Any]) async throws {
        guard let prompt = Self.string(payload, "prompt", "text", "message") else { throw CommandsError("missing_prompt") }
        if let violation = profile.policy.promptViolation(prompt) { throw CommandsError(violation) }
        let key = session.legacyConversationID + ":" + messageID
        guard jobs[key] == nil else { throw CommandsError("conversation_busy") }
        guard queue.count + queueReservations.count < maximumQueue else { throw CommandsError("conversation_queue_full") }
        queueReservations.insert(key); defer { queueReservations.remove(key) }
        let auditID = key + ":" + UUID().uuidString
        try await audit.append(["event": "session.message.received", "event_id": "request:\(auditID)", "at": Self.now(),
            "device_id": profile.id, "session_id": session.id, "handshake_id": session.handshakeID,
            "message_id": messageID, "requester_uid": requesterID, "cwd": profile.workingDirectory,
            "encrypted": false, "legacy_plaintext": true, "prompt": prompt])
        guard sessions[session.id] === session, !stopped else { throw CancellationError() }
        let job = RelayJob(key: key, auditID: auditID, conversationID: session.legacyConversationID, messageID: messageID,
            sessionID: session.id, requesterID: requesterID, fingerprint: AuditStore.digest(Data(prompt.utf8)),
            prompt: prompt, kind: "prompt", attachments: [], encrypted: false, stateless: true,
            timeouts: Self.timeouts(provider: profile.provider, providerConfig: profile.providerConfig, payload: payload))
        queueReservations.remove(key); jobs[key] = job; queue.append(key)
        job.expiry = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(job.queueSeconds)); try Task.checkCancellation(); await self?.expireQueued(job) }
            catch { }
        }
        try? await sendPayload(session, messageID: messageID, type: "session.progress", payload: ["status": "queued"], encrypted: false)
        pump()
    }

    private func pump() {
        guard !stopped else { return }
        while activeConversations.count < maximumConcurrent, pendingResults.count < 256,
              let index = queue.firstIndex(where: { key in jobs[key].map { candidate in
                  !activeConversations.contains(candidate.conversationID) && !pendingResults.values.contains { $0.job.conversationID == candidate.conversationID }
              } ?? false }) {
            let key = queue.remove(at: index)
            guard let job = jobs[key] else { continue }
            if job.deadline <= Date() { scheduleExpired(job); continue }
            job.expiry?.cancel(); job.expiry = nil
            activeConversations.insert(job.conversationID)
            job.task = Task { [weak self] in await self?.run(job) }
        }
    }

    private func expireQueued(_ job: RelayJob) {
        guard jobs[job.key] === job, job.task == nil else { return }
        queue.removeAll { $0 == job.key }; scheduleExpired(job); pump()
    }
    private func scheduleExpired(_ job: RelayJob) {
        job.task = Task { [weak self] in await self?.finishExpired(job) }
    }
    private func finishExpired(_ job: RelayJob) async {
        defer { jobs.removeValue(forKey: job.key) }
        do { try await recordFailure(job, error: "inbound_turn_queue_expired") }
        catch { return }
        if let session = sessions[job.sessionID] {
            try? await sendPayload(session, messageID: job.messageID, type: "session.error", payload: ["error": "inbound_turn_queue_expired"], encrypted: job.encrypted)
        }
    }

    private func run(_ job: RelayJob) async {
        let startedAt = Date()
        var produced: NativeRunResult?
        defer { jobs.removeValue(forKey: job.key); activeConversations.remove(job.conversationID); pump() }
        do {
            try Task.checkCancellation()
            let conversation: NativeConversation
            if job.encrypted {
                conversation = try await conversations.bind(id: job.conversationID, requesterID: job.requesterID, deviceID: profile.id,
                    cwd: profile.workingDirectory, provider: profile.provider.runtimeID, model: profile.model, isOwner: job.requesterID == ownerID)
            } else {
                conversation = NativeConversation(id: job.conversationID, cwd: profile.workingDirectory, requesterID: job.requesterID,
                    deviceID: profile.id, provider: profile.provider.runtimeID, model: profile.model, providerSessionID: nil, contextSummary: nil)
            }
            var prompt = job.prompt
            var resume = job.stateless ? nil : conversation.providerSessionID
            var roots: [String] = []
            if job.kind == "compact" {
                let entries = try await conversations.handoffHistory(conversationID: job.conversationID, messageID: job.messageID)
                if entries.filter({ $0["role"] as? String == "assistant" }).count < 2 {
                    try await recordFailure(job, error: "not_enough_history")
                    if let session = sessions[job.sessionID] {
                        try await sendPayload(session, messageID: job.messageID, type: "session.control", payload: ["kind": "compact.result", "conversation_id": job.conversationID,
                            "ok": true, "strategy": "skipped", "reason": "not_enough_history", "duration_ms": 0])
                    }
                    return
                }
                let transcript = Self.historyContext(entries)
                prompt = "Summarize this conversation for a successor with no memory. Preserve goals, decisions, current state, open items, paths and identifiers. Use no tools. Keep the summary below 2000 words.\n\(job.prompt)\n\(String((conversation.contextSummary ?? "").prefix(4000)))\n\(transcript)"
                resume = nil
            } else {
                let attachment = try await uploads.resolve(conversationID: job.conversationID, references: job.attachments)
                prompt += attachment.prompt; roots = attachment.directories
                if !job.stateless && profile.provider == .claude {
                    roots = Array(Set(roots + (try await uploads.completedDirectories(conversationID: job.conversationID)))).sorted()
                }
                if !job.stateless && resume == nil {
                    var context = conversation.contextSummary ?? ""
                    if context.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        // Use the durable admission cutoff even if rolling
                        // retention removed this prompt from the transcript.
                        let history = try await conversations.handoffHistory(conversationID: job.conversationID, messageID: job.messageID)
                        context = Self.historyContext(history)
                    }
                    if !context.isEmpty {
                        prompt = Self.contextHandoff(context, prompt: prompt, maximumUTF16: profile.policy.raw["maxPromptChars"] as? Int ?? 96_000)
                    }
                }
            }
            if let session = sessions[job.sessionID] { try? await sendPayload(session, messageID: job.messageID, type: "session.progress", payload: ["status": "running"], encrypted: job.encrypted) }
            let request = NativeRunRequest(prompt: prompt, cwd: conversation.cwd, resumeSessionID: resume,
                additionalDirectories: roots, requestID: job.auditID, allowToolUse: job.kind == "compact" ? false : nil,
                timeoutSeconds: max(0.001, min(job.timeoutSeconds, job.deadline.timeIntervalSinceNow)))
            if job.encrypted { try await conversations.markExecuting(conversationID: job.conversationID, messageID: job.messageID) }
            let result: NativeRunResult
            do {
                result = try await execute(profile, request, audit) { [weak self] progress in try await self?.progress(jobKey: job.key, payload: progress) }
            } catch let error as NativeProviderError where error.code == "provider_session_invalid" && resume != nil {
                try Task.checkCancellation()
                let history = try await conversations.handoffHistory(conversationID: job.conversationID, messageID: job.messageID)
                let context = Self.historyContext(history)
                let recoveredPrompt = Self.contextHandoff([conversation.contextSummary ?? "", context].filter { !$0.isEmpty }.joined(separator: "\n\n"),
                    prompt: prompt, maximumUTF16: profile.policy.raw["maxPromptChars"] as? Int ?? 96_000)
                let recovered = NativeRunRequest(prompt: recoveredPrompt,
                    cwd: conversation.cwd, resumeSessionID: nil, additionalDirectories: roots, requestID: job.auditID + ":resume-recovery",
                    allowToolUse: job.kind == "compact" ? false : nil, timeoutSeconds: max(0.001, min(job.timeoutSeconds, job.deadline.timeIntervalSinceNow)))
                try await audit.append(["event": "conversation.resume.recovered", "event_id": "resume:\(job.auditID)",
                    "at": Self.now(), "conversation_id": job.conversationID, "message_id": job.messageID, "device_id": profile.id])
                result = try await execute(profile, recovered, audit) { [weak self] progress in try await self?.progress(jobKey: job.key, payload: progress) }
            }
            var metrics = result.usage
            if job.kind == "compact" { metrics["native_compact_duration_ms"] = max(0, Int(Date().timeIntervalSince(startedAt) * 1000)) }
            let durableResult = NativeConversationStore.normalizedResult(NativeRunResult(text: result.text,
                sessionID: job.stateless || job.kind == "compact" ? nil : result.sessionID, model: result.model, usage: metrics, turns: result.turns,
                costUSD: result.costUSD, outputTruncation: result.outputTruncation), forCompaction: job.kind == "compact")
            produced = durableResult
            // Provider outcomes are durably committed even if cancellation races
            // completion. A retry must not repeat a tool side effect.
            try await commitResult(job, result: durableResult)
            guard !Task.isCancelled, let session = sessions[job.sessionID] else { return }
            if job.kind == "compact" { try await sendCompact(session, messageID: job.messageID, summary: durableResult.text, durationMS: metrics["native_compact_duration_ms"] ?? 0) }
            else { try await sendResult(session, messageID: job.messageID, result: durableResult, encrypted: job.encrypted) }
        } catch {
            let code = Self.errorCode(error)
            // Do not rewrite an ambiguous successful outcome as a failed turn:
            // leave it pending when durable storage is unavailable.
            if produced == nil { try? await recordFailure(job, error: code) }
            else if let produced { pendingResults[job.key] = (job, produced) }
            if let session = sessions[job.sessionID] { try? await sendPayload(session, messageID: job.messageID, type: "session.error", payload: ["error": produced == nil ? code : "conversation_commit_pending"], encrypted: job.encrypted) }
        }
    }

    private func retryPendingResults() async {
        for (key, pending) in pendingResults {
            do {
                let job = pending.job, result = pending.result
                try await commitResult(job, result: result)
                pendingResults.removeValue(forKey: key)
                if let session = sessions[job.sessionID], !stopped {
                    if job.kind == "compact" { try? await sendCompact(session, messageID: job.messageID, summary: result.text, durationMS: result.usage["native_compact_duration_ms"] ?? 0) }
                    else { try? await sendResult(session, messageID: job.messageID, result: result, encrypted: job.encrypted) }
                }
            } catch { /* Keep the known outcome in memory until the durable sink recovers. */ }
        }
        pump()
    }

    private func progress(jobKey: String, payload: [String: Any]) async throws {
        try Task.checkCancellation()
        guard let job = jobs[jobKey] else { return }
        if let delta = payload["delta"] as? String, !delta.isEmpty {
            job.progressSequence += 1
            try await audit.append(["event": "provider_text_delta", "event_id": "\(job.auditID):delta:\(job.progressSequence)",
                "at": Self.now(), "device_id": profile.id, "request_id": job.auditID, "conversation_id": job.conversationID,
                "message_id": job.messageID, "requester_uid": job.requesterID, "delta": delta])
        }
        guard let session = sessions[job.sessionID] else { return }
        var progress = payload
        if progress["status"] == nil { progress["status"] = "running" }
        // The provider has already audited tool activity before invoking this
        // delivery sink. A relay blip must not cancel admitted side effects;
        // the final outcome will still be committed and replayed on reconnect.
        do { try await sendPayload(session, messageID: job.messageID, type: "session.progress", payload: progress, encrypted: job.encrypted) }
        catch { try Task.checkCancellation() }
    }

    private func cancel(sessionID: String, handshakeID: String?, reason: String) async {
        guard let session = sessions[sessionID], handshakeID == nil || handshakeID == session.handshakeID else { return }
        sessions.removeValue(forKey: sessionID)
        for job in jobs.values where job.sessionID == sessionID {
            job.expiry?.cancel()
            if let task = job.task { task.cancel() }
            else {
                queue.removeAll { $0 == job.key }; jobs.removeValue(forKey: job.key)
                try? await recordFailure(job, error: "inbound_turn_cancelled")
            }
        }
        try? await audit.append(["event": "session.cancelled", "at": Self.now(), "device_id": profile.id,
            "session_id": sessionID, "handshake_id": session.handshakeID, "reason": reason])
        try? await send(["type": "session.cancelled", "session_id": sessionID, "handshake_id": session.handshakeID, "reason": reason])
        pump()
    }

    private func recordFailure(_ job: RelayJob, error: String) async throws {
        if job.encrypted { try await conversations.fail(conversationID: job.conversationID, messageID: job.messageID, error: error) }
        else { try await audit.append(["event": "session.message.failed", "event_id": "\(job.auditID):failed", "at": Self.now(),
            "device_id": profile.id, "session_id": job.sessionID, "message_id": job.messageID, "error": error, "legacy_plaintext": true]) }
    }

    private func commitResult(_ job: RelayJob, result: NativeRunResult) async throws {
        if job.encrypted {
            try await conversations.commit(conversationID: job.conversationID, messageID: job.messageID, result: result,
                clearProviderSession: job.stateless || job.kind == "compact")
            if job.kind == "compact" { try await conversations.compact(conversationID: job.conversationID, summary: result.text, messageID: job.messageID) }
        } else {
            try await audit.append(["event": "provider_end", "event_id": "\(job.auditID):provider_end", "at": Self.now(),
                "request_id": job.auditID, "device_id": profile.id, "provider": profile.provider.runtimeID,
                "message_id": job.messageID, "legacy_plaintext": true, "model": result.model, "usage": result.usage, "turns": result.turns])
            try await audit.append(["event": "session.result", "event_id": "\(job.auditID):result", "at": Self.now(),
                "device_id": profile.id, "session_id": job.sessionID, "message_id": job.messageID, "requester_uid": job.requesterID,
                "legacy_plaintext": true, "result": result.text, "model": result.model, "usage": result.usage, "turns": result.turns])
        }
    }

    private func history(_ session: RelaySession, messageID: String, conversationID: String, payload: [String: Any]) async throws {
        let all = try await conversations.history(conversationID: conversationID)
        let after = Self.bounded(payload["after_seq"], fallback: 0, minimum: 0, maximum: Int.max)
        let limit = Self.bounded(payload["limit"], fallback: 200, minimum: 1, maximum: 200)
        let later = all.filter { ($0["seq"] as? Int ?? 0) > after }
        var page: [[String: Any]] = []; var bytes = 0
        for original in later.prefix(limit) {
            let entry = try Self.historyProjection(original)
            let size = try NativeJSON.data(withJSONObject: entry).count
            if bytes + size > Self.maximumHistoryPageBytes { break }; bytes += size; page.append(entry)
        }
        let metadata = try await conversations.metadata(conversationID: conversationID)
        let head = metadata["transcript_seq"] as? Int ?? 0
        try await sendPayload(session, messageID: messageID, type: "session.control", payload: ["kind": "history",
            "conversation_id": conversationID, "entries": page, "has_more": page.count < later.count,
            "next_after_seq": page.last?["seq"] as? Int ?? after, "head_transcript_seq": head,
            "resumable": metadata["resumable"] as? Bool ?? false, "record": ["created_at": metadata["created_at"] ?? "", "message_count": metadata["message_count"] ?? 0, "compactions_count": metadata["compactions_count"] ?? 0]])
    }

    private func context(_ session: RelaySession, messageID: String, conversationID: String) async throws {
        let entries = try await conversations.history(conversationID: conversationID)
        let metadata = try await conversations.metadata(conversationID: conversationID)
        let since = metadata["context_since_seq"] as? Int ?? 0
        let recent = entries.filter { ($0["seq"] as? Int ?? 0) > since }
        let bytes = try NativeJSON.data(withJSONObject: recent).count
        try await sendPayload(session, messageID: messageID, type: "session.control", payload: ["kind": "context", "conversation_id": conversationID,
            "context_tokens": bytes / 4, "source": "estimated", "since_compaction_turns": recent.count / 2,
            "head_transcript_seq": entries.last?["seq"] as? Int ?? 0, "capabilities": ["stateless.v1"]])
    }

    private func sendCompact(_ session: RelaySession, messageID: String, summary: String, durationMS: Int) async throws {
        try await sendPayload(session, messageID: messageID, type: "session.control", payload: ["kind": "compact.result",
            "conversation_id": session.conversationID ?? "", "ok": true, "strategy": "summarize_fork", "post_tokens": summary.utf8.count / 4, "source": "estimated", "duration_ms": durationMS])
    }

    private func sendResult(_ session: RelaySession, messageID: String, result: NativeRunResult, encrypted: Bool) async throws {
        var payload: [String: Any] = ["result": result.text, "model": result.model, "usage": result.usage, "turns": result.turns]
        if let cost = result.costUSD { payload["cost_usd"] = cost }
        try await sendPayload(session, messageID: messageID, type: "session.result", payload: payload, encrypted: encrypted)
    }

    private func sendPayload(_ session: RelaySession, messageID: String, type: String, payload: [String: Any], encrypted: Bool = true) async throws {
        guard sessions[session.id] === session else { return }
        let conversationID = encrypted ? session.conversationID : session.legacyConversationID
        var body = payload
        body["type"] = type; body["session_id"] = session.id; body["message_id"] = messageID
        if let conversationID { body["conversation_id"] = conversationID }
        body = try Self.wireProjection(body)
        var frame: [String: Any]
        if encrypted {
            frame = try RelayCrypto.encrypt(NativeJSON.data(withJSONObject: body, options: [.sortedKeys, .withoutEscapingSlashes]),
                key: session.keys.agentToClient, sessionID: session.id, messageID: messageID,
                sequence: session.outgoing, direction: "agent_to_client")
            frame["encrypted"] = true
        } else { frame = body }
        frame["type"] = type; frame["session_id"] = session.id; frame["message_id"] = messageID; frame["handshake_id"] = session.handshakeID
        if let conversationID { frame["conversation_id"] = conversationID }
        session.lastActivity = Date()
        try await send(frame, encryptedSession: encrypted ? session : nil)
    }

    static let maximumFrameBytes = 512 * 1024
    private static let maximumBodyBytes = 256 * 1024
    private static let maximumHistoryPageBytes = 240 * 1024

    /// The original runtime projects provider results to64KiB. Keep the full
    /// outcome in our durable store/audit and bound only the relay projection.
    static func wireProjection(_ original: [String: Any]) throws -> [String: Any] {
        var body = original
        for key in ["result", "delta"] {
            if let text = body[key] as? String {
                body[key] = truncateUTF8(text, maximumBytes: 64 * 1024,
                    marker: key == "result" ? "\n[provider output truncated]" : "\n[progress truncated]")
            }
        }
        if let model = body["model"] as? String { body["model"] = truncateUTF8(model, maximumBytes: 1024) }
        if var activity = body["activity"] as? [String: Any] {
            for key in ["kind", "label", "detail"] {
                if let value = activity[key] as? String { activity[key] = truncateUTF8(value, maximumBytes: 16 * 1024) }
            }
            body["activity"] = activity
        }
        // Control characters can expand sixfold in JSON. Byte limits on text
        // alone cannot guarantee that the encrypted frame fits the gateway.
        var budget = 64 * 1024
        while try NativeJSON.data(withJSONObject: body).count > maximumBodyBytes, budget > 256 {
            budget /= 2
            for key in ["result", "delta"] {
                if let text = original[key] as? String { body[key] = truncateUTF8(text, maximumBytes: budget,
                    marker: key == "result" ? "\n[provider output truncated]" : "\n[progress truncated]") }
            }
        }
        guard try NativeJSON.data(withJSONObject: body).count <= maximumBodyBytes else { throw CommandsError("relay_payload_too_large") }
        return body
    }

    static func historyProjection(_ original: [String: Any]) throws -> [String: Any] {
        var entry = original
        if let text = original["text"] as? String {
            var budget = 192 * 1024
            repeat {
                entry["text"] = truncateUTF8(text, maximumBytes: budget, marker: "\n[transcript entry truncated]")
                if try NativeJSON.data(withJSONObject: entry).count <= maximumHistoryPageBytes { return entry }
                budget /= 2
            } while budget > 256
        }
        guard try NativeJSON.data(withJSONObject: entry).count <= maximumHistoryPageBytes else { throw CommandsError("relay_payload_too_large") }
        return entry
    }

    static func truncateUTF8(_ text: String, maximumBytes: Int, marker: String = "\n[truncated]") -> String {
        guard text.utf8.count > maximumBytes else { return text }
        var prefix = text.utf8.prefix(max(0, maximumBytes - marker.utf8.count))
        while !prefix.isEmpty {
            if let value = String(bytes: prefix, encoding: .utf8) { return value + marker }
            prefix = prefix.dropLast()
        }
        return marker.utf8.count <= maximumBytes ? marker : ""
    }

    static func string(_ dictionary: [String: Any], _ keys: String...) -> String? {
        for key in keys { if let value = dictionary[key] as? String, !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return value.trimmingCharacters(in: .whitespacesAndNewlines) } }
        return nil
    }
    static func requester(_ frame: [String: Any]) -> String? {
        string(frame, "requester_uid", "requesterUid", "user_id", "userId") ?? (frame["requester"] as? [String: Any]).flatMap { string($0, "uid") }
    }
    private static func observedString(_ value: String?, maximumBytes: Int = 512) -> String? {
        guard let value, value.utf8.count <= maximumBytes,
              !value.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else { return nil }
        return value
    }
    private static func observedRequesterField(_ frame: [String: Any], keys: [String], nestedKeys: [String]) -> String? {
        let nested = frame["requester"] as? [String: Any] ?? [:]
        for key in keys { if let value = observedString(string(frame, key)) { return value } }
        for key in nestedKeys { if let value = observedString(string(nested, key)) { return value } }
        return nil
    }
    private static func ownerID(fromTrustedToken token: String) -> String? {
        // This token comes from native sign-in and is accepted by identity-key
        // registration. It is never taken from a remote collaborator's frame.
        let parts = token.split(separator: ".")
        guard parts.count == 3, parts[1].utf8.count < 16_384 else { return nil }
        var value = String(parts[1]).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        value += String(repeating: "=", count: (4 - value.count % 4) % 4)
        guard let data = Data(base64Encoded: value), let claims = try? NativeJSON.parse( data) as? [String: Any] else { return nil }
        return string(claims, "sub", "uid", "user_id")
    }
    static func bounded(_ value: Any?, fallback: Int, minimum: Int, maximum: Int) -> Int {
        let number = (value as? NSNumber)?.doubleValue ?? (value as? String).flatMap(Double.init)
        guard let number, number.isFinite else { return fallback }
        if number <= Double(minimum) { return minimum }; if number >= Double(maximum) { return maximum }
        return Int(number)
    }
    static func timeouts(provider: LocalProvider, providerConfig: [String: String], payload: [String: Any], kind: String = "prompt") -> (queue: Double, execution: Double) {
        let raw = payload["timeout_ms"] ?? payload["timeoutMs"]
        var caller: Double?
        if let number = raw as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(), number.doubleValue.isFinite, number.doubleValue > 0 {
            caller = number.doubleValue / 1000
        }
        let queue = min(caller ?? 3600, 3600)
        let fallback: Double = provider == .ollama ? 120 : provider == .claude ? 3600 : 1800
        let configured = Double(providerConfig["timeoutMs"] ?? providerConfig["TIMEOUT_MS"] ?? "")
        let providerLimit = configured.map { $0.isFinite && $0 > 0 ? $0 / 1000 : fallback } ?? fallback
        return (queue, min(queue, providerLimit, kind == "compact" ? 600 : 3600))
    }
    static func segment(_ value: String) -> String { GatewayEndpoint.segment(value) }
    static func now() -> String { NativeFileIO.timestamp() }
    static func errorCode(_ error: Error) -> String {
        if error is CancellationError { return "inbound_turn_cancelled" }
        if let provider = error as? NativeProviderError { return provider.code }
        let message = error.localizedDescription
        if message.utf8.count < 160, message.range(of: "^[a-z0-9_]+$", options: .regularExpression) != nil { return message }
        return "agent_execution_failed"
    }
    static func contextHandoff(_ context: String, prompt: String, maximumUTF16: Int) -> String {
        let header = "Prior conversation context:\n", separator = "\n\nCurrent request:\n"
        let room = max(0, maximumUTF16 - prompt.utf16.count - header.utf16.count - separator.utf16.count)
        var body = "", used = 0
        for scalar in context.trimmingCharacters(in: .whitespacesAndNewlines).unicodeScalars {
            let units = scalar.value > 0xffff ? 2 : 1
            guard used + units <= room else { break }
            body.unicodeScalars.append(scalar); used += units
        }
        return body.isEmpty ? prompt : header + body + separator + prompt
    }

    private static func historyContext(_ entries: [[String: Any]]) -> String {
        let maximumBytes = 64 * 1024, maximumEntryBytes = 16 * 1024
        var parts: [String] = [], bytes = 0
        for entry in entries.reversed() {
            let text = "\(entry["role"] as? String ?? "message"): \(entry["text"] as? String ?? "")"
            let separatorBytes = parts.isEmpty ? 0 : 2
            let remaining = maximumBytes - bytes - separatorBytes
            guard remaining > 0 else { break }
            // Keep useful context from multiple turns when a recent answer is
            // large. Truncate individual entries instead of dropping the whole
            // tail, and charge the separators against the total UTF-8 budget.
            let projected = truncateUTF8(text, maximumBytes: min(maximumEntryBytes, remaining),
                marker: "\n[earlier message truncated]")
            guard !projected.isEmpty else { break }
            parts.append(projected); bytes += projected.utf8.count + separatorBytes
        }
        return parts.reversed().joined(separator: "\n\n")
    }
}

private final class RelaySession {
    let id: String, handshakeID: String, keys: RelayCrypto.Keys, handshakeFingerprint: String
    let legacyConversationID = "conv_" + UUID().uuidString.lowercased()
    var conversationID: String?, requesterID: String?, requesterEmail: String?, requesterDisplayName: String?
    var ack: [String: Any]
    var incoming: UInt64 = 1, outgoing: UInt64 = 1
    var lastActivity = Date(), bound = false, statelessNegotiated = false
    init(id: String, handshakeID: String, conversationID: String?, requesterID: String?, keys: RelayCrypto.Keys, fingerprint: String, ack: [String: Any]) {
        self.id = id; self.handshakeID = handshakeID; self.conversationID = conversationID; self.requesterID = requesterID
        self.keys = keys; handshakeFingerprint = fingerprint; self.ack = ack
    }
}
private final class RelayJob {
    let key: String, auditID: String, conversationID: String, messageID: String, requesterID: String, fingerprint: String, prompt: String, kind: String
    let attachments: [[String: Any]], timeoutSeconds: Double, queueSeconds: Double, deadline: Date
    let stateless: Bool
    var progressSequence = 0
    var sessionID: String, encrypted: Bool, task: Task<Void, Never>?, expiry: Task<Void, Never>?
    init(key: String, auditID: String, conversationID: String, messageID: String, sessionID: String, requesterID: String, fingerprint: String,
         prompt: String, kind: String, attachments: [[String: Any]], encrypted: Bool, stateless: Bool, timeouts: (queue: Double, execution: Double)) {
        self.key = key; self.auditID = auditID; self.conversationID = conversationID; self.messageID = messageID; self.sessionID = sessionID
        self.requesterID = requesterID; self.fingerprint = fingerprint; self.prompt = prompt; self.kind = kind
        self.attachments = attachments; self.encrypted = encrypted; self.stateless = stateless; self.timeoutSeconds = timeouts.execution
        self.queueSeconds = timeouts.queue; self.deadline = Date().addingTimeInterval(timeouts.queue)
    }
}
