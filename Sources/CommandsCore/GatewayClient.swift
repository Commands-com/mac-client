import CryptoKit
import Foundation

/// Progress is provisional; a completed provider result is authoritative and
/// may replace earlier commentary or a longer streamed projection.
public enum ChatResponseUpdate: Equatable, Sendable {
    case delta(String)
    case replace(String)

    /// Append-only clients cannot retract already delivered text. Reconcile
    /// byte-exact overlaps and clearly label a divergent final answer instead
    /// of concatenating it as though it were another generated token.
    public func appendedText(after previous: String) -> String {
        switch self {
        case .delta(let text): return text
        case .replace(let text):
            let prior = Array(previous.utf8), final = Array(text.utf8)
            if final.starts(with: prior) { return String(decoding: final.dropFirst(prior.count), as: UTF8.self) }
            if prior.suffix(final.count).elementsEqual(final) { return "" }
            let marker = Array("\n[provider output truncated]".utf8)
            if final.count > marker.count, final.suffix(marker.count).elementsEqual(marker),
               prior.starts(with: final.dropLast(marker.count)) { return "" }
            return "\n\n— Final response —\n\n" + text
        }
    }
}

private actor GatewayAppendOnlyResponse {
    private var text = ""
    func deliver(_ update: ChatResponseUpdate, to sink: @Sendable (String) async throws -> Void) async throws {
        let appended = update.appendedText(after: text)
        guard text.utf8.count + appended.utf8.count <= GatewayClient.maximumResponseBytes else {
            throw GatewayError.invalidResponse("The agent response exceeds the size limit.")
        }
        guard !appended.isEmpty else { return }
        try await sink(appended)
        text += appended
    }
}

final class GatewayRedirectPolicy: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        // A redirect must never forward a bearer token to another origin.
        completionHandler(nil)
    }
}

public actor GatewayClient {
    public nonisolated let baseURL: URL
    private let session: URLSession
    private let auth: GatewayAuth?
    private let redirectPolicy: GatewayRedirectPolicy
    private let conversationIdentity: GatewayConversationIdentity
    private let injectedToken: (@Sendable (Bool) async throws -> String)?
    private let injectedHTTP: (@Sendable (URLRequest) async throws -> (Data, URLResponse))?
    private let injectedStream: (@Sendable (URLRequest) async throws -> (AsyncThrowingStream<UInt8, Error>, HTTPURLResponse))?
    private var generation: UInt64 = 0
    private var chatSessions: [UUID: URLSession] = [:]
    private var initiatedConversations = Set<String>()
    private var busyConversations = Set<String>()

    public init(baseURL: URL = URL(string: "https://api.commands.com")!) {
        self.baseURL = baseURL
        let policy = GatewayRedirectPolicy()
        self.redirectPolicy = policy
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 60
        let session = URLSession(configuration: config, delegate: policy, delegateQueue: nil)
        self.session = session
        self.auth = GatewayAuth(baseURL: baseURL, session: session)
        conversationIdentity = GatewayConversationIdentity()
        injectedToken = nil; injectedHTTP = nil; injectedStream = nil
    }

    // Exercises actual request, handshake and stream orchestration without
    // accessing Keychain, a real gateway, or provider credentials.
    init(testingBaseURL: URL, identityFileURL: URL,
         token: @escaping @Sendable (Bool) async throws -> String,
         request: @escaping @Sendable (URLRequest) async throws -> (Data, URLResponse),
         stream: @escaping @Sendable (URLRequest) async throws -> (AsyncThrowingStream<UInt8, Error>, HTTPURLResponse)) {
        baseURL = testingBaseURL; auth = nil
        let policy = GatewayRedirectPolicy(); redirectPolicy = policy
        session = URLSession(configuration: .ephemeral, delegate: policy, delegateQueue: nil)
        conversationIdentity = GatewayConversationIdentity(fileURL: identityFileURL)
        injectedToken = token; injectedHTTP = request; injectedStream = stream
    }

    public func isSignedIn() async -> Bool { if injectedToken != nil { return true }; return await auth?.isSignedIn() ?? false }

    public func signIn(openURL: @escaping @Sendable (URL) async -> Void) async throws {
        try validateOrigin()
        guard let auth else { throw GatewayError.signedOut }
        try await auth.signIn(openURL: openURL)
    }

    public func signOut() async throws {
        await disconnect()
        try await auth?.signOut()
    }

    public func cancelSignIn() async { await auth?.cancelSignIn() }

    public func disconnect() async {
        generation += 1
        chatSessions.values.forEach { $0.invalidateAndCancel() }
        chatSessions.removeAll()
        await auth?.prepareForDisconnect()
    }

    public func accessToken(forceRefresh: Bool = false) async throws -> String {
        try validateOrigin()
        if let injectedToken { return try await injectedToken(forceRefresh) }
        guard let auth else { throw GatewayError.signedOut }
        return try await auth.accessToken(forceRefresh: forceRefresh)
    }

    /// Also used by the native agent host. Paths are always relative to this gateway.
    public func request(path: String, method: String = "GET", body: [String: Any]? = nil) async throws -> Data {
        try validateOrigin()
        let current = generation
        var request = URLRequest(url: try endpoint(path))
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body {
            request.httpBody = try NativeJSON.data(withJSONObject: body, options: [.sortedKeys])
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        if method == "POST" { request.setValue(UUID().uuidString, forHTTPHeaderField: "X-Idempotency-Key") }
        for attempt in 0..<2 {
            request.setValue("Bearer \(try await accessToken(forceRefresh: attempt > 0))", forHTTPHeaderField: "Authorization")
            guard current == generation else { throw GatewayError.signedOut }
            let data: Data, response: URLResponse
            if let injectedHTTP { (data, response) = try await injectedHTTP(request) }
            else { (data, response) = try await session.data(for: request) }
            guard current == generation else { throw GatewayError.signedOut }
            guard let response = response as? HTTPURLResponse else { throw GatewayError.invalidResponse("Invalid gateway response.") }
            if response.statusCode == 401 && attempt == 0 { continue }
            try Self.validateResponse(response, data: data)
            return data
        }
        throw GatewayError.signedOut
    }

    public func devices() async throws -> [SharedAgent] {
        let data = try await request(path: "/gateway/v1/devices")
        let value = try NativeJSON.parse(data)
        let rows = (value as? [String: Any])?["devices"] as? [[String: Any]] ?? value as? [[String: Any]] ?? []
        return rows.compactMap { row in
            guard let id = row["device_id"] as? String ?? row["deviceId"] as? String, !id.isEmpty else { return nil }
            // Device-bound endpoints cannot run an agent conversation.
            let deviceClass = row["device_class"] as? String ?? row["deviceClass"] as? String
            guard deviceClass == "agent" else { return nil }
            return SharedAgent(id: id,
                name: row["display_name"] as? String ?? row["displayName"] as? String ?? row["name"] as? String ?? id,
                owner: row["owner_email"] as? String ?? row["ownerEmail"] as? String ?? "",
                status: row["status"] as? String ?? "offline", role: row["role"] as? String ?? "collaborator")
        }
    }

    public func createInvite(deviceID: String, email: String) async throws -> URL {
        let cleaned = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty, cleaned.count <= 320, cleaned.contains("@") else {
            throw GatewayError.invalidResponse("Enter the recipient's email address.")
        }
        let data = try await request(path: "/gateway/v1/shares/invites", method: "POST",
                                     body: ["deviceId": deviceID, "email": cleaned])
        let result = try Self.object(data)
        guard let raw = result["inviteUrl"] as? String, let url = URL(string: raw),
              url.scheme == "https" || (url.scheme == "http" && Self.isLoopback(url.host)) else {
            throw GatewayError.invalidResponse("Commands.com did not return a share link.")
        }
        return url
    }

    public func acceptInvite(token: String) async throws {
        let token = try Self.inviteToken(from: token)
        _ = try await request(path: "/gateway/v1/shares/invites/accept", method: "POST", body: ["token": token])
    }

    public func grants(deviceID: String) async throws -> [ShareGrant] {
        let data = try await request(path: "/gateway/v1/shares/devices/\(Self.segment(deviceID))/grants")
        let value = try NativeJSON.parse(data)
        let rows = (value as? [String: Any])?["grants"] as? [[String: Any]] ?? value as? [[String: Any]] ?? []
        return rows.compactMap { row in
            guard let id = row["grantId"] as? String ?? row["id"] as? String ?? row["grant_id"] as? String else { return nil }
            return ShareGrant(id: id,
                email: row["email"] as? String ?? row["granteeEmail"] as? String ?? row["grantee_email"] as? String ?? "",
                status: row["status"] as? String ?? "active")
        }
    }

    public func revokeGrant(id: String) async throws {
        _ = try await request(path: "/gateway/v1/shares/grants/\(Self.segment(id))/revoke", method: "POST")
    }

    /// Fresh transport keys for every request, with explicit durable conversation
    /// semantics. Local API calls negotiate stateless provider execution first.
    public func chat(agent: SharedAgent, messages: [ChatMessage], context: ChatContext = .stateless,
                     onDelta: @escaping @Sendable (String) async throws -> Void) async throws {
        let response = GatewayAppendOnlyResponse()
        try await chatUpdates(agent: agent, messages: messages, context: context) { update in
            try await response.deliver(update, to: onDelta)
        }
    }

    public func chatUpdates(agent: SharedAgent, messages: [ChatMessage], context: ChatContext = .stateless,
                            onUpdate: @escaping @Sendable (ChatResponseUpdate) async throws -> Void) async throws {
        let current = generation
        for attempt in 0..<2 {
            do {
                try await chatAttempt(agent: agent, messages: messages, context: context, onUpdate: onUpdate)
                return
            } catch let deleted as DeletedStatelessConversation {
                try Task.checkCancellation()
                guard current == generation else { throw GatewayError.signedOut }
                guard context == .stateless, attempt == 0 else {
                    throw GatewayError.invalidResponse("The agent's local API conversation was retired. Try again later.")
                }
                // This error can only originate from an authenticated probe,
                // before prompt dispatch. Never repeat an ambiguous execution.
                _ = try conversationIdentity.replaceDeletedStatelessConversation(gatewayURL: baseURL,
                    agentID: agent.id, accountID: deleted.accountID, rejectedID: deleted.conversationID)
            }
        }
    }

    /// Cleanup outlives the cancelled chat task. Prefer a usable credential and
    /// retry one 401, but never borrow credentials from a replacement account.
    private func cancelSession(url: URL, originalToken: String, accountID: String, sessionGeneration: UInt64) async {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"; request.timeoutInterval = 3
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(UUID().uuidString, forHTTPHeaderField: "X-Idempotency-Key")
        request.httpBody = Data("{\"reason\":\"requester_left\"}".utf8)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 3; configuration.timeoutIntervalForResource = 3
        let cleanup = URLSession(configuration: configuration, delegate: redirectPolicy, delegateQueue: nil)
        defer { cleanup.invalidateAndCancel() }
        for attempt in 0..<2 {
            var token = originalToken
            if sessionGeneration == generation,
               let refreshed = try? await accessToken(forceRefresh: attempt > 0),
               sessionGeneration == generation,
               (try? GatewayConversationIdentity.accountID(token: refreshed)) == accountID {
                token = refreshed
            } else if attempt > 0 { return }
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            do {
                let response: URLResponse
                if let injectedHTTP { (_, response) = try await injectedHTTP(request) }
                else { (_, response) = try await cleanup.data(for: request) }
                if (response as? HTTPURLResponse)?.statusCode == 401 && attempt == 0 { continue }
                return
            } catch { return }
        }
    }

    private struct DeletedStatelessConversation: Error {
        let conversationID: String
        let accountID: String
    }

    private func chatAttempt(agent: SharedAgent, messages: [ChatMessage], context: ChatContext,
                             onUpdate: @escaping @Sendable (ChatResponseUpdate) async throws -> Void) async throws {
        guard !messages.isEmpty, messages.allSatisfy({ ["system", "user", "assistant"].contains($0.role) }) else {
            throw GatewayError.invalidResponse("Chat requires system, user, or assistant text messages.")
        }
        try validateOrigin()
        let current = generation
        let sessionID = UUID().uuidString.lowercased(), handshakeID = UUID().uuidString.lowercased()
        let messageID = UUID().uuidString.lowercased(), probeID = UUID().uuidString.lowercased()
        let cancellationToken = try await accessToken()
        guard current == generation else { throw GatewayError.signedOut }
        let account = try GatewayConversationIdentity.accountID(token: cancellationToken)
        let conversationID = try conversationIdentity.conversationID(gatewayURL: baseURL, agentID: agent.id, accountID: account, context: context)
        let stateless = context == .stateless
        if !stateless {
            guard !busyConversations.contains(conversationID) else { throw CommandsError("Wait for this chat's current response before sending another message.") }
            busyConversations.insert(conversationID)
        }
        defer { if !stateless { busyConversations.remove(conversationID) } }
        let prompt: String
        if !stateless, initiatedConversations.contains(conversationID) {
            guard let latest = messages.last, latest.role == "user" else { throw CommandsError("A continued chat must end with a user message.") }
            prompt = latest.content
        } else {
            guard messages.reduce(0, { $0 + $1.content.utf8.count }) <= 1_000_000 else {
                throw GatewayError.invalidResponse("Chat requires text messages under 1 MB.")
            }
            prompt = try Self.prompt(messages)
        }
        guard prompt.utf8.count <= 1_000_000 else { throw GatewayError.invalidResponse("The encoded chat history exceeds 1 MB.") }
        let cancellationURL = try endpoint("/gateway/v1/sessions/\(sessionID)/cancel")
        defer {
            Task {
                await cancelSession(url: cancellationURL, originalToken: cancellationToken,
                                    accountID: account, sessionGeneration: current)
            }
        }
        let ephemeral = try RelayCrypto.PQPrivateKey()
        let clientKey = ephemeral.publicRaw.base64EncodedString()
        let clientNonce = SymmetricKey(size: .bits128).withUnsafeBytes { Data($0).base64EncodedString() }
        let identity = try Self.object(await request(path: "/gateway/v1/devices/\(Self.segment(agent.id))/identity-key"))
        guard let identityKey = identity["public_key"] as? String else { throw GatewayError.security("The agent has no registered identity key.") }
        guard identity["algorithm"] as? String == "ed25519",
              identity["pq_algorithm"] as? String == "ml-dsa-65",
              let pqIdentityKey = identity["pq_public_key"] as? String else {
            throw GatewayError.security("Post-quantum encryption is required. Update the gateway and agent before connecting.")
        }
        _ = try RelayCrypto.decodeCanonicalBase64(identityKey, count: 32, label: "agent identity")
        _ = try RelayCrypto.decodeCanonicalBase64(pqIdentityKey, count: 1952, label: "post-quantum agent identity")
        let prefix = "/gateway/v1/sessions/\(sessionID)"
        let initialized = try Self.object(await request(path: prefix + "/handshake/client-init", method: "POST", body: [
            "handshake_id": handshakeID, "device_id": agent.id,
            "protocol_version": 2, "crypto_suite": RelayCrypto.pqSuite,
            "client_ephemeral_public_key": clientKey, "client_session_nonce": clientNonce,
            "conversation_id": conversationID, "client_instance_id": "commands-native-" + sessionID]))
        if let adopted = initialized["conversation_id"] as? String, adopted != conversationID {
            throw GatewayError.security("The gateway changed this chat's conversation identifier.")
        }
        let deadline = Date().addingTimeInterval(45)
        var acknowledgment: [String: Any]?
        while Date() < deadline {
            try Task.checkCancellation()
            guard current == generation else { throw GatewayError.signedOut }
            let response = try Self.object(await request(path: prefix + "/handshake/\(handshakeID)"))
            if response["status"] as? String == "agent_acknowledged" { acknowledgment = response; break }
            if response["status"] as? String == "agent_error" {
                throw GatewayError.invalidResponse(response["last_error"] as? String ?? "The agent declined the connection.")
            }
            try await Task.sleep(nanoseconds: 400_000_000)
        }
        guard let ack = acknowledgment else { throw GatewayError.timeout }
        guard let version = ack["protocol_version"] as? NSNumber,
              CFGetTypeID(version) != CFBooleanGetTypeID(), version.doubleValue == 2,
              ack["crypto_suite"] as? String == RelayCrypto.pqSuite,
              ack["agent_ephemeral_public_key"] == nil,
              let ciphertext = ack["agent_kem_ciphertext"] as? String,
              let signature = ack["agent_identity_signature"] as? String,
              let pqSignature = ack["agent_pq_identity_signature"] as? String else {
            throw GatewayError.security("Post-quantum encryption is required. The peer returned an unsupported handshake; update the gateway and agent.")
        }
        if let adopted = ack["conversation_id"] as? String, adopted != conversationID {
            throw GatewayError.security("The agent changed this chat's conversation identifier.")
        }
        let transcript = try RelayCrypto.transcriptV2(sessionID: sessionID, handshakeID: handshakeID,
            deviceID: agent.id, conversationID: conversationID, clientKey: clientKey, nonce: clientNonce,
            kemCiphertext: ciphertext, edIdentity: identityKey, pqIdentity: pqIdentityKey)
        guard ack["transcript_hash"] as? String == transcript.base64EncodedString() else {
            throw GatewayError.security("Handshake transcript mismatch.")
        }
        _ = try RelayCrypto.decodeCanonicalBase64(signature, count: 64, label: "Ed25519 signature")
        try RelayCrypto.verify(identity: identityKey, signature: signature, transcript: transcript)
        try RelayCrypto.verifyPQ(identity: pqIdentityKey, signature: pqSignature, transcript: transcript)
        let keys = try RelayCrypto.keysV2(sharedSecret: ephemeral.decapsulate(ciphertext: ciphertext), transcript: transcript)
        guard current == generation else { throw GatewayError.signedOut }

        func sendMessage(_ payload: [String: Any], id: String, sequence: UInt64) async throws {
            var body = payload
            body["session_id"] = sessionID; body["message_id"] = id; body["conversation_id"] = conversationID
            var frame = try RelayCrypto.encrypt(NativeJSON.data(withJSONObject: body), key: keys.clientToAgent,
                sessionID: sessionID, messageID: id, sequence: sequence)
            frame.merge(["type": "session.message", "session_id": sessionID, "handshake_id": handshakeID,
                "message_id": id, "conversation_id": conversationID, "message_kind": payload["kind"] ?? "prompt", "encrypted": true]) { _, new in new }
            _ = try await request(path: prefix + "/messages", method: "POST", body: frame)
        }
        // Pull one byte from the concrete iterator at a time. This retains
        // URLSession's backpressure without buffering or moving a generic
        // potentially actor-isolated iterator conformance across executors.
        func consume(next: () async throws -> UInt8?, response: HTTPURLResponse) async throws {
            try Self.validateResponse(response, data: Data())
            if stateless {
                try await sendMessage(["kind": "context.request"], id: probeID, sequence: 1)
            } else {
                // Record dispatch before its potentially ambiguous HTTP outcome.
                // A later UI turn must not replay the whole earlier history.
                let firstDispatch = !initiatedConversations.contains(conversationID)
                initiatedConversations.insert(conversationID)
                do { try await sendMessage(["kind": "prompt", "prompt": prompt], id: messageID, sequence: 1) }
                catch {
                    // A definitive HTTP rejection did not admit the first
                    // prompt. Preserve initial history on the next attempt;
                    // ambiguous transport failures still must never replay it.
                    if firstDispatch, case GatewayError.http(let status, _) = error,
                       [400, 401, 403, 404, 413, 422, 429].contains(status) {
                        initiatedConversations.remove(conversationID)
                    }
                    throw error
                }
            }
            var decoder = RelaySSEDecoder(), expectedSequence: UInt64 = 1
            var strictFrames = false, promptSent = !stateless
            var streamed = "", delivered = "", pending = "", lastDelivery: ContinuousClock.Instant?
            var progressCollectionOverflow = false, progressDeliveryStopped = false, progressDeliveries = 0
            func flushProgress() async throws {
                guard !pending.isEmpty else { return }
                try Task.checkCancellation()
                guard current == generation else { throw GatewayError.signedOut }
                let text = pending; pending = ""
                try await onUpdate(.delta(text))
                delivered += text; progressDeliveries += 1
                lastDelivery = .now
            }
            do { while let byte = try await next() {
                try Task.checkCancellation()
                guard current == generation else { throw GatewayError.signedOut }
                guard let eventData = try decoder.append(byte), !eventData.isEmpty else { continue }
                let event = try Self.object(eventData)
                guard event["session_id"] as? String == sessionID else { continue }
                if let eventHandshake = event["handshake_id"] as? String, eventHandshake != handshakeID { throw GatewayError.security("Relay handshake mismatch.") }
                let outerType = event["type"] as? String ?? ""
                let hasCrypto = ["alg", "nonce", "ciphertext", "tag", "seq", "direction", "aad"].contains { event[$0] != nil }
                if event["encrypted"] as? Bool == true || hasCrypto {
                    guard event["encrypted"] as? Bool != false, let receivedID = event["message_id"] as? String else { throw GatewayError.security("Malformed encrypted relay event.") }
                    let data = try RelayCrypto.decrypt(event, key: keys.agentToClient, sessionID: sessionID, messageID: receivedID, expectedSequence: expectedSequence)
                    expectedSequence += 1
                    let inner = try Self.object(data)
                    if inner["type"] != nil {
                        guard let innerType = inner["type"] as? String, innerType == outerType else { throw GatewayError.security("Relay event type mismatch.") }
                        strictFrames = true
                    } else if strictFrames { throw GatewayError.security("Relay event is missing its authenticated type.") }
                    for (key, expected) in [("session_id", sessionID), ("message_id", receivedID), ("conversation_id", conversationID)] {
                        if let actual = inner[key] {
                            guard actual as? String == expected else { throw GatewayError.security("Relay event context mismatch.") }
                        } else if strictFrames { throw GatewayError.security("Relay event is missing authenticated context.") }
                    }
                    if stateless, !promptSent, receivedID == probeID {
                        if outerType == "session.error" {
                            if strictFrames, inner["error"] as? String == "conversation_deleted" {
                                throw DeletedStatelessConversation(conversationID: conversationID, accountID: account)
                            }
                            throw GatewayError.invalidResponse(inner["message"] as? String ?? inner["error"] as? String ?? "The agent could not negotiate isolated local API requests.")
                        }
                        if outerType == "session.control", inner["kind"] as? String == "context" {
                            guard strictFrames, (inner["capabilities"] as? [String])?.contains("stateless.v1") == true else {
                                throw CommandsError("Update this agent's host to use the local API. This host does not support isolated stateless requests.")
                            }
                            try await sendMessage(["kind": "prompt", "prompt": prompt, "stateless": true], id: messageID, sequence: 2)
                            promptSent = true
                        }
                        continue
                    }
                    guard promptSent, receivedID == messageID else { continue }
                    if outerType == "session.result" {
                        guard let text = inner["result"] as? String else { throw GatewayError.invalidResponse("Invalid agent result.") }
                        guard text.utf8.count <= Self.maximumResponseBytes else { throw GatewayError.invalidResponse("The agent response exceeds the size limit.") }
                        try await flushProgress()
                        try Task.checkCancellation()
                        guard current == generation else { throw GatewayError.signedOut }
                        // The host bounds its final wire projection independently
                        // of progress. Keep a complete streamed answer when that
                        // projection is exactly its prefix plus the known marker.
                        let finalBytes = Array(text.utf8), marker = Array("\n[provider output truncated]".utf8)
                        let complete: String
                        if finalBytes.count > marker.count,
                           finalBytes.suffix(marker.count).elementsEqual(marker),
                           streamed.utf8.count > finalBytes.count,
                           streamed.utf8.starts(with: finalBytes.dropLast(marker.count)),
                           !progressCollectionOverflow,
                           !streamed.contains("\n[progress truncated]") {
                            complete = streamed
                        } else { complete = text }
                        let prior = Array(delivered.utf8), final = Array(complete.utf8)
                        if !prior.isEmpty, final.starts(with: prior) {
                            let suffix = String(decoding: final.dropFirst(prior.count), as: UTF8.self)
                            if !suffix.isEmpty { try await onUpdate(.delta(suffix)) }
                        } else { try await onUpdate(.replace(complete)) }
                        return
                    }
                    if outerType == "session.error" {
                        try await flushProgress()
                        throw GatewayError.invalidResponse(inner["message"] as? String ?? inner["error"] as? String ?? "The agent could not complete this request.")
                    }
                    guard ["session.progress", "session.control"].contains(outerType) else { throw GatewayError.security("Unsupported encrypted relay event.") }
                    if outerType == "session.progress", let raw = inner["delta"] {
                        guard strictFrames else { throw GatewayError.security("Agent progress is missing authenticated context.") }
                        guard let delta = raw as? String else { throw GatewayError.invalidResponse("Invalid agent progress text.") }
                        if !progressCollectionOverflow {
                            if streamed.utf8.count + delta.utf8.count <= Self.maximumResponseBytes { streamed += delta }
                            else { progressCollectionOverflow = true; streamed = "" }
                        }
                        // Progress is provisional. Bound its retained text and
                        // durable callback volume, reserving capacity to deliver
                        // the authoritative result even after a verbose run.
                        if progressCollectionOverflow || progressDeliveries >= Self.maximumProgressUpdates ||
                            delivered.utf8.count + pending.utf8.count + delta.utf8.count > Self.maximumProgressBytes { progressDeliveryStopped = true }
                        if progressDeliveryStopped { try await flushProgress(); continue }
                        pending += delta
                        // Deliver first text immediately; coalesce nearby tokens
                        // so audit-before-display does not fsync for every token.
                        if lastDelivery == nil || pending.utf8.count >= 4096 ||
                            lastDelivery!.duration(to: .now) >= .milliseconds(75) { try await flushProgress() }
                    } else if outerType == "session.control" || inner["activity"] != nil {
                        try await flushProgress()
                    }
                } else if ["session.error", "session.ended", "session.cancelled"].contains(outerType), event["handshake_id"] as? String == handshakeID {
                    try await flushProgress()
                    throw GatewayError.invalidResponse("The remote agent session ended. Try again to establish a new connection.")
                }
            } } catch {
                try await flushProgress()
                throw error
            }
            try await flushProgress()
            throw GatewayError.invalidResponse("The remote agent disconnected before returning a response.")
        }
        var eventRequest = URLRequest(url: try endpoint(prefix + "/events"))
        eventRequest.timeoutInterval = 600
        eventRequest.setValue("Bearer \(try await accessToken())", forHTTPHeaderField: "Authorization")
        eventRequest.setValue("text/event-stream", forHTTPHeaderField: "Accept")
        if let injectedStream {
            let (bytes, response) = try await injectedStream(eventRequest)
            var iterator = bytes.makeAsyncIterator()
            try await consume(next: { try await iterator.next() }, response: response)
        } else {
            let streamID = UUID(), config = Self.relayConfiguration()
            let stream = URLSession(configuration: config, delegate: redirectPolicy, delegateQueue: nil)
            chatSessions[streamID] = stream
            defer { stream.invalidateAndCancel(); chatSessions.removeValue(forKey: streamID) }
            let (bytes, response) = try await stream.bytes(for: eventRequest)
            guard let response = response as? HTTPURLResponse else { throw GatewayError.invalidResponse("Invalid relay stream.") }
            var iterator = bytes.makeAsyncIterator()
            try await consume(next: { try await iterator.next() }, response: response)
        }
    }

    static func relayConfiguration() -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        // Keep the idle timeout and the system resource budget (days), not a
        // ten-minute total lifetime including time in the agent's work queue.
        config.timeoutIntervalForRequest = 600
        return config
    }

    static let maximumResponseBytes = 2_100_000
    static let maximumProgressBytes = 512 * 1024
    static let maximumProgressUpdates = 512

    static func inviteToken(from input: String) throws -> String {
        var token = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if let url = URL(string: token), let scheme = url.scheme {
            guard ["https", "http", "commands-desktop"].contains(scheme) else {
                throw GatewayError.invalidResponse("Invalid share link.")
            }
            if let fragment = url.fragment, fragment.hasPrefix("/share/") {
                token = String(fragment.dropFirst(7)).components(separatedBy: "/")[0]
            } else if url.path.hasPrefix("/share/") {
                token = String(url.path.dropFirst(7)).components(separatedBy: "/")[0]
            } else if scheme == "commands-desktop", url.host == "share" {
                let values = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.filter { $0.name == "token" } ?? []
                if !values.isEmpty {
                    guard values.count == 1, let value = values[0].value else { throw GatewayError.invalidResponse("Invalid share link.") }
                    token = value
                } else { token = String(url.path.dropFirst()) }
            } else { throw GatewayError.invalidResponse("Invalid share link.") }
        }
        guard !token.isEmpty, token.utf8.count <= 4096,
              token.unicodeScalars.allSatisfy({ CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_ .")).contains($0) }),
              !token.contains(" ") else { throw GatewayError.invalidResponse("Invalid share token.") }
        return token
    }

    static func prompt(_ messages: [ChatMessage]) throws -> String {
        if messages.count == 1, messages[0].role == "user" { return messages[0].content }
        let data = try JSONEncoder().encode(messages)
        return "Continue the following conversation. Respond to the final user message, honoring the supplied system instructions. Conversation (JSON):\n" + String(decoding: data, as: UTF8.self)
    }

    private func endpoint(_ path: String) throws -> URL {
        try GatewayEndpoint.url(baseURL: baseURL, path: path)
    }

    private func validateOrigin() throws {
        guard baseURL.user == nil, baseURL.password == nil, baseURL.query == nil, baseURL.fragment == nil,
              baseURL.host != nil,
              baseURL.scheme == "https" || (baseURL.scheme == "http" && Self.isLoopback(baseURL.host)) else {
            throw GatewayError.security("Use HTTPS for Commands.com, or HTTP on localhost for development.")
        }
    }

    private static func isLoopback(_ host: String?) -> Bool { ["localhost", "127.0.0.1", "::1", "[::1]"].contains(host ?? "") }
    private static func segment(_ value: String) -> String {
        GatewayEndpoint.segment(value)
    }
    private static func object(_ data: Data) throws -> [String: Any] {
        guard let object = try NativeJSON.parse(data) as? [String: Any] else {
            throw GatewayError.invalidResponse("Commands.com returned an invalid response.")
        }
        return object
    }
    private static func validateResponse(_ response: HTTPURLResponse, data: Data) throws {
        guard (200..<300).contains(response.statusCode) else {
            let object = try? NativeJSON.parse(data) as? [String: Any]
            let message = object?["error"] as? String ?? HTTPURLResponse.localizedString(forStatusCode: response.statusCode)
            throw GatewayError.http(response.statusCode, String(message.prefix(300)))
        }
    }
}
