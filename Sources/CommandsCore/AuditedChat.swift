import Foundation

public final class AuditedChat: Sendable {
    public typealias Completion = @Sendable (SharedAgent, [ChatMessage], ChatContext, @escaping @Sendable (String) async throws -> Void) async throws -> Void
    public typealias UpdateCompletion = @Sendable (SharedAgent, [ChatMessage], ChatContext, @escaping @Sendable (ChatResponseUpdate) async throws -> Void) async throws -> Void
    private let audit: AuditStore
    private let completion: UpdateCompletion
    private let gatewayURL: String
    private let maximumResponseBytes: Int
    private let maximumResponseEvents: Int

    public init(audit: AuditStore, gatewayURL: String = "", completion: @escaping Completion) {
        self.audit = audit; self.gatewayURL = gatewayURL
        self.maximumResponseBytes = 6 * (GatewayClient.maximumResponseBytes + GatewayClient.maximumProgressBytes)
        self.maximumResponseEvents = GatewayClient.maximumProgressUpdates + 1
        self.completion = { agent, messages, context, update in
            try await completion(agent, messages, context) { try await update(.delta($0)) }
        }
    }

    public init(updateCompletion: @escaping UpdateCompletion, audit: AuditStore, gatewayURL: String = "") {
        self.audit = audit; self.gatewayURL = gatewayURL
        self.maximumResponseBytes = 6 * (GatewayClient.maximumResponseBytes + GatewayClient.maximumProgressBytes)
        self.maximumResponseEvents = GatewayClient.maximumProgressUpdates + 1
        self.completion = updateCompletion
    }

    init(audit: AuditStore, gatewayURL: String = "", maximumResponseBytes: Int, completion: @escaping Completion) {
        self.audit = audit; self.gatewayURL = gatewayURL; self.maximumResponseBytes = maximumResponseBytes
        self.maximumResponseEvents = 1
        self.completion = { agent, messages, context, update in
            try await completion(agent, messages, context) { try await update(.delta($0)) }
        }
    }

    public func send(agent: SharedAgent, messages: [ChatMessage], source: RequestSource, context: ChatContext = .stateless,
                     onDelta: @escaping @Sendable (String) async throws -> Void) async throws {
        let projection = AppendOnlyResponse()
        try await sendUpdates(agent: agent, messages: messages, source: source, context: context) { update in
            let text = await projection.append(update)
            if !text.isEmpty { try await onDelta(text) }
        }
    }

    public func sendUpdates(agent: SharedAgent, messages: [ChatMessage], source: RequestSource, context: ChatContext = .stateless,
                            onUpdate: @escaping @Sendable (ChatResponseUpdate) async throws -> Void) async throws {
        let requestID = UUID().uuidString
        var metadata = ["gateway": gatewayURL]
        var recorded = messages
        if case .conversation(let id) = context {
            guard !id.isEmpty, id.utf8.count <= 512 else { throw CommandsError("Invalid chat identifier.") }
            // UI IDs are fresh per chat and cleared on account/gateway changes.
            // Also bind the gateway and agent when callers reuse a logical ID.
            var gateway = URLComponents(string: gatewayURL)
            let scheme = gateway?.scheme?.lowercased(), host = gateway?.host?.lowercased()
            gateway?.scheme = scheme; gateway?.host = host
            while gateway?.percentEncodedPath.hasSuffix("/") == true { gateway?.percentEncodedPath.removeLast() }
            let scope = try JSONEncoder().encode([gateway?.string ?? gatewayURL, agent.id, id])
            let conversationID = "audit_" + AuditStore.digest(scope)
            metadata["conversation_id"] = conversationID
            if let previous = try await audit.conversationCheckpoint(conversationID, agentID: agent.id, gatewayURL: gatewayURL),
               let latest = messages.last, latest.role == "user" {
                recorded = [latest]
                metadata["history_base_request_id"] = previous
                metadata["history_mode"] = "turn"
            } else { metadata["history_mode"] = "initial" }
        } else { metadata["history_mode"] = "stateless" }
        let payload = try JSONEncoder().encode(recorded)
        var startMetadata = metadata
        startMetadata["model"] = agent.modelName
        startMetadata["messages"] = String(decoding: payload, as: UTF8.self)
        startMetadata["sha256"] = AuditStore.digest(payload)
        let start = AuditEvent(kind: "request.started", source: source, agentID: agent.id,
            requestID: requestID, detail: "Message to \(agent.name)", metadata: startMetadata)
        var responseMetadata = metadata; responseMetadata["content"] = ""
        let responseTemplate = AuditEvent(kind: "response.received", source: source, agentID: agent.id,
            requestID: requestID, detail: "Response from \(agent.name)", metadata: responseMetadata)
        let terminalTemplate = AuditEvent(kind: "request.completed", source: source, agentID: agent.id,
            requestID: requestID, detail: "Completed · \(agent.name)", metadata: metadata)
        try await audit.beginRequest(start, responseTemplate: responseTemplate, terminalTemplate: terminalTemplate,
                                     maximumResponseBytes: maximumResponseBytes, maximumResponseEvents: maximumResponseEvents)
        let contextMetadata = metadata
        let progress = ResponseProgress()
        do {
            try Task.checkCancellation()
            try await completion(agent, messages, context) { [audit] update in
                try Task.checkCancellation()
                if await progress.isRedundant(update) { return }
                let kind: String, text: String
                switch update {
                case .delta(let value): kind = "response.received"; text = value
                case .replace(let value): kind = "response.replaced"; text = value
                }
                var metadata = contextMetadata; metadata["content"] = text
                // Each visible update, including a final replacement, must be
                // durable first. Chunk growth cannot spend terminal capacity.
                try await audit.append(AuditEvent(kind: kind, source: source, agentID: agent.id,
                    requestID: requestID, detail: "Response from \(agent.name)", metadata: metadata), reservationID: requestID)
                await progress.record(update)
                try await onUpdate(update)
            }
            try Task.checkCancellation()
            try await audit.append(AuditEvent(kind: "request.completed", source: source, agentID: agent.id,
                requestID: requestID, detail: "Completed · \(agent.name)", metadata: metadata),
                reservationID: requestID, terminal: true)
        } catch {
            let cancelled = Task.isCancelled || error is CancellationError
            try await audit.append(AuditEvent(kind: cancelled ? "request.cancelled" : "request.failed",
                source: source, agentID: agent.id, requestID: requestID,
                detail: cancelled ? "Cancelled · \(agent.name)" : Self.failureDescription(error), metadata: metadata),
                reservationID: requestID, terminal: true)
            throw error
        }
    }

    private actor AppendOnlyResponse {
        var text = ""
        func append(_ update: ChatResponseUpdate) -> String {
            let appended = update.appendedText(after: text)
            text += appended
            return appended
        }
    }

    private actor ResponseProgress {
        var text = ""
        var hasRecordedUpdate = false
        func isRedundant(_ update: ChatResponseUpdate) -> Bool {
            if case .replace(let value) = update { return hasRecordedUpdate && text.utf8.elementsEqual(value.utf8) }
            return false
        }
        func record(_ update: ChatResponseUpdate) {
            hasRecordedUpdate = true
            switch update {
            case .delta(let value): text += value
            case .replace(let value): text = value
            }
        }
    }

    private static func failureDescription(_ error: Error) -> String {
        let value = error.localizedDescription
        guard value.utf8.count <= 4096 else {
            var bytes = Array(value.utf8.prefix(4096))
            while String(bytes: bytes, encoding: .utf8) == nil { bytes.removeLast() }
            return String(decoding: bytes, as: UTF8.self) + "…"
        }
        return value
    }
}
