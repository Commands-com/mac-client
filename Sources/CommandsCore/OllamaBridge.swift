import Foundation
import Network
import CryptoKit
import CoreFoundation

/// A small, loopback-only subset of Ollama's HTTP API for shared Commands agents.
/// Every inference request goes through `chat`, allowing the app to enforce one audit policy.
public actor OllamaBridge {
    public typealias Agents = @Sendable () async throws -> [SharedAgent]
    public typealias Delta = @Sendable (String) async throws -> Void
    public typealias Chat = @Sendable (SharedAgent, [ChatMessage], @escaping Delta) async throws -> Void
    public typealias UpdateChat = @Sendable (SharedAgent, [ChatMessage], @escaping @Sendable (ChatResponseUpdate) async throws -> Void) async throws -> Void

    public private(set) var port: UInt16?
    private let agents: Agents
    private let chat: UpdateChat
    private let requestTimeoutSeconds: Double
    private var listener: NWListener?
    private var pendingListener: NWListener?
    private var clients: [UUID: OllamaConnection] = [:]
    private let queue = DispatchQueue(label: "com.commands.menu.ollama", qos: .utility)

    public init(agents: @escaping Agents, requestTimeoutSeconds: Double = 15, chat: @escaping Chat) {
        self.init(updateChat: { agent, messages, update in
            try await chat(agent, messages) { try await update(.delta($0)) }
        }, agents: agents, requestTimeoutSeconds: requestTimeoutSeconds)
    }

    public init(updateChat: @escaping UpdateChat, agents: @escaping Agents, requestTimeoutSeconds: Double = 15) {
        self.agents = agents
        self.chat = updateChat
        self.requestTimeoutSeconds = requestTimeoutSeconds
    }

    /// Keep serving the current port until the replacement is ready. Existing
    /// requests keep their original port and finish even after the handoff.
    /// Port zero lets macOS select an unused port for tests.
    public func start(port requestedPort: UInt16 = 11435) async throws {
        guard pendingListener == nil else { throw CommandsError("The local API is already starting.") }
        if listener != nil, port == requestedPort { return }
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: requestedPort)!)
        let newListener = try NWListener(using: parameters)
        pendingListener = newListener
        newListener.newConnectionHandler = { [weak self, weak newListener] connection in
            guard let self, let newListener else { connection.cancel(); return }
            Task { await self.accept(connection, from: newListener) }
        }
        let gate = ListenerReady()
        do {
            let boundPort: UInt16 = try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    gate.install(continuation)
                    newListener.stateUpdateHandler = { [weak newListener] state in
                        switch state {
                        case .ready:
                            if let port = newListener?.port?.rawValue { gate.resolve(.success(port)) }
                            else { gate.resolve(.failure(CommandsError("The local API did not receive a port."))) }
                        case .failed(let error), .waiting(let error): gate.resolve(.failure(error))
                        case .cancelled: gate.resolve(.failure(CancellationError()))
                        default: break
                        }
                    }
                    newListener.start(queue: queue)
                }
            } onCancel: {
                newListener.cancel()
            }
            try Task.checkCancellation()
            guard pendingListener === newListener else { throw CancellationError() }
            pendingListener = nil
            listener?.cancel()
            listener = newListener
            port = boundPort
        } catch {
            newListener.cancel()
            if pendingListener === newListener { pendingListener = nil }
            throw error
        }
    }

    public func stop() async {
        pendingListener?.cancel()
        pendingListener = nil
        listener?.cancel()
        listener = nil
        port = nil
        let active = clients.values
        clients.removeAll()
        await withTaskGroup(of: Void.self) { group in
            for client in active { group.addTask { await client.shutdown() } }
        }
    }

    private func accept(_ connection: NWConnection, from source: NWListener) async {
        guard let port, listener === source, clients.count < 32 else {
            connection.cancel()
            return
        }
        let id = UUID()
        let client = OllamaConnection(connection: connection, port: port, requestTimeoutSeconds: requestTimeoutSeconds, agents: agents, chat: chat) { [weak self] in
            await self?.remove(id)
        }
        clients[id] = client
        await client.start()
    }

    private func remove(_ id: UUID) { clients[id] = nil }
}

private final class ListenerReady: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<UInt16, Error>?
    private var result: Result<UInt16, Error>?
    func install(_ continuation: CheckedContinuation<UInt16, Error>) {
        lock.lock()
        if let result { lock.unlock(); continuation.resume(with: result) }
        else { self.continuation = continuation; lock.unlock() }
    }
    func resolve(_ value: Result<UInt16, Error>) {
        lock.lock()
        guard result == nil else { lock.unlock(); return }
        result = value
        let pending = continuation
        continuation = nil
        lock.unlock()
        pending?.resume(with: value)
    }
}

struct OllamaHTTPError: Error, LocalizedError {
    let status: Int
    let message: String
    var errorDescription: String? { message }
    init(_ status: Int, _ message: String) { self.status = status; self.message = message }
}

struct OllamaHTTPRequest {
    let method: String
    let path: String
    let headers: [String: String]
    let body: Data

    static let maximumHeaderBytes = 16 * 1024
    static let maximumBodyBytes = 1024 * 1024

    /// Returns nil until the entire HTTP request is available. This server accepts one
    /// request per connection; ambiguous framing and pipelining are deliberately rejected.
    static func parse(_ bytes: Data, port: UInt16) throws -> OllamaHTTPRequest? {
        guard let delimiter = bytes.range(of: Data("\r\n\r\n".utf8)) else {
            if bytes.count > maximumHeaderBytes { throw OllamaHTTPError(431, "Request headers are too large.") }
            return nil
        }
        guard delimiter.lowerBound <= maximumHeaderBytes else { throw OllamaHTTPError(431, "Request headers are too large.") }
        guard let head = String(data: bytes[..<delimiter.lowerBound], encoding: .utf8) else {
            throw OllamaHTTPError(400, "Invalid HTTP headers.")
        }
        let lines = head.components(separatedBy: "\r\n")
        let first = lines[0].split(separator: " ", omittingEmptySubsequences: false)
        guard first.count == 3, ["HTTP/1.1", "HTTP/1.0"].contains(String(first[2])), first[1].hasPrefix("/"),
              !first[1].contains("#"), !first[1].contains("\r"), !first[1].contains("\n") else {
            throw OllamaHTTPError(400, "Invalid HTTP request line.")
        }
        var headers: [String: String] = [:]
        let token = CharacterSet(charactersIn: "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":"), colon != line.startIndex else { throw OllamaHTTPError(400, "Invalid HTTP header.") }
            let key = String(line[..<colon]).lowercased()
            guard key.unicodeScalars.allSatisfy({ token.contains($0) }), headers[key] == nil else {
                throw OllamaHTTPError(400, "Duplicate or invalid HTTP header.")
            }
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            guard !value.contains("\r"), !value.contains("\n"), !value.contains("\0") else { throw OllamaHTTPError(400, "Invalid HTTP header value.") }
            headers[key] = value
        }
        let allowedHosts = ["127.0.0.1:\(port)", "localhost:\(port)"]
        guard let host = headers["host"]?.lowercased(), allowedHosts.contains(host) else {
            throw OllamaHTTPError(403, "The local API only accepts loopback Host headers.")
        }
        if let origin = headers["origin"], !allowedHosts.map({ "http://" + $0 }).contains(origin.lowercased()) {
            throw OllamaHTTPError(403, "Cross-origin browser requests are not allowed.")
        }
        if headers["sec-fetch-site"]?.lowercased() == "cross-site" {
            throw OllamaHTTPError(403, "Cross-site browser requests are not allowed.")
        }
        guard headers["transfer-encoding"] == nil else { throw OllamaHTTPError(400, "Use Content-Length; chunked request bodies are not supported.") }
        let lengthText = headers["content-length"] ?? "0"
        guard !lengthText.isEmpty, lengthText.utf8.allSatisfy({ (48...57).contains($0) }), let length = Int(lengthText) else {
            throw OllamaHTTPError(400, "Invalid Content-Length.")
        }
        guard length <= maximumBodyBytes else { throw OllamaHTTPError(413, "Request body exceeds 1 MiB.") }
        let body = bytes[delimiter.upperBound...]
        guard body.count <= length else { throw OllamaHTTPError(400, "Pipelined requests are not supported.") }
        guard body.count == length else { return nil }
        return OllamaHTTPRequest(method: String(first[0]), path: String(first[1]).components(separatedBy: "?")[0], headers: headers, body: Data(body))
    }
}

struct OllamaInferenceRequest {
    let model: String
    let messages: [ChatMessage]
    let stream: Bool
    /// Ollama clients send empty requests to probe/load/unload a model. Shared
    /// agents have no local weights, so these are authorized, inference-free no-ops.
    let warmupReason: String?

    // Scan once: nested zero/segment regex quantifiers can backtrack
    // exponentially on zeroes followed by an invalid unit.
    private static func isZeroDuration(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        var offset = 0
        if bytes.first == 43 || bytes.first == 45 { offset += 1 }
        guard offset < bytes.count else { return false }
        let units = ["ns", "us", "µs", "μs", "ms", "s", "m", "h"].map { Array($0.utf8) }
        while offset < bytes.count {
            let start = offset
            while offset < bytes.count && bytes[offset] == 48 { offset += 1 }
            guard offset > start else { return false }
            if offset < bytes.count && bytes[offset] == 46 {
                offset += 1
                let fraction = offset
                while offset < bytes.count && bytes[offset] == 48 { offset += 1 }
                guard offset > fraction else { return false }
            }
            if offset == bytes.count { return true }
            guard let unit = units.first(where: { bytes[offset...].starts(with: $0) }) else { return false }
            offset += unit.count
        }
        return true
    }

    init(body: Data, generate: Bool) throws {
        guard var json = try? NativeJSON.parse(body) as? [String: Any] else {
            throw OllamaHTTPError(400, "Request body must be a JSON object.")
        }
        // SDKs often serialize their optional fields even when no feature is
        // requested. Accept only neutral values, never silently discard controls.
        let neutralFields: [String: (Any) -> Bool] = [
            "options": Self.emptyObject, "tools": Self.emptyArray, "images": Self.emptyArray,
            "context": Self.emptyArray, "format": Self.emptyString, "suffix": Self.emptyString,
            "template": Self.emptyString, "think": Self.falseBoolean, "raw": Self.falseBoolean,
            "logprobs": Self.falseBoolean, "top_logprobs": Self.zeroNumber
        ]
        for (key, accepts) in neutralFields {
            if let value = json[key] {
                guard value is NSNull || accepts(value) else {
                    throw OllamaHTTPError(400, "Unsupported request field: \(key). Shared agents support text chat only.")
                }
                json.removeValue(forKey: key)
            }
        }
        let allowed: Set<String> = generate ? ["model", "prompt", "system", "stream", "keep_alive"] : ["model", "messages", "stream", "keep_alive"]
        let unsupported = Set(json.keys).subtracting(allowed).sorted()
        guard unsupported.isEmpty else { throw OllamaHTTPError(400, "Unsupported request field: \(unsupported.joined(separator: ", ")). Shared agents support text chat only.") }
        json = json.filter { !($0.value is NSNull) }
        guard let model = json["model"] as? String, !model.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw OllamaHTTPError(400, "model is required.")
        }
        self.model = model
        if let stream = json["stream"] {
            guard let number = stream as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else {
                throw OllamaHTTPError(400, "stream must be a boolean.")
            }
            self.stream = number.boolValue
        } else { stream = true }
        var unload = false
        if let keepAlive = json["keep_alive"] {
            if let number = keepAlive as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() {
                unload = number.doubleValue == 0
            } else if let duration = keepAlive as? String, !duration.isEmpty {
                // Go duration strings such as 0s and 0.0m also mean unload.
                unload = Self.isZeroDuration(duration)
            } else { throw OllamaHTTPError(400, "keep_alive must be a duration string or a number.") }
        }
        if generate {
            let promptValue = json["prompt"] ?? ""
            guard let prompt = promptValue as? String else { throw OllamaHTTPError(400, "prompt must be a string.") }
            var messages: [ChatMessage] = []
            if let systemValue = json["system"] {
                guard let system = systemValue as? String else { throw OllamaHTTPError(400, "system must be a string.") }
                if !system.isEmpty { messages.append(ChatMessage(role: "system", content: system)) }
            }
            if prompt.isEmpty {
                // Ollama's generate endpoint treats an empty prompt as a probe,
                // including when system is present. Do not send it to an agent.
                self.messages = []
                warmupReason = unload ? "unload" : "load"
            } else {
                messages.append(ChatMessage(role: "user", content: prompt))
                self.messages = messages
                warmupReason = nil
            }
        } else {
            let rawValue = json["messages"] ?? []
            guard let rawMessages = rawValue as? [[String: Any]], rawMessages.count <= 512 else {
                throw OllamaHTTPError(400, "messages must be an array of up to 512 text messages.")
            }
            messages = try rawMessages.map { original in
                var item = original
                for key in ["images", "tool_calls"] {
                    if let value = item[key] {
                        guard value is NSNull || Self.emptyArray(value) else {
                            throw OllamaHTTPError(400, "Images and tool calls are not supported.")
                        }
                        item.removeValue(forKey: key)
                    }
                }
                for key in ["thinking", "tool_name"] {
                    if let value = item[key] {
                        guard value is NSNull || Self.emptyString(value) else {
                            throw OllamaHTTPError(400, "Thinking and tool messages are not supported.")
                        }
                        item.removeValue(forKey: key)
                    }
                }
                guard Set(item.keys).isSubset(of: ["role", "content"]), let role = item["role"] as? String,
                      ["system", "user", "assistant"].contains(role), let content = item["content"] as? String else {
                    throw OllamaHTTPError(400, "Each message must have a system, user, or assistant role and text content. Images and tool calls are not supported.")
                }
                return ChatMessage(role: role, content: content)
            }
            warmupReason = messages.isEmpty ? (unload ? "unload" : "load") : nil
            guard messages.isEmpty || messages.contains(where: { $0.role == "user" && !$0.content.isEmpty }) else {
                throw OllamaHTTPError(400, "At least one non-empty user message is required.")
            }
        }
    }

    private static func emptyObject(_ value: Any) -> Bool { (value as? [String: Any])?.isEmpty == true }
    private static func emptyArray(_ value: Any) -> Bool { (value as? [Any])?.isEmpty == true }
    private static func emptyString(_ value: Any) -> Bool { (value as? String)?.isEmpty == true }
    private static func falseBoolean(_ value: Any) -> Bool {
        guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return false }
        return !number.boolValue
    }
    private static func zeroNumber(_ value: Any) -> Bool {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return false }
        return number.doubleValue == 0
    }
}

private actor OllamaConnection {
    private let connection: NWConnection
    private let port: UInt16
    private let requestTimeoutSeconds: Double
    private let agents: OllamaBridge.Agents
    private let chat: OllamaBridge.UpdateChat
    private let finished: @Sendable () async -> Void
    private var task: Task<Void, Never>?
    private var timer: Task<Void, Never>?
    private var disconnectMonitor: Task<Void, Never>?
    private var headersSent = false
    private var responseStreaming = false
    private var isClosed = false
    private var terminating = false
    private var didFinish = false
    private var inboundEnded = false
    private var accumulated = ""
    private var responseBytes = 0
    private let maximumResponseBytes = 8 * 1024 * 1024

    init(connection: NWConnection, port: UInt16, requestTimeoutSeconds: Double, agents: @escaping OllamaBridge.Agents, chat: @escaping OllamaBridge.UpdateChat, finished: @escaping @Sendable () async -> Void) {
        self.connection = connection; self.port = port; self.agents = agents; self.chat = chat; self.finished = finished
        self.requestTimeoutSeconds = requestTimeoutSeconds
    }

    func start() {
        guard !isClosed else { return }
        connection.start(queue: DispatchQueue.global(qos: .utility))
        timer = timeout(seconds: requestTimeoutSeconds)
        task = Task { await run() }
    }

    func cancel() {
        guard !isClosed else { return }
        isClosed = true
        task?.cancel()
        timer?.cancel()
        disconnectMonitor?.cancel()
        connection.cancel()
    }

    func shutdown() async { await terminate(message: "The local API stopped before this request completed.", status: 503) }

    private func terminate(message: String, status: Int) async {
        guard !isClosed, !terminating else { return }
        terminating = true
        timer?.cancel(); disconnectMonitor?.cancel(); task?.cancel()
        // A non-reading client must not block application shutdown indefinitely.
        let connection = connection
        let deadline = Task {
            do { try await Task.sleep(for: .seconds(1)); connection.cancel() } catch { }
        }
        if headersSent && responseStreaming { try? await sendJSONLine(["error": message]) }
        else if headersSent { /* Content-Length makes a truncated JSON reply detectable. */ }
        else { try? await sendJSON(["error": message], status: status) }
        deadline.cancel()
        cancel()
        await finishOnce()
    }

    private func finishOnce() async {
        guard !didFinish else { return }; didFinish = true
        await finished()
    }

    private func timeout(seconds: Double) -> Task<Void, Never> {
        Task { [weak self] in
            do { try await Task.sleep(for: .seconds(max(0.01, min(seconds, 3600)))) }
            catch { return }
            await self?.terminate(message: "Timed out receiving the HTTP request.", status: 408)
        }
    }

    private func receive(maximum: Int = 32 * 1024) async throws -> Data? {
        guard !inboundEnded else { return nil }
        let received: (Data?, Bool) = try await withCheckedThrowingContinuation { continuation in
            connection.receive(minimumIncompleteLength: 1, maximumLength: maximum) { data, _, complete, error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume(returning: (data, complete)) }
            }
        }
        // A FIN can arrive together with the last request bytes. Remember it
        // even when returning those bytes, rather than issuing another receive
        // after EOF (which Network.framework can report as ENOSTR).
        if received.1 { inboundEnded = true }
        if let data = received.0, !data.isEmpty { return data }
        return inboundEnded ? nil : Data()
    }

    private func run() async {
        do {
            var bytes = Data()
            var request: OllamaHTTPRequest?
            while request == nil {
                try Task.checkCancellation()
                guard let chunk = try await receive() else { throw OllamaHTTPError(400, "The client ended an incomplete HTTP request.") }
                try checkActiveResponse()
                bytes.append(chunk)
                request = try OllamaHTTPRequest.parse(bytes, port: port)
            }
            timer?.cancel()
            timer = nil
            guard !inboundEnded else { throw OllamaHTTPError(400, "Keep the HTTP connection open until the response completes.") }
            // This inference API treats inbound EOF as cancellation. Clients
            // must keep both sides open while waiting, including non-streaming
            // requests. This makes an ordinary FIN cancel abandoned work.
            disconnectMonitor = Task { [weak self] in
                guard let self else { return }
                do {
                    while !Task.isCancelled {
                        guard let bytes = try await self.receive(maximum: 1) else { await self.cancel(); return }
                        if !bytes.isEmpty { await self.cancel(); return } // No pipelining.
                    }
                } catch { await self.cancel() }
            }
            try await respond(to: request!)
        } catch {
            if !isClosed, !terminating, !Task.isCancelled {
                let failure = error as? OllamaHTTPError
                if headersSent {
                    try? await sendJSONLine(["error": error.localizedDescription])
                } else {
                    try? await sendJSON(["error": error.localizedDescription], status: failure?.status ?? 502)
                }
            }
        }
        // send() waits for NWConnection's contentProcessed callback, so all bytes
        // have been submitted before the connection is closed.
        if !terminating { cancel(); await finishOnce() }
    }

    private func respond(to request: OllamaHTTPRequest) async throws {
        try checkActiveResponse()
        if request.method == "GET" {
            switch request.path {
            case "/":
                try await sendResponse(Data("Ollama is running".utf8), contentType: "text/plain; charset=utf-8")
            case "/api/version":
                try await sendJSON(["version": "0.1.0", "implementation": "commands-menu"])
            case "/api/ps":
                try await sendJSON(["models": []])
            case "/api/tags":
                let received = try await agents().filter { !$0.isOwned }
                try checkActiveResponse()
                let models: [[String: Any]] = received.map { agent in
                    ["name": agent.modelName, "model": agent.modelName, "modified_at": "1970-01-01T00:00:00Z", "size": 0,
                     "digest": Self.digest(agent.id), "details": Self.details,
                     "commands": ["display_name": agent.name, "owner": agent.owner, "status": agent.status]]
                }
                try await sendJSON(["models": models])
            default: throw OllamaHTTPError(404, "Endpoint not found. This bridge supports text chat with shared agents.")
            }
            return
        }
        guard request.method == "POST" else { throw OllamaHTTPError(405, "Method not allowed.") }
        if request.path == "/api/show" {
            guard let body = try? NativeJSON.parse(request.body) as? [String: Any],
                  let model = (body["model"] ?? body["name"]) as? String else { throw OllamaHTTPError(400, "model is required.") }
            let agent = try await resolve(model)
            try await sendJSON(["details": Self.details, "model_info": ["general.architecture": "commands-agent", "general.name": agent.name],
                                "capabilities": ["completion"], "parameters": "", "template": "", "license": "Shared through commands.com"])
            return
        }
        guard ["/api/chat", "/api/generate"].contains(request.path) else {
            throw OllamaHTTPError(404, "Endpoint not supported. Shared agents cannot be pulled, created, deleted, or used for embeddings.")
        }
        let generate = request.path == "/api/generate"
        let input = try OllamaInferenceRequest(body: request.body, generate: generate)
        let agent = try await resolve(input.model)
        if let reason = input.warmupReason {
            var response: [String: Any] = ["model": input.model, "created_at": Self.timestamp(), "done": true, "done_reason": reason]
            if generate { response["response"] = "" }
            else { response["message"] = ["role": "assistant", "content": ""] }
            // Match Ollama: load/unload probes return one JSON object even when
            // stream is omitted. The share lookup above still checks access.
            try await sendJSON(response)
            return
        }
        guard agent.isOnline else { throw OllamaHTTPError(503, "The shared agent is offline.") }
        let start = DispatchTime.now().uptimeNanoseconds
        if input.stream { try await sendHeaders(status: 200, contentType: "application/x-ndjson", contentLength: nil) }
        try checkActiveResponse()
        try await chat(agent, input.messages) { [weak self] update in
            guard let self else { throw CancellationError() }
            try await self.append(update, model: input.model, stream: input.stream, generate: generate)
        }
        try checkActiveResponse()
        var final: [String: Any] = ["model": input.model, "created_at": Self.timestamp(), "done": true,
                                    "done_reason": "stop", "total_duration": DispatchTime.now().uptimeNanoseconds - start]
        let content = input.stream ? "" : accumulated
        if generate { final["response"] = content }
        else { final["message"] = ["role": "assistant", "content": content] }
        if input.stream { try await sendJSONLine(final) }
        else { try await sendJSON(final) }
    }

    private func resolve(_ model: String) async throws -> SharedAgent {
        let candidates = try await agents()
        try checkActiveResponse()
        guard let agent = candidates.first(where: { !$0.isOwned && $0.modelName == model }) else {
            throw OllamaHTTPError(404, "model '\(model)' not found. Use /api/tags to list shared agents.")
        }
        return agent
    }

    private func append(_ update: ChatResponseUpdate, model: String, stream: Bool, generate: Bool) async throws {
        try checkActiveResponse()
        // A buffered response can adopt the provider's authoritative answer.
        // NDJSON is append-only, so reconcile it with what the client saw.
        if !stream, case .replace(let answer) = update {
            guard answer.utf8.count <= maximumResponseBytes else { throw OllamaHTTPError(502, "Agent response exceeded 8 MiB.") }
            accumulated = answer
            responseBytes = answer.utf8.count
            return
        }
        let delta = update.appendedText(after: accumulated)
        guard responseBytes + delta.utf8.count <= maximumResponseBytes else { throw OllamaHTTPError(502, "Agent response exceeded 8 MiB.") }
        responseBytes += delta.utf8.count
        accumulated += delta
        if stream, !delta.isEmpty {
            var frame: [String: Any] = ["model": model, "created_at": Self.timestamp(), "done": false]
            if generate { frame["response"] = delta }
            else { frame["message"] = ["role": "assistant", "content": delta] }
            try await sendJSONLine(frame)
        }
    }

    private static var details: [String: Any] {
        ["format": "commands", "family": "commands-agent", "families": ["commands-agent"], "parameter_size": "", "quantization_level": ""]
    }

    private func checkActiveResponse() throws {
        try Task.checkCancellation()
        guard !isClosed, !terminating else { throw CancellationError() }
    }

    private static func digest(_ value: String) -> String { SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined() }
    private static func timestamp() -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: Date())
    }
    private func sendJSON(_ value: [String: Any], status: Int = 200) async throws {
        try await sendResponse(NativeJSON.data(withJSONObject: value, options: [.sortedKeys]), status: status, contentType: "application/json")
    }
    private func sendJSONLine(_ value: [String: Any]) async throws {
        let data = try NativeJSON.data(withJSONObject: value, options: [.sortedKeys])
        // Some common line readers also split on Unicode paragraph separators.
        // Escaping them keeps one logical NDJSON record on one physical line.
        var bytes = Data(String(decoding: data, as: UTF8.self)
            .replacingOccurrences(of: "\u{2028}", with: "\\u2028")
            .replacingOccurrences(of: "\u{2029}", with: "\\u2029").utf8)
        bytes.append(0x0a)
        try await send(bytes)
    }
    private func sendResponse(_ data: Data, status: Int = 200, contentType: String) async throws {
        try await sendHeaders(status: status, contentType: contentType, contentLength: data.count)
        try await send(data)
    }
    private func sendHeaders(status: Int, contentType: String, contentLength: Int?) async throws {
        let phrase = [200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 408: "Request Timeout", 413: "Content Too Large", 431: "Request Header Fields Too Large", 502: "Bad Gateway", 503: "Service Unavailable"][status] ?? "Error"
        var header = "HTTP/1.1 \(status) \(phrase)\r\nContent-Type: \(contentType)\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
        if let contentLength { header += "Content-Length: \(contentLength)\r\n" }
        header += "\r\n"
        headersSent = true
        responseStreaming = contentLength == nil
        try await send(Data(header.utf8))
    }
    private func send(_ data: Data) async throws {
        guard !isClosed else { throw CancellationError() }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            })
        }
    }
}
