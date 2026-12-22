import Foundation
import CryptoKit

/// Each invocation has an independent parser; cumulative provider snapshots are
/// converted to deltas without double-rendering final assistant messages.
actor NativeProviderStream {
    let provider: LocalProvider
    let configuredModel: String
    let onProgress: NativeProviderRunner.Progress
    private var textBuffer = BoundedProviderText(), streamBuffer = BoundedProviderText()
    private var text: String { get { textBuffer.prefix } set { textBuffer.replace(newValue) } }
    private var sessionID: String?, detectedModel: String?
    private var usage: [String: Int] = [:], turns = 0, cost: Double?
    private var failure: String?, sawResult = false, sawDelta = false
    private var itemText: [String: String] = [:], itemOrder: [String] = []
    private var startupTimer: Task<Void, Never>?
    init(provider: LocalProvider, model: String, onProgress: @escaping NativeProviderRunner.Progress) {
        self.provider = provider; configuredModel = model; self.onProgress = onProgress
    }
    deinit { startupTimer?.cancel() }

    func consume(_ line: String) async throws {
        guard let data = line.data(using: .utf8), let object = try? NativeJSON.parse(data) as? [String: Any] else { return }
        try await consume(object)
    }
    func consume(_ object: [String: Any]) async throws {
        if let id = object["session_id"] as? String ?? object["sessionId"] as? String ?? object["conversation_id"] as? String ?? object["conversationId"] as? String { sessionID = id }
        // Antigravity names its records with "event" and nests the payload under the same key.
        if provider == .gemini, let event = object["event"] as? String { return try await antigravity(object, event: event) }
        let type = object["type"] as? String ?? ((object["result"] != nil || object["response"] != nil) ? "result" : "")
        if type == "system", object["subtype"] as? String == "init" { detectedModel = object["model"] as? String }
        switch provider {
        case .claude, .claudeCLI: try await claude(object, type: type)
        case .codex: try await codex(object, type: type)
        case .gemini: try await gemini(object, type: type)
        case .ollama: break
        }
    }
    func result() throws -> NativeRunResult {
        if let failure { throw CommandsError(failure) }
        let content = text.isEmpty ? streamBuffer : textBuffer
        guard sawResult || !content.prefix.isEmpty else { throw CommandsError("Provider returned no assistant result.") }
        return NativeRunResult(text: content.output, sessionID: sessionID, model: detectedModel ?? configuredModel,
            usage: usage, turns: max(1, turns), costUSD: cost, outputTruncation: content.truncation)
    }
    func currentSessionID() -> String? { sessionID }
    func trackStartup(_ line: String, input: NativeProcessInput, seconds: Double) {
        guard seconds > 0, let data = line.data(using: .utf8), let object = try? NativeJSON.parse(data) as? [String: Any] else { return }
        let type = object["type"] as? String ?? ""
        if type == "init" {
            startupTimer?.cancel()
            startupTimer = Task {
                do { try await Task.sleep(nanoseconds: UInt64(min(seconds, 86400) * 1_000_000_000)); try Task.checkCancellation() }
                catch { return }
                input.abort?(CommandsError("Gemini stalled after session ready for \(configuredModel)."))
            }
        } else if ["message", "tool_use", "tool_result", "result", "error"].contains(type) && !(type == "message" && object["role"] as? String == "user") {
            stopStartupTimer()
        }
    }
    func stopStartupTimer() { startupTimer?.cancel(); startupTimer = nil }
    private func delta(_ value: String) async throws {
        guard !value.isEmpty else { return }
        let previous = streamBuffer.totalBytes
        streamBuffer.append(value)
        guard previous < BoundedProviderText.limit else { return }
        let remaining = BoundedProviderText.limit - previous
        let visible = NativeRelayHost.truncateUTF8(value, maximumBytes: remaining, marker: "")
        if !visible.isEmpty { try await onProgress(["type": "delta", "delta": visible]) }
        if streamBuffer.totalBytes > BoundedProviderText.limit { try await onProgress(["type": "delta", "delta": "\n[provider output truncated]"]) }
    }
    private func activity(_ kind: String, _ label: String, _ detail: String? = nil) async throws {
        var body = ["kind": kind, "label": label]
        if let detail, !detail.isEmpty { body["detail"] = String(detail.prefix(16_384)) }
        try await onProgress(["type": "activity", "activity": body])
    }
    private func claude(_ object: [String: Any], type: String) async throws {
        if type == "stream_event", let event = object["event"] as? [String: Any], event["type"] as? String == "content_block_delta",
           let change = event["delta"] as? [String: Any], change["type"] as? String == "text_delta", let value = change["text"] as? String {
            sawDelta = true; try await delta(value)
        } else if type == "assistant", let message = object["message"] as? [String: Any] {
            let blocks = message["content"] as? [[String: Any]] ?? []
            var parts: [String] = []
            for block in blocks {
                if block["type"] as? String == "text", let value = block["text"] as? String {
                    parts.append(value); if !sawDelta { try await delta(value) }
                } else if block["type"] as? String == "tool_use", let name = block["name"] as? String {
                    try await activity("tool_use", name, block["input"].map(json))
                }
            }
            if !parts.isEmpty { text = parts.joined(separator: "\n") }
            sawDelta = false
        } else if type == "tool_use_summary" { try await activity("tool_result", "Tool result", object["summary"] as? String) }
        else if type == "tool_progress" { try await activity("thinking", "Running \(object["tool_name"] as? String ?? "tool")") }
        else if type == "result" {
            sawResult = true
            let resultText = Self.extractText(object["result"] ?? object["response"] ?? object["message"] ?? object["content"] ?? object["text"])
            if !resultText.isEmpty { text = resultText }
            turns = integer(object["num_turns"]) ?? 1
            cost = (object["total_cost_usd"] as? NSNumber)?.doubleValue ?? (object["cost_usd"] as? NSNumber)?.doubleValue ?? (object["totalCostUsd"] as? NSNumber)?.doubleValue ?? (object["costUsd"] as? NSNumber)?.doubleValue
            if object["is_error"] as? Bool == true || (object["subtype"] as? String ?? "").hasPrefix("error") {
                failure = object["error"] as? String ?? (object["errors"] as? [String])?.joined(separator: "\n") ?? (text.isEmpty ? "Claude run failed." : text)
            }
            let raw = object["usage"] as? [String: Any] ?? [:]
            if let input = integer(raw["input_tokens"]) {
                let total = tokenTotal([input, integer(raw["cache_read_input_tokens"]) ?? 0, integer(raw["cache_creation_input_tokens"]) ?? 0])
                usage["input_tokens"] = total; usage["context_tokens"] = total
            }
            usage["output_tokens"] = integer(raw["output_tokens"])
            let models = object["modelUsage"] as? [String: [String: Any]] ?? [:]
            let match = models[configuredModel] ?? models.sorted(by: { $0.key < $1.key }).first?.value
            usage["context_window"] = integer(match?["contextWindow"] ?? match?["context_window"])
        }
    }
    private func codex(_ object: [String: Any], type: String) async throws {
        if type == "thread.started" { sessionID = object["thread_id"] as? String }
        if type == "turn.completed" {
            turns += 1; sawResult = true
            let raw = object["usage"] as? [String: Any] ?? [:]
            usage["input_tokens"] = integer(raw["input_tokens"] ?? raw["total_tokens"])
            usage["context_tokens"] = usage["input_tokens"]; usage["output_tokens"] = integer(raw["output_tokens"])
        }
        if type == "turn.failed" || type == "error" {
            failure = (object["error"] as? [String: Any])?["message"] as? String ?? object["message"] as? String ?? "Codex run failed."
        }
        guard let item = object["item"] as? [String: Any] else { return }
        let kind = item["type"] as? String ?? "", completed = type == "item.completed"
        if kind == "agent_message" || kind == "message" {
            let value = item["text"] as? String ?? "", id = item["id"] as? String ?? "message"
            let previous = itemText[id] ?? ""
            if itemText[id] == nil { itemOrder.append(id); if itemOrder.count > 128 { itemText.removeValue(forKey: itemOrder.removeFirst()) } }
            if value.utf8.count <= BoundedProviderText.limit { itemText[id] = value }
            else { itemText.removeValue(forKey: id) }
            while itemText.values.reduce(0, { $0 + $1.utf8.count }) > BoundedProviderText.limit, !itemOrder.isEmpty {
                itemText.removeValue(forKey: itemOrder.removeFirst())
            }
            if value.hasPrefix(previous) { try await delta(String(value.dropFirst(previous.count))) }
            else if value != previous { try await delta(value) }
            if completed { text = value }
        } else if ["function_call", "command_execution", "file_change", "mcp_tool_call", "web_search"].contains(kind) {
            try await activity(completed ? "tool_result" : "tool_use", item["name"] as? String ?? kind,
                item["command"] as? String ?? item["aggregated_output"] as? String ?? json(item))
        } else if kind == "reasoning" { try await activity("thinking", "Thinking", item["text"] as? String) }
    }
    private func gemini(_ object: [String: Any], type: String) async throws {
        if type == "init" { try await activity("system", "Gemini session ready") }
        else if type == "message", object["role"] as? String == "assistant" {
            if let change = object["delta"] as? String, !change.isEmpty { textBuffer.append(change); try await delta(change) }
            else if let content = object["content"] as? String {
                if object["delta"] as? Bool == true { textBuffer.append(content); try await delta(content) }
                else if content.count > text.count && content.hasPrefix(text) { let change = String(content.dropFirst(text.count)); text = content; try await delta(change) }
                else if content != text { textBuffer.append(content); try await delta(content) }
            }
        } else if type == "tool_use" { try await activity("tool_use", object["tool_name"] as? String ?? "Tool", (object["input"] ?? object["arguments"] ?? object["parameters"]).map(json)) }
        else if type == "tool_result" { try await activity("tool_result", "Tool result", Self.extractText(object["output"] ?? object["response"])) }
        else if type == "error" { failure = object["message"] as? String ?? (object["error"] as? [String: Any])?["message"] as? String ?? "Gemini run failed." }
        else if type == "result" {
            sawResult = true
            if let result = object["response"] as? String {
                if result.hasPrefix(text) { try await delta(String(result.dropFirst(text.count))) }
                else if result != text { try await delta(result) }
                text = result
            }
            if let error = object["error"] as? [String: Any] { failure = error["message"] as? String ?? "Gemini run failed." }
            if object["status"] as? String == "error" { failure = failure ?? "Gemini run failed." }
            let models = (object["stats"] as? [String: Any])?["models"] as? [String: [String: Any]] ?? [:]
            let tokens = models.values.map { $0["tokens"] as? [String: Any] ?? [:] }
            let input = tokenTotal(tokens.compactMap { integer($0["prompt"]) })
            let output = tokenTotal(tokens.compactMap { integer($0["candidates"]) })
            let total = tokenTotal(tokens.compactMap { integer($0["total"]) })
            let metadata = object["usageMetadata"] as? [String: Any] ?? [:]
            usage["input_tokens"] = input ?? total ?? integer(metadata["promptTokenCount"] ?? metadata["totalTokenCount"])
            usage["context_tokens"] = usage["input_tokens"]; usage["output_tokens"] = output ?? integer(metadata["candidatesTokenCount"])
        }
    }
    private func antigravity(_ object: [String: Any], event: String) async throws {
        if let id = object["conversation_id"] as? String, !id.isEmpty { sessionID = id }
        if event == "init" {
            if let model = (object["init"] as? [String: Any])?["model"] as? String, !model.isEmpty { detectedModel = model }
            try await activity("system", "Gemini session ready")
        } else if event == "step_update", let step = object["step_update"] as? [String: Any] {
            if let id = step["conversation_id"] as? String { sessionID = id }
            let kind = step["step_type"] as? String ?? ""
            if kind == "agent_response", let change = step["text_delta"] as? String, !change.isEmpty {
                textBuffer.append(change); try await delta(change)
            } else if kind == "tool" {
                let info = step["tool_info"] as? [String: Any] ?? [:]
                let name = step["tool_name"] as? String ?? info["name"] as? String ?? "Tool"
                if step["state"] as? String == "ACTIVE" { try await activity("tool_use", name, info["parameters"].map(json)) }
                else if let refusal = (info["error"] as? [String: Any])?["message"] as? String { try await activity("tool_result", "\(name) failed", refusal) }
                else { try await activity("tool_result", "Tool result", Self.extractText(info["output"])) }
            }
        } else if event == "result", let outcome = object["result"] as? [String: Any] {
            sawResult = true
            if let id = outcome["conversation_id"] as? String { sessionID = id }
            if let response = outcome["response"] as? String, !response.isEmpty {
                // Deltas already carried this text; send it only when none arrived.
                if streamBuffer.totalBytes == 0 { try await delta(response) }
                text = response
            }
            let status = outcome["status"] as? String ?? ""
            if status != "SUCCESS" { failure = outcome["error"] as? String ?? "Gemini run failed\(status.isEmpty ? "" : " (\(status.lowercased()))")." }
            turns = integer(outcome["num_turns"]) ?? 1
            let raw = outcome["usage"] as? [String: Any] ?? [:]
            usage["input_tokens"] = integer(raw["input_tokens"]); usage["context_tokens"] = usage["input_tokens"]
            usage["output_tokens"] = integer(raw["output_tokens"])
        }
    }
    private static func extractText(_ value: Any?) -> String {
        if let text = value as? String { return text }
        if let array = value as? [Any] { return array.map { extractText($0) }.filter { !$0.isEmpty }.joined(separator: "\n") }
        if let object = value as? [String: Any] {
            for key in ["text", "result", "response", "message", "content"] { let text = extractText(object[key]); if !text.isEmpty { return text } }
        }
        return ""
    }
    var retainedTextBytes: Int { textBuffer.prefix.utf8.count + streamBuffer.prefix.utf8.count + itemText.values.reduce(0) { $0 + $1.utf8.count } }
}

/// Bound retained assistant text independently of process lifetime. Tool-heavy
/// turns may stream for hours without accumulating their entire stdout here.
private struct BoundedProviderText {
    static let limit = 8 * 1024 * 1024
    private(set) var prefix = ""
    private(set) var totalBytes = 0
    private var digest = SHA256()
    mutating func replace(_ value: String) { self = Self(); append(value) }
    mutating func append(_ value: String) {
        let data = Data(value.utf8)
        digest.update(data: data)
        let previous = totalBytes
        let sum = totalBytes.addingReportingOverflow(data.count)
        totalBytes = sum.overflow ? Int.max : sum.partialValue
        let remaining = Self.limit - previous
        if remaining > 0 { prefix += NativeRelayHost.truncateUTF8(value, maximumBytes: remaining, marker: "") }
    }
    var output: String {
        guard totalBytes > Self.limit else { return prefix }
        let marker = "\n[provider output truncated]"
        return NativeRelayHost.truncateUTF8(prefix, maximumBytes: Self.limit - marker.utf8.count, marker: "") + marker
    }
    var truncation: NativeOutputTruncation? {
        guard totalBytes > Self.limit else { return nil }
        let hash = digest.finalize().map { String(format: "%02x", $0) }.joined()
        return NativeOutputTruncation(originalUTF8Bytes: totalBytes, originalSHA256: hash, retainedUTF8Bytes: output.utf8.count)
    }
}
