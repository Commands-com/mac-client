import CryptoKit
import CoreFoundation
import Darwin
import Foundation

public struct AgentAuditSource: Identifiable, Hashable, Sendable {
    public enum Format: String, Sendable { case runtime, application }
    public let id: String
    public let title: String
    public let url: URL
    public let format: Format
    public let agentID: String?
    public let gatewayURL: URL?
    public init(id: String, title: String, url: URL, format: Format, agentID: String? = nil, gatewayURL: URL? = nil) {
        self.id = id; self.title = title; self.url = url; self.format = format; self.agentID = agentID
        self.gatewayURL = gatewayURL
    }
}

public struct AgentAuditField: Identifiable, Hashable, Sendable {
    public var id: String { name }
    public let name: String
    public let value: String
    public init(name: String, value: String) { self.name = name; self.value = value }
}

public struct AgentAuditRecord: Identifiable, Hashable, Sendable {
    public enum Category: String, CaseIterable, Sendable {
        case requests, tools, access, lifecycle, errors, other
        public var title: String {
            switch self {
            case .requests: return "Requests"
            case .tools: return "Tools"
            case .access: return "Access"
            case .lifecycle: return "Lifecycle"
            case .errors: return "Errors"
            case .other: return "Other"
            }
        }
        public var systemImage: String {
            switch self {
            case .requests: return "bubble.left.and.bubble.right"
            case .tools: return "wrench.and.screwdriver"
            case .access: return "lock.shield"
            case .lifecycle: return "power"
            case .errors: return "exclamationmark.triangle"
            case .other: return "doc.text"
            }
        }
    }
    public let id: String
    public let date: Date?
    public let timestamp: String
    public let kind: String
    public let title: String
    public let summary: String
    public let sessionID: String?
    public let conversationID: String?
    public let requestID: String?
    public var personID: String?
    public var personName: String?
    public var personEmail: String?
    public let category: Category
    public let sourceID: String
    public let sourceTitle: String
    public let sourceOffset: Int64?
    public let hasConflictingContext: Bool
    public let fields: [AgentAuditField]
    public let rawJSON: String
    /// Full message text in the conversation-only presentation. Raw audit data is unchanged.
    public let conversationText: String?

    public init(id: String, date: Date? = nil, timestamp: String = "", kind: String, title: String, summary: String,
                sessionID: String? = nil, conversationID: String? = nil, requestID: String? = nil,
                personID: String? = nil, personName: String? = nil, personEmail: String? = nil,
                category: Category = .other, sourceID: String, sourceTitle: String, sourceOffset: Int64? = nil,
                hasConflictingContext: Bool = false,
                fields: [AgentAuditField] = [], rawJSON: String = "{}", conversationText: String? = nil) {
        self.id = id; self.date = date; self.timestamp = timestamp; self.kind = kind
        self.title = title; self.summary = summary; self.sessionID = sessionID; self.conversationID = conversationID
        self.requestID = requestID
        self.personID = personID; self.personName = personName; self.personEmail = personEmail
        self.category = category; self.sourceID = sourceID; self.sourceTitle = sourceTitle
        self.sourceOffset = sourceOffset
        self.hasConflictingContext = hasConflictingContext
        self.fields = fields; self.rawJSON = rawJSON
        self.conversationText = conversationText
    }
}

public struct AgentAuditSnapshot: Sendable {
    public let records: [AgentAuditRecord]
    public let warnings: [String]
    /// Existing regular files successfully read; missing sources are normal.
    public let sourceCount: Int
    public let truncated: Bool
    public init(records: [AgentAuditRecord] = [], warnings: [String] = [], sourceCount: Int = 0, truncated: Bool = false) {
        self.records = records; self.warnings = warnings; self.sourceCount = sourceCount; self.truncated = truncated
    }
}

/// A read-only viewer for both original/native runtime JSONL and the menu journal.
/// It never invokes the writing stores: damaged records and partial tails are
/// reported, not repaired. Parsing and filesystem work run on this actor.
public actor AgentAuditReader {
    private let maxBytesPerSource: Int
    private let maxRecords: Int
    private let iso = ISO8601DateFormatter()
    private let fractionalISO = ISO8601DateFormatter()

    public init(maxBytesPerSource: Int = 16 * 1024 * 1024, maxRecords: Int = 20_000) {
        self.maxBytesPerSource = max(1, maxBytesPerSource); self.maxRecords = max(1, maxRecords)
        fractionalISO.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    }

    public func read(sources: [AgentAuditSource], agentID: String) async throws -> AgentAuditSnapshot {
        var parsed: [Parsed] = [], warnings: [String] = []
        var count = 0, truncated = false
        var seen = Set<String>()
        for source in sources {
            try Task.checkCancellation()
            guard seen.insert(source.id).inserted else { continue }
            guard source.agentID == nil || source.agentID == agentID else {
                warnings.append("\(source.title): this source belongs to a different agent."); continue
            }
            do {
                guard let window = try readWindow(source.url) else { continue }
                count += 1
                if window.truncated {
                    truncated = true
                    warnings.append("\(source.title): showing only the most recent \(maxBytesPerSource) bytes.")
                }
                let result = try parse(window, source: source, agentID: agentID)
                parsed += result.records
                if result.malformed > 0 { warnings.append("\(source.title): skipped \(result.malformed) malformed audit record(s); the file was left unchanged.") }
                if result.unknown > 0 { warnings.append("\(source.title): \(result.unknown) record(s) have no recognized event field and are shown as Other.") }
                if result.partialTail { warnings.append("\(source.title): the final line has no newline and may be incomplete; the file was left unchanged.") }
                if result.unattributed > 0 { warnings.append("\(source.title): excluded \(result.unattributed) record(s) whose gateway could not be determined unambiguously.") }
                if result.truncated {
                    truncated = true
                    warnings.append("\(source.title): showing at most \(maxRecords) recent matching records.")
                }
            } catch is CancellationError { throw CancellationError() }
            catch { warnings.append("\(source.title): \(error.localizedDescription)") }
        }
        associatePeople(&parsed)
        parsed.sort {
            if $0.record.date != $1.record.date {
                return ($0.record.date ?? .distantPast) > ($1.record.date ?? .distantPast)
            }
            if $0.record.sourceID != $1.record.sourceID { return $0.record.sourceID < $1.record.sourceID }
            return $0.offset > $1.offset
        }
        if parsed.count > maxRecords {
            truncated = true
            warnings.append("Showing the newest \(maxRecords) records across all sources.")
            parsed.removeSubrange(maxRecords...)
        }
        return AgentAuditSnapshot(records: parsed.map(\.record), warnings: warnings, sourceCount: count, truncated: truncated)
    }

    private struct Window { var bytes: Data; var offset: Int64; let truncated: Bool }
    private struct Parsed { var record: AgentAuditRecord; let offset: Int64; let identityConflict: Bool }
    private struct ParseResult {
        var records: [Parsed] = []
        var malformed = 0, unknown = 0, unattributed = 0
        var partialTail = false, truncated = false
    }

    private func readWindow(_ url: URL) throws -> Window? {
        guard url.isFileURL else { throw CommandsError("Audit sources must be local files.") }
        // O_NONBLOCK prevents an unexpected FIFO/device from blocking before fstat.
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            if errno == ENOENT { return nil }
            throw CommandsError("Cannot read this audit file (\(String(cString: strerror(errno)))).")
        }
        defer { Darwin.close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_size >= 0 else {
            throw CommandsError("The audit source must be a regular file, not a symbolic link or device.")
        }
        let length = Int(min(info.st_size, Int64(maxBytesPerSource)))
        let offset = info.st_size - Int64(length)
        var bytes = Data(count: length), read = 0
        while read < length {
            try Task.checkCancellation()
            let received = bytes.withUnsafeMutableBytes { pread(fd, $0.baseAddress!.advanced(by: read), length - read, offset + Int64(read)) }
            if received < 0 && errno == EINTR { continue }
            guard received > 0 else { throw CommandsError("The audit file changed while being read; refresh to try again.") }
            read += received
        }
        var window = Window(bytes: bytes, offset: offset, truncated: offset > 0)
        if offset > 0 {
            var prior: UInt8 = 0
            guard pread(fd, &prior, 1, offset - 1) == 1 else { throw CommandsError("Cannot read the audit file boundary.") }
            if prior != 10 {
                let skipped = bytes.firstIndex(of: 10).map { $0 + 1 } ?? bytes.count
                window.bytes = Data(bytes.dropFirst(skipped)); window.offset += Int64(skipped)
            }
        }
        return window
    }

    private func parse(_ window: Window, source: AgentAuditSource, agentID: String) throws -> ParseResult {
        var result = ParseResult()
        let bytes = window.bytes
        guard !bytes.isEmpty else { return result }
        result.partialTail = bytes.last != 10
        let filterGateway = source.format == .application && source.gatewayURL != nil
        let targetGateway = source.gatewayURL.flatMap { Self.gatewayKey($0.absoluteString) }
        let bindings = filterGateway ? try applicationBindings(window, agentID: agentID) : [:]
        var end = bytes.count - (bytes.last == 10 ? 1 : 0), scanned = 0
        while end > 0 {
            if scanned.isMultiple(of: 128) { try Task.checkCancellation() }
            scanned += 1
            var start = end
            while start > 0 && bytes[start - 1] != 10 { start -= 1 }
            let line = Data(bytes[start..<end])
            let position = window.offset + Int64(start)
            end = max(0, start - 1)
            guard let text = String(data: line, encoding: .utf8) else { result.malformed += 1; continue }
            if text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { continue }
            guard let object = (try? NativeJSON.parse( line)) as? [String: Any] else {
                result.malformed += 1; continue
            }
            let contexts = Self.contexts(object)
            let deviceIDs = Self.values(contexts, keys: ["device_id", "deviceId", "agent_id", "agentId", "agentID"])
            guard deviceIDs.allSatisfy({ $0 == agentID }), source.format != .application || deviceIDs.contains(agentID) else { continue }
            let requestID = Self.unique(contexts, keys: ["request_id", "requestId", "requestID"])
            if filterGateway {
                let explicit = Self.values(contexts, keys: ["gateway", "gateway_url", "gatewayURL", "gatewayUrl"])
                let known = explicit.isEmpty ? requestID.flatMap { bindings[$0] } ?? [] : Set(explicit.map { Self.gatewayKey($0) ?? "invalid" })
                guard known.count == 1, let bound = known.first, bound != "invalid", let targetGateway else {
                    result.unattributed += 1; continue
                }
                guard bound == targetGateway else { continue }
            }
            if result.records.count == maxRecords { result.truncated = true; break }
            let kind = Self.first(contexts, keys: ["event", "kind", "type"]) ?? "unknown"
            if kind == "unknown" { result.unknown += 1 }
            let stamp = Self.first(contexts, keys: ["at", "timestamp", "ts", "time", "received_at", "receivedAt"]) ?? ""
            let person = Self.person(contexts)
            let digest = SHA256.hash(data: Data((source.id + "\u{0}" + text).utf8)).map { String(format: "%02x", $0) }.joined()
            let record = AgentAuditRecord(id: "\(source.id):\(position):\(digest)", date: date(stamp), timestamp: stamp,
                kind: kind, title: Self.title(kind), summary: Self.summary(contexts, kind: kind),
                sessionID: Self.unique(contexts, keys: ["session_id", "sessionId", "sessionID"])
                    ?? (source.format == .application ? requestID.map { "request:" + $0 } : nil),
                conversationID: Self.unique(contexts, keys: ["conversation_id", "conversationId", "conversationID"]),
                requestID: requestID,
                personID: person.id, personName: person.name, personEmail: person.email,
                category: Self.category(kind), sourceID: source.id, sourceTitle: source.title, sourceOffset: position,
                hasConflictingContext: person.conflict ||
                    Self.values(contexts, keys: ["session_id", "sessionId", "sessionID"]).count > 1 ||
                    Self.values(contexts, keys: ["conversation_id", "conversationId", "conversationID"]).count > 1,
                fields: Self.fields(object), rawJSON: Self.pretty(object))
            result.records.append(Parsed(record: record, offset: position, identityConflict: person.conflict))
        }
        return result
    }

    private func applicationBindings(_ window: Window, agentID: String) throws -> [String: Set<String>] {
        // Read only this source's bounded window. A terminal event must not
        // borrow a gateway from another file or a reused, ambiguous request ID.
        var bindings: [String: Set<String>] = [:]
        let bytes = window.bytes
        var end = bytes.count - (bytes.last == 10 ? 1 : 0), scanned = 0
        while end > 0 {
            if scanned.isMultiple(of: 128) { try Task.checkCancellation() }
            scanned += 1
            var start = end
            while start > 0 && bytes[start - 1] != 10 { start -= 1 }
            let line = Data(bytes[start..<end]); end = max(0, start - 1)
            guard let object = (try? NativeJSON.parse( line)) as? [String: Any] else { continue }
            let contexts = Self.contexts(object)
            let ids = Self.values(contexts, keys: ["device_id", "deviceId", "agent_id", "agentId", "agentID"])
            let starts: Set<String> = ["request.started", "share.invite.started", "share.revoke.started", "share.accept.started"]
            guard ids == [agentID], let kind = Self.first(contexts, keys: ["kind", "event", "type"]), starts.contains(kind),
                  let request = Self.unique(contexts, keys: ["request_id", "requestId", "requestID"]) else { continue }
            let gateways = Self.values(contexts, keys: ["gateway", "gateway_url", "gatewayURL", "gatewayUrl"])
            // An unbound duplicate start also makes this request ambiguous.
            bindings[request, default: []].formUnion(gateways.isEmpty ? ["invalid"] : gateways.map { Self.gatewayKey($0) ?? "invalid" })
        }
        return bindings
    }

    private static func gatewayKey(_ value: String) -> String? {
        guard var components = URLComponents(string: value),
              let scheme = components.scheme?.lowercased(), ["https", "http"].contains(scheme),
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil, components.query == nil, components.fragment == nil else { return nil }
        components.scheme = scheme; components.host = host.lowercased()
        while components.percentEncodedPath.hasSuffix("/") { components.percentEncodedPath.removeLast() }
        return components.string
    }

    private func date(_ text: String) -> Date? {
        if let result = fractionalISO.date(from: text) ?? iso.date(from: text) { return result }
        guard let value = Double(text), value.isFinite else { return nil }
        return Date(timeIntervalSince1970: abs(value) > 100_000_000_000 ? value / 1000 : value)
    }

    private static func contexts(_ object: [String: Any]) -> [[String: Any]] {
        // Only known event envelopes. Never infer identity from prompts/tool inputs.
        var result = [object]
        for key in ["payload", "data", "metadata", "context", "event"] {
            if let nested = object[key] as? [String: Any] { result.append(nested) }
        }
        return result
    }

    private static func scalar(_ value: Any?) -> String? {
        if let text = value as? String {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : trimmed
        }
        if let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() { return number.stringValue }
        return nil
    }
    private static func values(_ contexts: [[String: Any]], keys: [String]) -> Set<String> {
        Set(contexts.flatMap { object in keys.compactMap { scalar(object[$0]) } })
    }
    private static func first(_ contexts: [[String: Any]], keys: [String]) -> String? {
        for context in contexts { for key in keys { if let value = scalar(context[key]) { return value } } }
        return nil
    }
    private static func unique(_ contexts: [[String: Any]], keys: [String]) -> String? {
        let found = values(contexts, keys: keys)
        return found.count == 1 ? found.first : nil
    }

    private struct Person { var id: String?, name: String?, email: String?; var conflict = false }
    private static func person(_ contexts: [[String: Any]]) -> Person {
        for prefix in ["requester", "person", "actor", "user"] {
            let nested = contexts.compactMap { $0[prefix] as? [String: Any] }
            let flatIDKeys = ["\(prefix)_uid", "\(prefix)Uid", "\(prefix)_id", "\(prefix)Id", "\(prefix)ID"]
            let nestedIDKeys = ["uid", "id", "user_id", "userId"]
            let rawIDs = contexts.flatMap { object in flatIDKeys.compactMap { object[$0] } }
                + nested.flatMap { object in nestedIDKeys.compactMap { object[$0] } }
            if rawIDs.contains(where: { value in
                guard let number = value as? NSNumber else { return false }
                return CFGetTypeID(number) == CFBooleanGetTypeID()
            }) { return Person(conflict: true) }
            var ids = values(contexts, keys: flatIDKeys)
            ids.formUnion(values(nested, keys: nestedIDKeys))
            ids = ids.filter { !["unknown", "anonymous", "null"].contains($0.lowercased()) }
            var names = values(contexts, keys: ["\(prefix)_display_name", "\(prefix)DisplayName", "\(prefix)_name", "\(prefix)Name"])
            names.formUnion(values(nested, keys: ["display_name", "displayName", "name"]))
            var emails = values(contexts, keys: ["\(prefix)_email", "\(prefix)Email"])
            emails.formUnion(values(nested, keys: ["email"]))
            guard !ids.isEmpty || !names.isEmpty || !emails.isEmpty else { continue }
            guard ids.count <= 1, names.count <= 1, Set(emails.map { $0.lowercased() }).count <= 1 else {
                return Person(conflict: true)
            }
            return Person(id: ids.first, name: names.first, email: emails.sorted().first)
        }
        return Person()
    }

    private func associatePeople(_ entries: inout [Parsed]) {
        // Session IDs can collide across files/gateways. A conversation ID by
        // itself is not an actor identity, so it never joins these groups.
        var groups: [String: [Int]] = [:]
        for index in entries.indices {
            if let session = entries[index].record.sessionID {
                groups[entries[index].record.sourceID + "\u{0}" + session, default: []].append(index)
            }
        }
        for indices in groups.values {
            guard !indices.contains(where: { entries[$0].identityConflict }) else { continue }
            let ids = Set(indices.compactMap { entries[$0].record.personID })
            let names = Set(indices.compactMap { entries[$0].record.personName })
            let emails = Set(indices.compactMap { entries[$0].record.personEmail?.lowercased() })
            guard ids.count <= 1, names.count <= 1, emails.count <= 1 else { continue }
            // A name alone is not sufficiently unique to attribute other events.
            guard !ids.isEmpty || !emails.isEmpty else { continue }
            let anchors = indices.map { entries[$0].record }.filter {
                if let id = ids.first { return $0.personID == id }
                return $0.personEmail?.lowercased() == emails.first
            }
            let linkedEmails = Set(anchors.compactMap { $0.personEmail?.lowercased() })
            // An ID-only record and an unrelated email-only record are not
            // enough evidence to join those identities, even in one session.
            guard ids.isEmpty || emails.isSubset(of: linkedEmails) else { continue }
            let linkedNames = Set(anchors.compactMap(\.personName))
            for index in indices {
                let record = entries[index].record
                if record.personID == nil, record.personEmail == nil, record.personName != nil { continue }
                entries[index].record.personID = entries[index].record.personID ?? ids.first
                entries[index].record.personName = entries[index].record.personName ?? linkedNames.first
                entries[index].record.personEmail = entries[index].record.personEmail ?? emails.first
            }
        }
    }

    private static func category(_ kind: String) -> AgentAuditRecord.Category {
        let value = kind.lowercased()
        if ["permission", "access", "handshake", "share.", "auth", "forbidden", "denied"].contains(where: value.contains) { return .access }
        if ["error", "fail", "rejected"].contains(where: value.contains) { return .errors }
        if ["tool", "hook"].contains(where: value.contains) { return .tools }
        if ["runtime.", "agent.", "app.", "account.", "api."].contains(where: value.hasPrefix) { return .lifecycle }
        if ["session.", "request", "response", "conversation.", "provider_"].contains(where: value.hasPrefix) { return .requests }
        return .other
    }
    private static func title(_ kind: String) -> String {
        let known = ["session.message.received": "Request received", "session.result": "Response completed",
                     "provider_start": "Provider started", "provider_end": "Provider completed", "provider_error": "Provider error",
                     "tool_activity_observed": "Tool activity", "runtime.connected": "Agent connected",
                     "runtime.disconnected": "Agent disconnected", "runtime.stopped": "Agent stopped", "unknown": "Unrecognized event"]
        return known[kind] ?? kind.replacingOccurrences(of: ".", with: " ").replacingOccurrences(of: "_", with: " ")
            .replacingOccurrences(of: "-", with: " ").capitalized
    }
    private static func summary(_ contexts: [[String: Any]], kind: String) -> String {
        let text = first(contexts, keys: ["detail", "summary", "message", "reason", "error", "prompt", "result", "text", "content", "tool_name", "toolName"])
            ?? title(kind)
        let compact = text.split(whereSeparator: \.isWhitespace).joined(separator: " ")
        return compact.count > 240 ? String(compact.prefix(239)) + "…" : compact
    }
    private static func pretty(_ value: Any) -> String {
        if let string = value as? String { return string }
        guard let data = try? NativeJSON.data(withJSONObject: value, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes, .fragmentsAllowed]),
              let text = String(data: data, encoding: .utf8) else { return "null" }
        return text
    }
    private static func fields(_ object: [String: Any]) -> [AgentAuditField] {
        var fields: [AgentAuditField] = []
        func visit(_ value: Any, path: String, depth: Int) {
            guard fields.count < 256 else { return }
            if let dictionary = value as? [String: Any], !dictionary.isEmpty, depth < 5 {
                for key in dictionary.keys.sorted() {
                    let special = key.isEmpty || key.contains(".") || key.contains("[") || key.contains("]")
                    let encoded = (try? NativeJSON.data(withJSONObject: [key], options: [.withoutEscapingSlashes])) ?? Data()
                    let quoted = String(decoding: encoded, as: UTF8.self).dropFirst().dropLast()
                    let component = special ? "[\(quoted)]" : key
                    let next = path.isEmpty ? component : path + (special ? "" : ".") + component
                    visit(dictionary[key]!, path: next, depth: depth + 1)
                }
            } else { fields.append(AgentAuditField(name: path, value: pretty(value))) }
        }
        visit(object, path: "", depth: 0)
        if fields.count == 256 { fields.append(AgentAuditField(name: "Additional details", value: "See the complete raw JSON for any remaining fields.")) }
        return fields
    }
}
