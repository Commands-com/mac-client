import Foundation

/// Presentation only: the reader and durable audit journals retain every event.
public enum AgentAuditConversation {
    /// Input is the reader's newest-first order, including its numeric file-order tie break.
    public static func records(from records: [AgentAuditRecord]) -> [AgentAuditRecord] {
        var output: [AgentAuditRecord] = []
        var order = Dictionary(uniqueKeysWithValues: records.enumerated().map { ($0.element.id, $0.offset) })
        var responses: [ResponseKey: [AgentAuditRecord]] = [:]
        for record in records {
            switch record.kind {
            case "session.message.received":
                output.append(message(record, title: "User message", text: value(record, keys: ["prompt", "text", "message"]) ?? record.summary))
            case "request.started":
                output.append(message(record, title: "User message", text: lastUserMessage(record) ?? record.summary))
            case "conversation.turn_committed", "session.result":
                output.append(message(record, title: "Assistant", text: value(record, keys: ["result", "text", "content"]) ?? record.summary))
            case "response.received", "response.replaced":
                // Missing or ambiguous request identity must never merge separate replies.
                if let request = record.requestID {
                    responses[ResponseKey(source: record.sourceID, request: request), default: []].append(record)
                } else {
                    output.append(message(record, title: "Assistant", text: value(record, keys: ["content", "text"]) ?? record.summary))
                }
            case "conversation.turn_failed", "session.message.failed", "request.failed", "request.cancelled":
                let text = value(record, keys: ["error", "reason", "detail", "message"]) ?? record.summary
                let cancelled = record.kind == "request.cancelled" || text == "inbound_turn_cancelled"
                output.append(message(record, title: cancelled ? "Request cancelled" : "Request failed", text: text, category: .errors))
            default: break
            }
        }
        for chunks in responses.values {
            guard consistentIdentity(chunks) else {
                output += chunks.map { message($0, title: "Assistant", text: value($0, keys: ["content", "text"]) ?? $0.summary) }
                continue
            }
            // File order survives clock adjustments during a streamed reply.
            let chronological = chunks.allSatisfy { $0.sourceOffset != nil }
                ? chunks.sorted { $0.sourceOffset! < $1.sourceOffset! } : Array(chunks.reversed())
            guard let first = chronological.first else { continue }
            var text = ""
            for chunk in chronological {
                let content = value(chunk, keys: ["content", "text"]) ?? ""
                if chunk.kind == "response.replaced" { text = content } else { text += content }
            }
            let raw = "[\n" + chronological.map(\.rawJSON).joined(separator: ",\n") + "\n]"
            // A loaded window can gain or lose its earliest chunk. Keep the
            // reply selected by its logical request, not a window boundary.
            let identity = (try? JSONEncoder().encode([first.sourceID, first.requestID ?? ""])) ?? Data()
            let id = "response:" + AuditStore.digest(identity)
            order[id] = order[first.id]
            output.append(message(first, title: "Assistant", text: text, rawJSON: raw, id: id))
        }
        return output.sorted { order[$0.id, default: 0] < order[$1.id, default: 0] }
    }

    private struct ResponseKey: Hashable { let source: String; let request: String }

    private static func consistentIdentity(_ records: [AgentAuditRecord]) -> Bool {
        guard !records.contains(where: \.hasConflictingContext) else { return false }
        let identities: [[String?]] = [records.map(\.conversationID), records.map(\.sessionID),
            records.map(\.personID), records.map { $0.personEmail?.lowercased() }, records.map(\.personName)]
        guard identities.allSatisfy({ Set($0.compactMap { $0 }).count <= 1 }) else { return false }
        let ids = Set(records.compactMap(\.personID))
        let emails = Set(records.compactMap { $0.personEmail?.lowercased() })
        let linkedEmails = Set(records.filter { $0.personID != nil }.compactMap { $0.personEmail?.lowercased() })
        return ids.isEmpty || emails.isSubset(of: linkedEmails)
    }

    private static func message(_ record: AgentAuditRecord, title: String, text: String,
                                category: AgentAuditRecord.Category = .requests, rawJSON: String? = nil, id: String? = nil) -> AgentAuditRecord {
        let compact = text.split(whereSeparator: \.isWhitespace).joined(separator: " ")
        return AgentAuditRecord(id: id ?? record.id, date: record.date, timestamp: record.timestamp,
            kind: record.kind, title: title, summary: compact.count > 240 ? String(compact.prefix(239)) + "…" : compact,
            sessionID: record.sessionID, conversationID: record.conversationID, requestID: record.requestID,
            personID: record.personID, personName: record.personName, personEmail: record.personEmail,
            category: category, sourceID: record.sourceID, sourceTitle: record.sourceTitle, sourceOffset: record.sourceOffset,
            hasConflictingContext: record.hasConflictingContext,
            fields: record.fields, rawJSON: rawJSON ?? record.rawJSON, conversationText: text)
    }

    private static let envelopes = ["", "payload.", "data.", "metadata.", "context.", "event."]

    private static func value(_ record: AgentAuditRecord, keys: [String]) -> String? {
        for prefix in envelopes {
            for key in keys {
                if let field = record.fields.first(where: { $0.name == prefix + key }) { return field.value }
            }
        }
        return nil
    }

    private static func lastUserMessage(_ record: AgentAuditRecord) -> String? {
        guard let encoded = value(record, keys: ["messages"]),
              let messages = try? JSONSerialization.jsonObject(with: Data(encoded.utf8)) as? [[String: Any]],
              let user = messages.last(where: { $0["role"] as? String == "user" }) else { return nil }
        return user["content"] as? String
    }
}
