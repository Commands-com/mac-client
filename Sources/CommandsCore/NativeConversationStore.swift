import Darwin
import Foundation

struct NativeConversation: Sendable {
    let id: String
    let cwd: String
    let requesterID: String
    let deviceID: String
    let provider: String
    let model: String
    let providerSessionID: String?
    let contextSummary: String?
}

enum NativeTurnAdmission {
    case new(auditID: String), replay(NativeRunResult), replayError(String), pending
}

/// Durable admission is saved before a provider starts. An interrupted execution
/// remains pending: retrying the same message can never repeat unknown effects.
actor NativeConversationStore {
    /// Keep the durable text below the outcome reader's 64 MiB bound even
    /// when JSON encodes every source byte as a six-byte control escape.
    static func normalizedResult(_ result: NativeRunResult, forCompaction: Bool = false) -> NativeRunResult {
        let normalized = normalizedText(result.text, forCompaction: forCompaction)
        guard let truncation = normalized.truncation else { return result }
        let original = result.outputTruncation ?? truncation
        return NativeRunResult(text: normalized.text, sessionID: result.sessionID, model: result.model,
            usage: result.usage, turns: result.turns, costUSD: result.costUSD,
            outputTruncation: NativeOutputTruncation(originalUTF8Bytes: original.originalUTF8Bytes,
                originalSHA256: original.originalSHA256, retainedUTF8Bytes: normalized.text.utf8.count))
    }

    private static func normalizedText(_ text: String, forCompaction: Bool) -> (text: String, truncation: NativeOutputTruncation?) {
        let maximum = forCompaction ? 256 * 1024 : 8 * 1024 * 1024
        guard text.utf8.count > maximum else { return (text, nil) }
        let retained = NativeRelayHost.truncateUTF8(text, maximumBytes: maximum,
            marker: forCompaction ? "\n[compaction summary truncated]" : "\n[provider output truncated]")
        return (retained, NativeOutputTruncation(originalUTF8Bytes: text.utf8.count,
            originalSHA256: AuditStore.digest(Data(text.utf8)), retainedUTF8Bytes: retained.utf8.count))
    }

    private let maximumRecordBytes: Int
    private static let maximumOutcomeBytes = 64 * 1024 * 1024
    private static let retainedOutcomeBytes = 32 * 1024 * 1024
    private static let recordHeadroom = 1024 * 1024
    let root: URL
    private let audit: NativeRuntimeAudit?
    private var writerFD: Int32 = -1
    private var locked = Set<String>()
    private var closing = false
    private let settings: [String: Any]
    private let clock: @Sendable () -> Date
    private let startupWall: Date
    private let startupMonotonic = ContinuousClock.now
    private var sweeping = false
    init(root: URL, audit: NativeRuntimeAudit? = nil, settings: [String: Any] = [:], clock: @escaping @Sendable () -> Date = { Date() }, maxRecordBytes: Int = 64 * 1024 * 1024) {
        self.root = root; self.audit = audit; self.settings = NativeConversationSettings.normalize(settings)
        self.clock = clock; self.startupWall = clock()
        self.maximumRecordBytes = max(Self.recordHeadroom + 4096, min(64 * 1024 * 1024, maxRecordBytes))
    }
    deinit { if writerFD >= 0 { _ = flock(writerFD, LOCK_UN); Darwin.close(writerFD) } }

    func close() async throws {
        closing = true
        while !locked.isEmpty { try? await Task.sleep(for: .milliseconds(5)) }
        if writerFD >= 0 { _ = flock(writerFD, LOCK_UN); Darwin.close(writerFD); writerFD = -1 }
    }

    func bind(id: String, requesterID: String, deviceID: String, cwd: String, provider: String, model: String, isOwner: Bool = false) async throws -> NativeConversation {
        try await acquire(id); defer { locked.remove(id) }
        guard !requesterID.isEmpty, requesterID.utf8.count <= 512, !deviceID.isEmpty else { throw CommandsError("conversation_forbidden") }
        let recordURL = directory(id).appendingPathComponent("record.json")
        var record: [String: Any]
        if FileManager.default.fileExists(atPath: recordURL.path) {
            record = try read(id)
            guard record["requester_uid"] as? String == requesterID, record["device_id"] as? String == deviceID else {
                addAudit(&record, id: "native.bind.denied:\(UUID().uuidString)", event: "conversation.bind.denied",
                    payload: ["attempted_requester_uid": requesterID, "attempted_device_id": deviceID, "reason": "conversation_forbidden"])
                try write(record, id: id)
                try await flushAudits(&record, id: id)
                throw CommandsError("conversation_forbidden")
            }
            guard record["status"] as? String != "deleted" else { throw CommandsError("conversation_deleted") }
            try await recoverOutcomes(&record, id: id)
            if record["status"] as? String == "archived" {
                try checkActiveLimit(requesterID: requesterID, isOwner: isOwner)
                record["status"] = "active"; record.removeValue(forKey: "archived_at")
            }
            // Existing Commands retains its creation cwd when a caller changes it.
            if record["cwd"] as? String != NativePermissionPolicy.normalizePath(cwd) {
                addAudit(&record, id: "native.cwd_ignored:\(id):\(UUID().uuidString)", event: "conversation.bind.cwd_ignored", payload: [:])
            }
            // Provider changes invalidate only provider-specific continuation state.
            if record["provider_id"] as? String != provider || record["model"] as? String != model {
                record["provider_session_id"] = NSNull(); record["provider_id"] = provider; record["model"] = model
            }
        } else {
            try validateDirectory(id, allowMissing: true)
            if FileManager.default.fileExists(atPath: directory(id).path) {
                try NativeFileIO.removeAbandonedTemporaryFiles(in: directory(id), legacyNames: ["record.json"])
                guard (try FileManager.default.contentsOfDirectory(atPath: directory(id).path)).isEmpty else { throw CommandsError("conversation_corrupt") }
            }
            try checkActiveLimit(requesterID: requesterID, isOwner: isOwner)
            let now = NativeFileIO.timestamp()
            record = ["version": 1, "conversation_id": id, "device_id": deviceID, "requester_uid": requesterID,
                "requester_email": NSNull(), "provider_id": provider, "model": model, "provider_session_id": NSNull(), "provider_epoch": NSNull(),
                "cwd": NativePermissionPolicy.normalizePath(cwd), "created_at": now, "last_used_at": now,
                "message_count": 0, "transcript_seq": 0, "compactions": [], "context": NSNull(), "storage_bytes": 0,
                "reserved_bytes": 0, "pending_uploads": [:], "completed_uploads": [:], "pending_audits": [:],
                "prompt_turns": [:], "compaction_ops": [:], "pending_context_summary": NSNull(), "context_since_seq": 0, "status": "active"]
        }
        record["last_used_at"] = NativeFileIO.timestamp()
        try write(record, id: id)
        try reconcileTranscript(&record, id: id)
        try await flushAudits(&record, id: id)
        try pruneCompletedOutcomes(&record, id: id)
        return snapshot(record)
    }

    func begin(conversationID: String, messageID: String, fingerprint: String, prompt: String, executionDeferred: Bool = false) async throws -> NativeTurnAdmission {
        try await acquire(conversationID); defer { locked.remove(conversationID) }
        guard !messageID.isEmpty, messageID.utf8.count <= 512, fingerprint.range(of: "^[0-9a-fA-F]{64}$", options: .regularExpression) != nil else { throw CommandsError("invalid_message_id") }
        var record = try read(conversationID)
        guard record["status"] as? String == "active" else { throw CommandsError("conversation_inactive") }
        try await recoverOutcomes(&record, id: conversationID)
        try reconcileTranscript(&record, id: conversationID)
        try await flushAudits(&record, id: conversationID)
        var turns = record["prompt_turns"] as? [String: [String: Any]] ?? [:]
        if let turn = turns[messageID] {
            guard turn["fingerprint"] as? String == fingerprint else { throw CommandsError("message_id_conflict") }
            switch turn["state"] as? String {
            case "prepared": return .new(auditID: Self.auditID(turn, conversationID: conversationID, messageID: messageID))
            case "committed", "provider_succeeded":
                if turn["outcome_expired"] as? Bool == true { return .replayError("conversation_outcome_expired") }
                let outcome = try readOutcome(turn: turn, id: conversationID, messageID: messageID)
                return .replay(try result(outcome))
            case "failed": return .replayError((turn["failure"] as? [String: Any])?["message"] as? String ?? "Provider execution failed.")
            default: return .pending
            }
        }
        try pruneCompletedOutcomes(&record, id: conversationID, reservingTurn: true)
        turns = record["prompt_turns"] as? [String: [String: Any]] ?? [:]
        guard turns.count < 2048 else { throw CommandsError("conversation_busy") }
        let now = NativeFileIO.timestamp(), seq = (record["transcript_seq"] as? Int ?? 0) + 1
        let admissionID = UUID().uuidString
        turns[messageID] = ["message_id": messageID, "fingerprint": fingerprint, "admission_id": admissionID,
            "state": executionDeferred ? "prepared" : "executing", "created_at": now,
            "updated_at": now, "handoff_before_seq": seq - 1, "user_seq": seq]
        record["prompt_turns"] = turns
        record["pending_transcript"] = ["seq": seq, "role": "user", "ts": now, "message_id": messageID, "text": prompt, "requester_uid": record["requester_uid"] ?? ""]
        record["transcript_seq"] = seq; record["message_count"] = (record["message_count"] as? Int ?? 0) + 1
        record["last_used_at"] = now
        // Result text is saved separately, so a bounded amount of metadata is
        // all a completed turn needs in this record. Reject before execution
        // when even that reservation cannot fit; never discard ambiguous turns.
        guard try NativeJSON.data(withJSONObject: record).count <= maximumRecordBytes - Self.recordHeadroom else {
            throw CommandsError("conversation_storage_full")
        }
        try write(record, id: conversationID)
        try reconcileTranscript(&record, id: conversationID)
        return .new(auditID: conversationID + ":" + messageID + ":" + admissionID)
    }

    /// Prepared requests have not reached a provider and can safely retry
    /// admission after a transcript/storage failure. Only this durable claim
    /// changes them to an execution with potentially unknown side effects.
    func markExecuting(conversationID: String, messageID: String) async throws {
        try await acquire(conversationID); defer { locked.remove(conversationID) }
        var record = try read(conversationID)
        var turns = record["prompt_turns"] as? [String: [String: Any]] ?? [:]
        guard var turn = turns[messageID], turn["state"] as? String == "prepared" else { throw CommandsError("turn_not_prepared") }
        turn["state"] = "executing"; turns[messageID] = turn; record["prompt_turns"] = turns
        try write(record, id: conversationID)
    }

    private static func auditID(_ turn: [String: Any], conversationID: String, messageID: String) -> String {
        let base = conversationID + ":" + messageID
        return (turn["admission_id"] as? String).map { base + ":" + $0 } ?? base
    }

    func commit(conversationID: String, messageID: String, result: NativeRunResult, clearProviderSession: Bool = false) async throws {
        try await acquire(conversationID); defer { locked.remove(conversationID) }
        var record = try read(conversationID)
        try reconcileTranscript(&record, id: conversationID)
        let turns = record["prompt_turns"] as? [String: [String: Any]] ?? [:]
        guard let turn = turns[messageID] else { throw CommandsError("turn_not_prepared") }
        let result = Self.normalizedResult(result)
        var outcome: [String: Any] = ["result": result.text, "session_id": result.sessionID as Any? ?? NSNull(), "model": result.model, "usage": result.usage, "turns": result.turns]
        if let cost = result.costUSD { outcome["cost_usd"] = cost }
        if let truncation = result.outputTruncation { outcome["output_truncation"] = truncation.auditFields }
        if ["committed", "provider_succeeded"].contains(turn["state"] as? String ?? "") {
            let prior = try readOutcome(turn: turn, id: conversationID, messageID: messageID)
            guard NSDictionary(dictionary: prior).isEqual(to: outcome) else { throw CommandsError("turn_outcome_conflict") }
            try await flushAudits(&record, id: conversationID); return
        }
        guard ["executing", "prepared"].contains(turn["state"] as? String ?? "") else { throw CommandsError("turn_not_executing") }
        // Publish the complete result once, before changing the turn state. If
        // the following record write fails, startup recovers this envelope.
        let envelope: [String: Any] = ["version": 1, "conversation_id": conversationID, "message_id": messageID,
            "fingerprint": turn["fingerprint"] ?? "", "outcome": outcome, "clear_provider_session": clearProviderSession]
        let url = outcomeURL(conversationID, messageID)
        if FileManager.default.fileExists(atPath: url.path) {
            let existing = try readEnvelope(id: conversationID, messageID: messageID, turn: turn)
            guard NSDictionary(dictionary: existing).isEqual(to: envelope) else { throw CommandsError("turn_outcome_conflict") }
        } else { try NativeFileIO.writeObject(envelope, to: url) }
        try applyOutcome(&record, id: conversationID, messageID: messageID, envelope: envelope)
        try reconcileTranscript(&record, id: conversationID)
        try await flushAudits(&record, id: conversationID)
        try pruneCompletedOutcomes(&record, id: conversationID, preservingMessageID: messageID)
    }

    private func applyOutcome(_ record: inout [String: Any], id: String, messageID: String, envelope: [String: Any]) throws {
        var turns = record["prompt_turns"] as? [String: [String: Any]] ?? [:]
        guard var turn = turns[messageID], let outcome = envelope["outcome"] as? [String: Any] else { throw CommandsError("conversation_corrupt") }
        let now = NativeFileIO.timestamp(), seq = (record["transcript_seq"] as? Int ?? 0) + 1
        let reference = outcomeURL(id, messageID).lastPathComponent
        turn.removeValue(forKey: "outcome"); turn["outcome_ref"] = reference
        turn["state"] = "committed"; turn["assistant_seq"] = seq; turn["updated_at"] = now
        turns[messageID] = turn; record["prompt_turns"] = turns
        record["transcript_seq"] = seq; record["last_used_at"] = now
        if envelope["clear_provider_session"] as? Bool == true {
            record["provider_session_id"] = NSNull(); record["pending_context_summary"] = NSNull()
        } else if let session = outcome["session_id"] as? String {
            // An unbounded provider identifier cannot consume the metadata
            // reservation. Its full value is still preserved in the outcome.
            record["provider_session_id"] = session.utf8.count <= 1024 ? session as Any : NSNull()
            record["pending_context_summary"] = NSNull()
        }
        record["pending_transcript"] = ["seq": seq, "role": "assistant", "ts": now, "message_id": messageID, "outcome_ref": reference]
        let auditID = Self.auditID(turn, conversationID: id, messageID: messageID)
        addAudit(&record, id: "native.turn:\(auditID)", event: "conversation.turn_committed", payload: ["message_id": messageID, "outcome_ref": reference])
        addAudit(&record, id: "\(auditID):provider_end", event: "provider_end", payload: [
            "request_id": auditID, "provider": record["provider_id"] ?? "", "message_id": messageID, "outcome_ref": reference])
        try write(record, id: id)
    }

    private func outcomeURL(_ id: String, _ messageID: String) -> URL {
        directory(id).appendingPathComponent("outcome-" + AuditStore.digest(Data(messageID.utf8)) + ".json")
    }

    private func readEnvelope(id: String, messageID: String, turn: [String: Any]) throws -> [String: Any] {
        let envelope = try NativeFileIO.readObject(outcomeURL(id, messageID), maxBytes: Self.maximumOutcomeBytes)
        guard envelope["version"] as? Int == 1, envelope["conversation_id"] as? String == id,
              envelope["message_id"] as? String == messageID,
              envelope["fingerprint"] as? String == turn["fingerprint"] as? String,
              let outcome = envelope["outcome"] as? [String: Any], outcome["result"] is String else {
            throw CommandsError("conversation_corrupt")
        }
        return envelope
    }

    private func readOutcome(turn: [String: Any], id: String, messageID: String) throws -> [String: Any] {
        // Existing v1 inline outcomes stay readable; no destructive migration.
        if let outcome = turn["outcome"] as? [String: Any] { return outcome }
        guard turn["outcome_ref"] as? String == outcomeURL(id, messageID).lastPathComponent else { throw CommandsError("conversation_corrupt") }
        return try readEnvelope(id: id, messageID: messageID, turn: turn)["outcome"] as! [String: Any]
    }

    private func recoverOutcomes(_ record: inout [String: Any], id: String) async throws {
        let turns = record["prompt_turns"] as? [String: [String: Any]] ?? [:]
        for (messageID, turn) in turns.sorted(by: { ($0.value["user_seq"] as? Int ?? 0) < ($1.value["user_seq"] as? Int ?? 0) })
            where ["executing", "prepared"].contains(turn["state"] as? String ?? "") {
            guard FileManager.default.fileExists(atPath: outcomeURL(id, messageID).path) else { continue }
            let envelope = try readEnvelope(id: id, messageID: messageID, turn: turn)
            try reconcileTranscript(&record, id: id)
            try applyOutcome(&record, id: id, messageID: messageID, envelope: envelope)
            try reconcileTranscript(&record, id: id)
            try await flushAudits(&record, id: id)
        }
    }

    /// Bound the replay cache by bytes as well as count. Only terminal turns
    /// whose audit intents have drained can be retired. Unresolved effects and
    /// a newly completed oversized result are never silently discarded.
    private func pruneCompletedOutcomes(_ record: inout [String: Any], id: String, reservingTurn: Bool = false, preservingMessageID: String? = nil) throws {
        guard (record["pending_audits"] as? [String: Any] ?? [:]).isEmpty else { return }
        var turns = record["prompt_turns"] as? [String: [String: Any]] ?? [:]
        let completed = turns.filter { ["committed", "failed"].contains($0.value["state"] as? String ?? "") }
            .sorted { ($0.value["updated_at"] as? String ?? "", $0.key) < ($1.value["updated_at"] as? String ?? "", $1.key) }
        var sizes: [String: Int] = [:]
        for (messageID, turn) in completed {
            if let outcome = turn["outcome"] as? [String: Any] { sizes[messageID] = try NativeJSON.data(withJSONObject: outcome).count }
            else if turn["outcome_ref"] != nil {
                guard turn["outcome_ref"] as? String == outcomeURL(id, messageID).lastPathComponent else { throw CommandsError("conversation_corrupt") }
                var info = stat()
                guard lstat(outcomeURL(id, messageID).path, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
                      info.st_size >= 0, info.st_size <= Self.maximumOutcomeBytes else { throw CommandsError("conversation_corrupt") }
                sizes[messageID] = Int(info.st_size)
            }
        }
        let newest = preservingMessageID ?? completed.max(by: { ($0.value["assistant_seq"] as? Int ?? 0) < ($1.value["assistant_seq"] as? Int ?? 0) })?.key
        var bytes = sizes.values.reduce(0, +), changed = false
        for (messageID, original) in completed where messageID != newest {
            let needsCount = turns.count > (reservingTurn ? 2047 : 2048)
            if needsCount {
                turns.removeValue(forKey: messageID); bytes -= sizes[messageID] ?? 0; changed = true
            } else if bytes > Self.retainedOutcomeBytes, let size = sizes[messageID], size > 0 {
                // Retiring replay text must not turn a previously executed
                // message into fresh work. Keep its fingerprint and outcome.
                var tombstone = original
                tombstone.removeValue(forKey: "outcome"); tombstone.removeValue(forKey: "outcome_ref")
                tombstone["outcome_expired"] = true; turns[messageID] = tombstone
                bytes -= size; changed = true
            }
        }
        if changed {
            record["prompt_turns"] = turns
            try write(record, id: id) // References disappear durably before files.
        }
        let referenced = Set(turns.filter { $0.value["outcome_expired"] as? Bool != true }.keys.map { outcomeURL(id, $0).lastPathComponent })
        try removeOutcomeFiles(id: id, retaining: referenced)
    }

    private func removeOutcomeFiles(id: String, retaining: Set<String> = []) throws {
        var removed = false
        for name in try FileManager.default.contentsOfDirectory(atPath: directory(id).path)
            where name.range(of: "^outcome-[0-9a-f]{64}\\.json$", options: .regularExpression) != nil && !retaining.contains(name) {
            let url = directory(id).appendingPathComponent(name)
            var info = stat()
            guard lstat(url.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else { throw CommandsError("conversation_corrupt") }
            guard unlink(url.path) == 0 else { throw CommandsError("conversation_cleanup_failed") }
            removed = true
        }
        if removed { try NativeFileIO.syncDirectory(directory(id)) }
    }

    func fail(conversationID: String, messageID: String, error: String) async throws {
        try await acquire(conversationID); defer { locked.remove(conversationID) }
        var record = try read(conversationID)
        try await recoverOutcomes(&record, id: conversationID)
        try reconcileTranscript(&record, id: conversationID)
        var turns = record["prompt_turns"] as? [String: [String: Any]] ?? [:]
        guard var turn = turns[messageID] else { return }
        guard !["committed", "provider_succeeded", "failed"].contains(turn["state"] as? String ?? "") else { try await flushAudits(&record, id: conversationID); return }
        let now = NativeFileIO.timestamp(), seq = (record["transcript_seq"] as? Int ?? 0) + 1
        let message = String(error.prefix(2000))
        turn["state"] = "failed"; turn["failure"] = ["code": "provider_error", "message": message, "ambiguous": true]
        turn["updated_at"] = now; turn["error_seq"] = seq; turns[messageID] = turn; record["prompt_turns"] = turns
        record["transcript_seq"] = seq
        record["pending_transcript"] = ["seq": seq, "role": "error", "ts": now, "message_id": messageID, "text": message]
        addAudit(&record, id: "native.turn.error:\(Self.auditID(turn, conversationID: conversationID, messageID: messageID))", event: "conversation.turn_failed", payload: ["message_id": messageID, "error": message])
        try write(record, id: conversationID); try reconcileTranscript(&record, id: conversationID); try await flushAudits(&record, id: conversationID)
    }

    func compact(conversationID: String, summary: String, messageID: String? = nil) async throws {
        try await acquire(conversationID); defer { locked.remove(conversationID) }
        var record = try read(conversationID)
        try reconcileTranscript(&record, id: conversationID)
        let originalID = messageID ?? UUID().uuidString
        let turn = (record["prompt_turns"] as? [String: [String: Any]])?[originalID] ?? [:]
        let operationID = (turn["admission_id"] as? String).map { originalID + ":" + $0 } ?? originalID
        var compactions = record["compactions"] as? [[String: Any]] ?? []
        if compactions.contains(where: { $0["operation_id"] as? String == operationID }) { try await flushAudits(&record, id: conversationID); return }
        // Older app versions may already have committed an oversized compact
        // outcome. Normalize the summary here without rewriting that outcome.
        let normalized = Self.normalizedText(summary, forCompaction: true), summary = normalized.text
        let now = NativeFileIO.timestamp(), seq = (record["transcript_seq"] as? Int ?? 0) + 1
        record["provider_session_id"] = NSNull(); record["provider_epoch"] = NSNull(); record["pending_context_summary"] = summary
        record["context_since_seq"] = seq; record["transcript_seq"] = seq
        compactions.append(["at": now, "strategy": "summarize_fork", "operation_id": operationID, "summary_chars": summary.count])
        record["compactions"] = Array(compactions.suffix(256)); record["compactions_count"] = (record["compactions_count"] as? Int ?? 0) + 1
        record["pending_transcript"] = ["seq": seq, "role": "system", "kind": "compaction", "ts": now, "message_id": "compaction:" + operationID, "text": summary, "strategy": "summarize_fork"]
        var payload: [String: Any] = ["message_id": operationID, "strategy": "summarize_fork", "summary_chars": summary.count]
        if let truncation = normalized.truncation { payload["output_truncation"] = truncation.auditFields }
        addAudit(&record, id: "conversation.compact:\(conversationID):\(operationID)", event: "conversation.compact", payload: payload)
        try write(record, id: conversationID); try reconcileTranscript(&record, id: conversationID); try await flushAudits(&record, id: conversationID)
    }

    func history(conversationID: String) async throws -> [[String: Any]] {
        try await acquire(conversationID); defer { locked.remove(conversationID) }
        var record = try read(conversationID); try reconcileTranscript(&record, id: conversationID)
        return try transcript(conversationID)
    }

    /// The admitted turn owns its history boundary even after transcript
    /// pruning removes its user entry. Earlier turns can finish after this
    /// admission; their retained answers belong in context, later turns do not.
    func handoffHistory(conversationID: String, messageID: String) async throws -> [[String: Any]] {
        try await acquire(conversationID); defer { locked.remove(conversationID) }
        var record = try read(conversationID)
        try reconcileTranscript(&record, id: conversationID)
        let turns = record["prompt_turns"] as? [String: [String: Any]] ?? [:]
        guard let turn = turns[messageID],
              let cutoff = turn["handoff_before_seq"] as? Int, cutoff >= 0,
              cutoff <= (record["transcript_seq"] as? Int ?? 0) else { throw CommandsError("conversation_corrupt") }
        return try transcript(conversationID).filter { entry in
            guard let seq = entry["seq"] as? Int else { return false }
            if seq <= cutoff { return true }
            guard let priorID = entry["message_id"] as? String, priorID != messageID,
                  let prior = turns[priorID], let admitted = prior["user_seq"] as? Int,
                  admitted > 0, admitted <= cutoff else { return false }
            // A late row must be the recorded outcome of an earlier admission,
            // not an arbitrary later prompt sharing a message identifier.
            switch entry["role"] as? String {
            case "assistant": return prior["assistant_seq"] as? Int == seq && prior["state"] as? String == "committed"
            case "error": return prior["error_seq"] as? Int == seq && prior["state"] as? String == "failed"
            default: return false
            }
        }
    }

    func metadata(conversationID: String) async throws -> [String: Any] {
        try await acquire(conversationID); defer { locked.remove(conversationID) }
        let record = try read(conversationID)
        return ["created_at": record["created_at"] ?? "", "last_used_at": record["last_used_at"] ?? "",
            "message_count": record["message_count"] ?? 0, "compactions_count": record["compactions_count"] ?? 0,
            "transcript_seq": record["transcript_seq"] ?? 0, "resumable": record["provider_session_id"] is String,
            "context_since_seq": record["context_since_seq"] ?? 0, "status": record["status"] ?? "active"]
    }

    /// Each stage uses its own age: last use -> archive -> delete -> tombstone
    /// purge. Existing executing turns remain evidence of unknown side effects.
    /// All deleted IDs are returned on every pass until upload cleanup confirms.
    func sweepRetention(settings requestedSettings: [String: Any]) async throws -> [String] {
        guard !sweeping, !closing else { return [] }
        try ensureWriter(); sweeping = true; defer { sweeping = false }
        let normalized = NativeConversationSettings.normalize(requestedSettings)
        let limits = normalized["conversations"] as? [String: Int] ?? [:]
        let now = clock(), elapsed = startupMonotonic.duration(to: .now).components
        let expectedElapsed = Double(elapsed.seconds) + Double(elapsed.attoseconds) / 1e18
        // A discontinuous wall clock must never immediately cross every cutoff.
        guard abs(now.timeIntervalSince(startupWall) - expectedElapsed) <= 300 else { return [] }
        let ids = try conversationIDs()
        var deleted: [String] = []
        for id in ids {
            try await acquire(id)
            do {
                var record = try read(id)
                try reconcileTranscript(&record, id: id)
                try await flushAudits(&record, id: id)
                guard let created = Self.date(record["created_at"]), let used = Self.date(record["last_used_at"]), created <= now, used <= now else { locked.remove(id); continue }
                let status = record["status"] as? String ?? ""
                if status == "deleted" {
                    try cleanupDeletedContent(&record, id: id)
                    let canPurge = Self.date(record["deleted_at"]).map { now.timeIntervalSince($0) > Double(limits["purge_tombstone_after_days"] ?? 90) * 86400 } ?? false
                    if canPurge, record["native_upload_cleanup_confirmed"] as? Bool == true,
                       (record["pending_audits"] as? [String: Any] ?? [:]).isEmpty {
                        if let audit { try await audit.append(["event": "conversation.tombstone_purge", "event_id": "native.purge:\(id):\(record["deleted_at"] as? String ?? "")", "conversation_id": id, "at": NativeFileIO.timestamp()]) }
                        try validateDirectory(id)
                        // Refuse to discard unknown content or remaining upload state.
                        let files = try FileManager.default.contentsOfDirectory(atPath: directory(id).path)
                        if files.allSatisfy({ $0 == "record.json" }) {
                            try FileManager.default.removeItem(at: directory(id)); try NativeFileIO.syncDirectory(root)
                        } else { deleted.append(id) }
                    } else { deleted.append(id) }
                    locked.remove(id); continue
                }
                let turns = record["prompt_turns"] as? [String: [String: Any]] ?? [:]
                if turns.values.contains(where: { !["committed", "failed"].contains($0["state"] as? String ?? "") }) { locked.remove(id); continue }
                if status == "active", now.timeIntervalSince(used) > Double(limits["archive_after_days"] ?? 30) * 86400 {
                    let stamp = Self.timestamp(now)
                    record["status"] = "archived"; record["archived_at"] = stamp
                    addAudit(&record, id: "native.archive:\(id):\(stamp)", event: "conversation.archived", payload: ["by": "retention"])
                    try write(record, id: id); try await flushAudits(&record, id: id)
                } else if status == "archived", let archived = Self.date(record["archived_at"] ?? record["last_used_at"]), archived <= now,
                          now.timeIntervalSince(max(archived, used)) > Double(limits["delete_after_days"] ?? 90) * 86400 {
                    let stamp = Self.timestamp(now)
                    record["status"] = "deleted"; record["deleted_at"] = stamp; record["native_upload_cleanup_confirmed"] = false
                    addAudit(&record, id: "native.deleted:\(id):\(stamp)", event: "conversation.deleted", payload: ["by": "retention", "message_count": record["message_count"] ?? 0])
                    // Durable terminal state and audit intent precede all removals.
                    try write(record, id: id); try await flushAudits(&record, id: id)
                    try cleanupDeletedContent(&record, id: id); deleted.append(id)
                }
                locked.remove(id)
            } catch {
                locked.remove(id)
                if error is NativeAuditFailure || error is CancellationError { throw error }
                if let audit { try await audit.append(["event": "conversation.maintenance_failed", "event_id": "maintenance:\(UUID().uuidString)",
                    "conversation_id": id, "at": NativeFileIO.timestamp(), "error": error.localizedDescription]) }
            }
        }
        return deleted
    }

    func confirmUploadCleanup(conversationIDs: [String]) async throws {
        for id in conversationIDs {
            try await acquire(id)
            do {
                var record = try read(id)
                if record["status"] as? String == "deleted", record["native_upload_cleanup_confirmed"] as? Bool != true {
                    record["native_upload_cleanup_confirmed"] = true; try write(record, id: id)
                }
                locked.remove(id)
            } catch {
                locked.remove(id)
                if error is NativeAuditFailure || error is CancellationError { throw error }
                if let audit { try await audit.append(["event": "conversation.maintenance_failed", "event_id": "maintenance:\(UUID().uuidString)",
                    "conversation_id": id, "at": NativeFileIO.timestamp(), "error": error.localizedDescription]) }
            }
        }
    }

    private func cleanupDeletedContent(_ record: inout [String: Any], id: String) throws {
        guard (record["pending_audits"] as? [String: Any] ?? [:]).isEmpty else { throw CommandsError("conversation_audit_pending") }
        try validateDirectory(id)
        try NativeFileIO.removeAbandonedTemporaryFiles(in: directory(id), legacyNames: ["record.json", "transcript.jsonl"])
        let transcript = directory(id).appendingPathComponent("transcript.jsonl")
        var info = stat()
        if lstat(transcript.path, &info) == 0 {
            guard (info.st_mode & S_IFMT) == S_IFREG else { throw CommandsError("conversation_corrupt") }
            guard unlink(transcript.path) == 0 else { throw CommandsError("conversation_cleanup_failed") }
            try NativeFileIO.syncDirectory(directory(id))
        } else if errno != ENOENT { throw CommandsError("conversation_cleanup_failed") }
        if record["native_content_cleanup_complete"] as? Bool != true {
            record["prompt_turns"] = [String: Any](); record["compactions"] = [Any](); record["compaction_ops"] = [String: Any]()
            record["provider_session_id"] = NSNull(); record["provider_epoch"] = NSNull(); record["context"] = NSNull(); record["pending_context_summary"] = NSNull()
            record.removeValue(forKey: "pending_transcript"); record["native_content_cleanup_complete"] = true
            try write(record, id: id)
        }
        try removeOutcomeFiles(id: id)
    }

    private func checkActiveLimit(requesterID: String, isOwner: Bool) throws {
        guard !isOwner else { return }
        let limits = settings["conversations"] as? [String: Int] ?? [:], limit = limits["max_active_per_requester"] ?? 50
        var active = 0
        for id in try conversationIDs() {
            // A damaged record must not prevent unrelated conversations from
            // binding. Conservatively reserve one slot for unreadable state.
            guard let record = try? read(id) else { active += 1; continue }
            if record["requester_uid"] as? String == requesterID, record["status"] as? String == "active" { active += 1 }
        }
        guard active < limit else { throw CommandsError("conversation_limit") }
    }
    private func conversationIDs() throws -> [String] {
        try ensureWriter()
        return try FileManager.default.contentsOfDirectory(atPath: root.path).filter { NativeFileIO.validID($0) }.sorted().filter { id in
            var info = stat()
            guard lstat(directory(id).path, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR else { return false }
            // mkdir can precede the first atomic record publication. Preserve
            // such orphans without treating them as corrupted conversations.
            return lstat(directory(id).appendingPathComponent("record.json").path, &info) == 0
        }
    }
    private func validateDirectory(_ id: String, allowMissing: Bool = false) throws {
        var info = stat()
        if lstat(directory(id).path, &info) != 0 {
            if allowMissing && errno == ENOENT { return }
            throw CommandsError("conversation_corrupt")
        }
        guard (info.st_mode & S_IFMT) == S_IFDIR else { throw CommandsError("conversation_corrupt") }
    }
    private static func date(_ raw: Any?) -> Date? {
        guard let text = raw as? String else { return nil }
        let formatter = ISO8601DateFormatter(); formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.date(from: text) ?? ISO8601DateFormatter().date(from: text)
    }
    private static func timestamp(_ date: Date) -> String { ISO8601DateFormatter().string(from: date) }

    private func acquire(_ id: String) async throws {
        guard !closing else { throw CommandsError("conversation_read_only") }
        guard NativeFileIO.validID(id) else { throw CommandsError("invalid_conversation_id") }
        try ensureWriter()
        while locked.contains(id) { try Task.checkCancellation(); try await Task.sleep(for: .milliseconds(5)); guard !closing else { throw CommandsError("conversation_read_only") } }
        try ensureWriter(); locked.insert(id)
    }
    private func ensureWriter() throws {
        if writerFD < 0 {
            try NativeFileIO.privateDirectory(root)
            writerFD = open(root.appendingPathComponent(".native-writer.lock").path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard writerFD >= 0 else { throw CommandsError("conversation_locked") }
            if flock(writerFD, LOCK_EX | LOCK_NB) != 0 { Darwin.close(writerFD); writerFD = -1; throw CommandsError("conversation_locked") }
        }
        var actual = stat(), expected = stat()
        guard fstat(writerFD, &actual) == 0, lstat(root.appendingPathComponent(".native-writer.lock").path, &expected) == 0,
              actual.st_dev == expected.st_dev, actual.st_ino == expected.st_ino else { throw CommandsError("writer_lock_lost") }
    }
    private func directory(_ id: String) -> URL { root.appendingPathComponent(id) }
    private func read(_ id: String) throws -> [String: Any] {
        try ensureWriter()
        try validateDirectory(id)
        let record = try NativeFileIO.readObject(directory(id).appendingPathComponent("record.json"), maxBytes: maximumRecordBytes)
        guard record["version"] as? Int == 1, record["conversation_id"] as? String == id,
              let cwd = record["cwd"] as? String, cwd.hasPrefix("/"), let requester = record["requester_uid"] as? String, !requester.isEmpty,
              let device = record["device_id"] as? String, !device.isEmpty,
              ["active", "archived", "deleted"].contains(record["status"] as? String ?? ""),
              Self.date(record["created_at"]) != nil, Self.date(record["last_used_at"]) != nil,
              let turns = record["prompt_turns"] as? [String: [String: Any]], record["pending_audits"] is [String: [String: Any]] else { throw CommandsError("conversation_corrupt") }
        for turn in turns.values {
            guard ["prepared", "executing", "committed", "provider_succeeded", "failed"].contains(turn["state"] as? String ?? ""),
                  let fingerprint = turn["fingerprint"] as? String, fingerprint.range(of: "^[0-9a-fA-F]{64}$", options: .regularExpression) != nil else { throw CommandsError("conversation_corrupt") }
        }
        return record
    }
    private func write(_ record: [String: Any], id: String) throws {
        try ensureWriter()
        guard try NativeJSON.data(withJSONObject: record).count <= maximumRecordBytes else { throw CommandsError("Runtime record exceeds the storage limit.") }
        try NativeFileIO.writeObject(record, to: directory(id).appendingPathComponent("record.json"))
    }
    private func snapshot(_ record: [String: Any]) -> NativeConversation {
        NativeConversation(id: record["conversation_id"] as! String, cwd: record["cwd"] as! String,
            requesterID: record["requester_uid"] as! String, deviceID: record["device_id"] as? String ?? "", provider: record["provider_id"] as? String ?? "",
            model: record["model"] as? String ?? "", providerSessionID: record["provider_session_id"] as? String, contextSummary: record["pending_context_summary"] as? String)
    }
    private func result(_ outcome: [String: Any]) throws -> NativeRunResult {
        guard let text = outcome["result"] as? String else { throw CommandsError("conversation_corrupt") }
        var truncation: NativeOutputTruncation?
        if let fields = outcome["output_truncation"] as? [String: Any] {
            guard let originalBytes = fields["original_utf8_bytes"] as? Int, let originalHash = fields["original_sha256"] as? String,
                  let retainedBytes = fields["retained_utf8_bytes"] as? Int else { throw CommandsError("conversation_corrupt") }
            truncation = NativeOutputTruncation(originalUTF8Bytes: originalBytes, originalSHA256: originalHash, retainedUTF8Bytes: retainedBytes)
        }
        return NativeRunResult(text: text, sessionID: outcome["session_id"] as? String, model: outcome["model"] as? String ?? "", usage: outcome["usage"] as? [String: Int] ?? [:], turns: outcome["turns"] as? Int ?? 1, costUSD: outcome["cost_usd"] as? Double, outputTruncation: truncation)
    }
    private func transcript(_ id: String) throws -> [[String: Any]] {
        let url = directory(id).appendingPathComponent("transcript.jsonl")
        if !FileManager.default.fileExists(atPath: url.path) { return [] }
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC); guard fd >= 0 else { throw CommandsError("conversation_corrupt") }; defer { Darwin.close(fd) }
        // A permitted 8 MiB result may use up to six JSON bytes per UTF-8 byte.
        let bytes = try NativeFileIO.read(fd: fd, maxBytes: Self.maximumOutcomeBytes)
        guard bytes.isEmpty || bytes.last == 10 else { throw CommandsError("conversation_corrupt") }
        var entries: [[String: Any]] = [], previous = 0
        for line in bytes.split(separator: 10) {
            guard let item = try NativeJSON.parse( Data(line)) as? [String: Any], let seq = item["seq"] as? Int, seq > previous else { throw CommandsError("conversation_corrupt") }
            previous = seq; entries.append(item)
        }
        return entries
    }
    private func reconcileTranscript(_ record: inout [String: Any], id: String) throws {
        guard var entry = record["pending_transcript"] as? [String: Any], let seq = entry["seq"] as? Int else { return }
        if let reference = entry["outcome_ref"] as? String,
           let messageID = entry["message_id"] as? String {
            let outcome = try referencedOutcome(record: record, id: id, messageID: messageID, reference: reference)
            entry.removeValue(forKey: "outcome_ref"); entry["text"] = outcome["result"]; entry["usage"] = outcome["usage"]
        }
        var entries = try transcript(id)
        if let existing = entries.first(where: { $0["seq"] as? Int == seq }) {
            guard NSDictionary(dictionary: existing).isEqual(to: entry) else { throw CommandsError("conversation_corrupt") }
        } else {
            guard (entries.last?["seq"] as? Int ?? 0) < seq else { throw CommandsError("conversation_corrupt") }
            entries.append(entry)
            // Encode once per row, then select a retained suffix by byte count.
            // An oversized newest result remains readable without repeatedly
            // re-encoding it for every older row being discarded.
            var rows = try entries.suffix(500).map { item -> Data in
                var row = try NativeJSON.data(withJSONObject: item, options: [.sortedKeys, .withoutEscapingSlashes]); row.append(10); return row
            }
            var start = rows.count - 1, retained = rows.last?.count ?? 0
            while start > 0, retained + rows[start - 1].count <= 2 * 1024 * 1024 { start -= 1; retained += rows[start].count }
            rows = Array(rows.suffix(from: start)); entries = Array(entries.suffix(rows.count))
            var bytes = Data(); bytes.reserveCapacity(retained)
            for row in rows { bytes.append(row) }
            try NativeFileIO.write(bytes, to: directory(id).appendingPathComponent("transcript.jsonl"))
            record["transcript_pruned_through_seq"] = (entries.first?["seq"] as? Int ?? 1) - 1
            record["transcript_prune_version"] = 1
        }
        record.removeValue(forKey: "pending_transcript"); try write(record, id: id)
    }
    private func addAudit(_ record: inout [String: Any], id: String, event: String, payload: [String: Any]) {
        guard audit != nil else { return }
        var pending = record["pending_audits"] as? [String: [String: Any]] ?? [:]
        pending[id] = ["event_id": id, "event": event, "occurred_at": NativeFileIO.timestamp(), "payload": payload, "attempts": 0]
        record["pending_audits"] = pending
    }
    private func referencedOutcome(record: [String: Any], id: String, messageID: String, reference: String) throws -> [String: Any] {
        guard reference == outcomeURL(id, messageID).lastPathComponent,
              let turn = (record["prompt_turns"] as? [String: [String: Any]])?[messageID] else { throw CommandsError("conversation_corrupt") }
        return try readOutcome(turn: turn, id: id, messageID: messageID)
    }
    private func flushAudits(_ record: inout [String: Any], id: String) async throws {
        guard let audit else { return }
        var pending = record["pending_audits"] as? [String: [String: Any]] ?? [:]
        for (eventID, item) in pending {
            var event = item["payload"] as? [String: Any] ?? [:]
            if let reference = event["outcome_ref"] as? String, let messageID = event["message_id"] as? String {
                let outcome = try referencedOutcome(record: record, id: id, messageID: messageID, reference: reference)
                event.removeValue(forKey: "outcome_ref")
                event["model"] = outcome["model"]; event["usage"] = outcome["usage"]
                event["output_truncation"] = outcome["output_truncation"]
                if item["event"] as? String == "provider_end" {
                    event["session_id"] = outcome["session_id"] as? String ?? ""; event["turns"] = outcome["turns"]
                } else { event["result"] = outcome["result"] }
            }
            event["event_id"] = eventID; event["event"] = item["event"]; event["at"] = item["occurred_at"]
            event["conversation_id"] = id; event["device_id"] = record["device_id"]
            event["requester_uid"] = event["attempted_requester_uid"] ?? record["requester_uid"]
            try await audit.append(event)
            pending.removeValue(forKey: eventID); record["pending_audits"] = pending; try write(record, id: id)
        }
    }
}
