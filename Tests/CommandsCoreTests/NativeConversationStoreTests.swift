import Darwin
import XCTest
@testable import CommandsCore

final class NativeConversationStoreTests: XCTestCase {
    private let settings: [String: Any] = ["conversations": ["maxActivePerRequester": 1, "archiveAfterDays": 1, "deleteAfterDays": 1, "purgeTombstoneAfterDays": 1]]
    private func root() throws -> URL {
        let value = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("native-conversation-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: value, withIntermediateDirectories: true); return value
    }
    private func bind(_ store: NativeConversationStore, _ id: String, cwd: String, owner: Bool = false) async throws {
        _ = try await store.bind(id: id, requesterID: "alice", deviceID: "device", cwd: cwd, provider: "claude", model: "opus", isOwner: owner)
    }
    private func change(_ root: URL, _ id: String, fields: [String: Any]) throws {
        let url = root.appendingPathComponent("conversations/\(id)/record.json")
        var record = try NativeFileIO.readObject(url); for (key, value) in fields { record[key] = value }; try NativeFileIO.writeObject(record, to: url)
    }
    private var old: String { ISO8601DateFormatter().string(from: Date().addingTimeInterval(-3 * 86400)) }

    func testPreparedAdmissionCanRecoverBeforeExecutionButClaimedTurnCannotRepeat() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let location = root.appendingPathComponent("conversations"), store = NativeConversationStore(root: location)
        try await bind(store, "first", cwd: root.path)
        let transcript = location.appendingPathComponent("first/transcript.jsonl")
        try FileManager.default.createDirectory(at: transcript, withIntermediateDirectories: false)
        let fingerprint = String(repeating: "a", count: 64)
        do {
            _ = try await store.begin(conversationID: "first", messageID: "recover", fingerprint: fingerprint, prompt: "Never executed", executionDeferred: true)
            XCTFail("Transcript failure must reject admission")
        } catch { }
        let recordURL = location.appendingPathComponent("first/record.json")
        let prepared = try NativeFileIO.readObject(recordURL)
        XCTAssertEqual((prepared["prompt_turns"] as? [String: [String: Any]])?["recover"]?["state"] as? String, "prepared")
        try FileManager.default.removeItem(at: transcript)
        try await store.close()
        let restarted = NativeConversationStore(root: location)
        try await bind(restarted, "first", cwd: root.path)
        guard case .new(let auditID) = try await restarted.begin(conversationID: "first", messageID: "recover", fingerprint: fingerprint, prompt: "Never executed", executionDeferred: true) else { return XCTFail("Unexecuted admission must recover") }
        XCTAssertTrue(auditID.hasPrefix("first:recover:"))
        try await restarted.markExecuting(conversationID: "first", messageID: "recover")
        try await restarted.close()
        let claimed = NativeConversationStore(root: location)
        try await bind(claimed, "first", cwd: root.path)
        guard case .pending = try await claimed.begin(conversationID: "first", messageID: "recover", fingerprint: fingerprint, prompt: "Never executed", executionDeferred: true) else { return XCTFail("Claimed execution remains ambiguous") }
        try await claimed.close()
    }

    func testCrossRequesterDenialIsDurablyAttributedToTheAttemptingRequester() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let auditURL = root.appendingPathComponent("audit.jsonl")
        let store = NativeConversationStore(root: root.appendingPathComponent("conversations"), audit: NativeRuntimeAudit(url: auditURL))
        try await bind(store, "first", cwd: root.path)
        do { _ = try await store.bind(id: "first", requesterID: "bob", deviceID: "device", cwd: root.path, provider: "claude", model: "opus"); XCTFail("Cross-requester access must fail") }
        catch { XCTAssertEqual(error.localizedDescription, "conversation_forbidden") }
        let events = try String(contentsOf: auditURL, encoding: .utf8).split(separator: "\n").map { try NativeJSON.parse(Data($0.utf8)) as! [String: Any] }
        let denial = try XCTUnwrap(events.first { $0["event"] as? String == "conversation.bind.denied" })
        XCTAssertEqual(denial["requester_uid"] as? String, "bob")
        let record = try NativeFileIO.readObject(root.appendingPathComponent("conversations/first/record.json"))
        XCTAssertEqual(record["requester_uid"] as? String, "alice")
        try await store.close()
    }

    func testMaintenancePreservesDamagedItemsWithoutBlockingHealthyConversations() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let location = root.appendingPathComponent("conversations"), auditURL = root.appendingPathComponent("audit.jsonl")
        let store = NativeConversationStore(root: location, audit: NativeRuntimeAudit(url: auditURL))
        try await bind(store, "healthy", cwd: root.path)
        try change(root, "healthy", fields: ["created_at": old, "last_used_at": old])
        try FileManager.default.createDirectory(at: location.appendingPathComponent("orphan"), withIntermediateDirectories: false)
        let damaged = location.appendingPathComponent("damaged/record.json")
        try NativeFileIO.write(Data("{broken".utf8), to: damaged)
        _ = try await store.sweepRetention(settings: settings)
        let state = try await store.metadata(conversationID: "healthy")
        XCTAssertEqual(state["status"] as? String, "archived")
        XCTAssertEqual(try Data(contentsOf: damaged), Data("{broken".utf8))
        XCTAssertTrue(FileManager.default.fileExists(atPath: location.appendingPathComponent("orphan").path))
        XCTAssertTrue(try String(contentsOf: auditURL, encoding: .utf8).contains("conversation.maintenance_failed"))
        let orphanTemp = location.appendingPathComponent("orphan/.commands-write.\(UUID().uuidString).tmp")
        try Data("unpublished".utf8).write(to: orphanTemp)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: orphanTemp.path)
        try await bind(store, "orphan", cwd: root.path)
        XCTAssertFalse(FileManager.default.fileExists(atPath: orphanTemp.path))
        try await bind(store, "unrelated", cwd: root.path)
        try await store.close()
    }

    func testTombstoneMaintenanceIsIdempotentAndRemovesOnlyPrivateKnownTemps() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let store = NativeConversationStore(root: root.appendingPathComponent("conversations"))
        try await bind(store, "first", cwd: root.path)
        try change(root, "first", fields: ["status": "deleted", "deleted_at": NativeFileIO.timestamp(), "native_upload_cleanup_confirmed": false])
        let directory = root.appendingPathComponent("conversations/first")
        let temp = directory.appendingPathComponent(".record.json.\(UUID().uuidString).tmp")
        try Data("interrupted write".utf8).write(to: temp)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: temp.path)
        let unknown = directory.appendingPathComponent("owner-note.tmp")
        try Data("keep".utf8).write(to: unknown)
        _ = try await store.sweepRetention(settings: settings)
        try await store.confirmUploadCleanup(conversationIDs: ["first"])
        let record = directory.appendingPathComponent("record.json"), before = try Data(contentsOf: directory.appendingPathComponent("record.json"))
        let beforeTime = try FileManager.default.attributesOfItem(atPath: record.path)[.modificationDate] as? Date
        _ = try await store.sweepRetention(settings: settings)
        try await store.confirmUploadCleanup(conversationIDs: ["first"])
        XCTAssertEqual(try Data(contentsOf: record), before)
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: record.path)[.modificationDate] as? Date, beforeTime)
        XCTAssertFalse(FileManager.default.fileExists(atPath: temp.path))
        XCTAssertEqual(try Data(contentsOf: unknown), Data("keep".utf8))
        try await store.close()
    }

    func testRuntimeAuditRejectsConflictingEventIDsAndInvalidJSON() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let auditURL = root.appendingPathComponent("audit.jsonl"), audit = NativeRuntimeAudit(url: root.appendingPathComponent("audit.jsonl"))
        try await audit.append(["event_id": "one", "event": "request", "at": "first", "prompt": "original"])
        try await audit.append(["event_id": "one", "event": "request", "at": "retry", "prompt": "original"])
        do { try await audit.append(["event_id": "one", "event": "request", "prompt": "different"]); XCTFail("Conflicting evidence cannot disappear") }
        catch { XCTAssertTrue(error is NativeAuditFailure) }
        do { try await audit.append(["event_id": "bad", "number": -Double.infinity]); XCTFail("Nonfinite values must throw rather than abort") }
        catch { XCTAssertTrue(error is NativeAuditFailure) }
        XCTAssertEqual(try String(contentsOf: auditURL, encoding: .utf8).split(separator: "\n").count, 1)
        let bad = root.appendingPathComponent("bad.json")
        try Data("{\"nested\":[{\"n\":-1e999}]}".utf8).write(to: bad)
        XCTAssertThrowsError(try NativeFileIO.readObject(bad))
    }

    func testActiveBudgetAndArchivedReactivationMatchExistingRules() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let store = NativeConversationStore(root: root.appendingPathComponent("conversations"), settings: settings)
        try await bind(store, "first", cwd: root.path)
        do { try await bind(store, "second", cwd: root.path); XCTFail("active cap") } catch { XCTAssertEqual(error.localizedDescription, "conversation_limit") }
        try await bind(store, "owner", cwd: root.path, owner: true)
        try change(root, "first", fields: ["status": "archived", "archived_at": old])
        do { try await bind(store, "first", cwd: root.path); XCTFail("reactivation counts") } catch { XCTAssertEqual(error.localizedDescription, "conversation_limit") }
        try change(root, "owner", fields: ["status": "archived", "archived_at": old])
        try await bind(store, "first", cwd: root.path)
        let metadata = try await store.metadata(conversationID: "first")
        XCTAssertEqual(metadata["status"] as? String, "active")
    }

    func testRetentionStagesAreAuditedAndPurgeWaitsForUploadAcknowledgement() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let audit = NativeRuntimeAudit(url: root.appendingPathComponent("audit.log"))
        let store = NativeConversationStore(root: root.appendingPathComponent("conversations"), audit: audit, settings: settings)
        try await bind(store, "first", cwd: root.path)
        try change(root, "first", fields: ["created_at": old, "last_used_at": old])
        let first = try await store.sweepRetention(settings: settings); XCTAssertTrue(first.isEmpty)
        let archived = try await store.metadata(conversationID: "first"); XCTAssertEqual(archived["status"] as? String, "archived")
        let samePass = try await store.sweepRetention(settings: settings); XCTAssertTrue(samePass.isEmpty)
        try change(root, "first", fields: ["archived_at": old])
        let deleted = try await store.sweepRetention(settings: settings); XCTAssertEqual(deleted, ["first"])
        do { try await bind(store, "first", cwd: root.path); XCTFail("tombstones cannot rebind") } catch { XCTAssertEqual(error.localizedDescription, "conversation_deleted") }
        try change(root, "first", fields: ["deleted_at": old])
        let pending = try await store.sweepRetention(settings: settings); XCTAssertEqual(pending, ["first"])
        try await store.confirmUploadCleanup(conversationIDs: ["first"])
        let purged = try await store.sweepRetention(settings: settings); XCTAssertTrue(purged.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("conversations/first").path))
        let auditText = try String(contentsOf: root.appendingPathComponent("audit.log"))
        XCTAssertTrue(auditText.contains("conversation.archived")); XCTAssertTrue(auditText.contains("conversation.deleted")); XCTAssertTrue(auditText.contains("conversation.tombstone_purge"))
    }

    func testAmbiguousTurnSurvivesRetentionAndRestartWithoutReexecution() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let location = root.appendingPathComponent("conversations")
        let store = NativeConversationStore(root: location, settings: settings)
        try await bind(store, "first", cwd: root.path)
        let fingerprint = String(repeating: "a", count: 64)
        _ = try await store.begin(conversationID: "first", messageID: "turn", fingerprint: fingerprint, prompt: "side effect")
        try change(root, "first", fields: ["created_at": old, "last_used_at": old])
        let swept = try await store.sweepRetention(settings: settings); XCTAssertTrue(swept.isEmpty)
        let metadata = try await store.metadata(conversationID: "first"); XCTAssertEqual(metadata["status"] as? String, "active")
        try await store.close()
        let restarted = NativeConversationStore(root: location, settings: settings)
        try await bind(restarted, "first", cwd: root.path)
        guard case .pending = try await restarted.begin(conversationID: "first", messageID: "turn", fingerprint: fingerprint, prompt: "side effect") else { return XCTFail("must not reexecute an ambiguous durable turn") }
    }

    func testDeletionWaitsForDurableAuditAndRecoversAfterRestart() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let location = root.appendingPathComponent("conversations"), auditURL = root.appendingPathComponent("audit.log")
        let initial = NativeConversationStore(root: location, audit: NativeRuntimeAudit(url: auditURL))
        try await bind(initial, "first", cwd: root.path)
        _ = try await initial.begin(conversationID: "first", messageID: "turn", fingerprint: String(repeating: "a", count: 64), prompt: "hello")
        try await initial.commit(conversationID: "first", messageID: "turn", result: NativeRunResult(text: "done", sessionID: nil, model: "opus", usage: [:]))
        try await initial.close()
        try change(root, "first", fields: ["created_at": old, "last_used_at": old, "status": "archived", "archived_at": old])
        let blocked = NativeConversationStore(root: location, audit: NativeRuntimeAudit(url: auditURL, maxBytes: 1))
        do { _ = try await blocked.sweepRetention(settings: settings); XCTFail("audit must succeed before content removal") } catch {}
        let transcript = location.appendingPathComponent("first/transcript.jsonl")
        XCTAssertTrue(FileManager.default.fileExists(atPath: transcript.path))
        try await blocked.close()
        let recovered = NativeConversationStore(root: location, audit: NativeRuntimeAudit(url: auditURL))
        let deleted = try await recovered.sweepRetention(settings: settings); XCTAssertEqual(deleted, ["first"])
        XCTAssertFalse(FileManager.default.fileExists(atPath: transcript.path))
        XCTAssertTrue(try String(contentsOf: auditURL).contains("conversation.deleted"))
    }

    func testCorruptedLedgerAndSymlinkConversationFailClosed() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let location = root.appendingPathComponent("conversations"), store = NativeConversationStore(root: location)
        try await bind(store, "first", cwd: root.path)
        try change(root, "first", fields: ["prompt_turns": "corrupted"])
        do { _ = try await store.begin(conversationID: "first", messageID: "turn", fingerprint: String(repeating: "a", count: 64), prompt: "hello"); XCTFail("must not treat a corrupted ledger as empty") } catch {}
        let external = root.appendingPathComponent("external")
        try FileManager.default.createDirectory(at: external, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: location.appendingPathComponent("alias"), withDestinationURL: external)
        do { try await bind(store, "alias", cwd: root.path); XCTFail("symlink conversation") } catch {}
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: external.path).isEmpty)
    }

    func testRebindingRetainsOriginalCwd() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let store = NativeConversationStore(root: root.appendingPathComponent("conversations"), audit: NativeRuntimeAudit(url: root.appendingPathComponent("audit.log")))
        try await bind(store, "first", cwd: root.path)
        let bound = try await store.bind(id: "first", requesterID: "alice", deviceID: "device", cwd: "/private/tmp", provider: "claude", model: "opus")
        XCTAssertEqual(bound.cwd, NativePermissionPolicy.normalizePath(root.path))
        XCTAssertTrue(try String(contentsOf: root.appendingPathComponent("audit.log")).contains("conversation.bind.cwd_ignored"))
    }

    func testQueuedHandoffIncludesEarlierAnswerCommittedAfterAdmissionWithoutLaterTurns() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let location = root.appendingPathComponent("conversations")
        let store = NativeConversationStore(root: location)
        try await bind(store, "first", cwd: root.path)
        let fingerprint = String(repeating: "a", count: 64)
        for message in ["earlier", "current", "future"] {
            _ = try await store.begin(conversationID: "first", messageID: message, fingerprint: fingerprint, prompt: "Prompt \(message)")
        }
        try await store.commit(conversationID: "first", messageID: "earlier", result: .init(text: "Earlier answer", model: "opus"))
        // Even a later turn with a retained outcome cannot enter this handoff.
        try await store.commit(conversationID: "first", messageID: "future", result: .init(text: "Future answer", model: "opus"))
        let history = try await store.handoffHistory(conversationID: "first", messageID: "current")
        XCTAssertEqual(history.compactMap { $0["role"] as? String }, ["user", "assistant"])
        XCTAssertEqual(history.compactMap { $0["text"] as? String }, ["Prompt earlier", "Earlier answer"])
        try await store.close()

        let restarted = NativeConversationStore(root: location)
        try await bind(restarted, "first", cwd: root.path)
        let recovered = try await restarted.handoffHistory(conversationID: "first", messageID: "current")
        XCTAssertEqual(recovered.compactMap { $0["text"] as? String }, ["Prompt earlier", "Earlier answer"])
        try await restarted.close()
    }

    func testQueuedHandoffIncludesEarlierFailureCommittedAfterAdmission() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let store = NativeConversationStore(root: root.appendingPathComponent("conversations"))
        try await bind(store, "first", cwd: root.path)
        let fingerprint = String(repeating: "b", count: 64)
        for message in ["earlier", "current"] {
            _ = try await store.begin(conversationID: "first", messageID: message, fingerprint: fingerprint, prompt: "Prompt \(message)")
        }
        try await store.fail(conversationID: "first", messageID: "earlier", error: "Earlier execution failed")
        let history = try await store.handoffHistory(conversationID: "first", messageID: "current")
        XCTAssertEqual(history.compactMap { $0["role"] as? String }, ["user", "error"])
        XCTAssertEqual(history.compactMap { $0["text"] as? String }, ["Prompt earlier", "Earlier execution failed"])
        try await store.close()
    }

    func testQueuedHandoffKeepsLatePriorAnswerWhenRollingRetentionPrunesCurrentPrompt() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let store = NativeConversationStore(root: root.appendingPathComponent("conversations"))
        try await bind(store, "first", cwd: root.path)
        let fingerprint = String(repeating: "c", count: 64)
        for message in ["earlier", "current"] {
            _ = try await store.begin(conversationID: "first", messageID: message, fingerprint: fingerprint, prompt: "Prompt \(message)")
        }
        for index in 0..<3 {
            _ = try await store.begin(conversationID: "first", messageID: "future-\(index)", fingerprint: fingerprint,
                                      prompt: String(repeating: "x", count: 800_000))
        }
        try await store.commit(conversationID: "first", messageID: "earlier", result: .init(text: "Late earlier answer", model: "opus"))
        let retained = try await store.history(conversationID: "first")
        XCTAssertFalse(retained.contains { $0["message_id"] as? String == "current" })
        XCTAssertTrue(retained.contains { ($0["message_id"] as? String ?? "").hasPrefix("future-") })
        let history = try await store.handoffHistory(conversationID: "first", messageID: "current")
        XCTAssertEqual(history.compactMap { $0["text"] as? String }, ["Late earlier answer"])
        XCTAssertEqual(history.compactMap { $0["role"] as? String }, ["assistant"])
        try await store.close()
    }

    func testFIFOTranscriptFailsPromptlyAndPreservesConversation() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let store = NativeConversationStore(root: root.appendingPathComponent("conversations"))
        try await bind(store, "first", cwd: root.path)
        let record = root.appendingPathComponent("conversations/first/record.json")
        let before = try Data(contentsOf: record)
        let path = root.appendingPathComponent("conversations/first/transcript.jsonl").path
        XCTAssertEqual(mkfifo(path, 0o600), 0)
        let rescue = Task.detached {
            do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
            let fd = open(path, O_WRONLY | O_NONBLOCK | O_CLOEXEC)
            if fd >= 0 { close(fd) }
        }
        defer { rescue.cancel() }
        let start = ContinuousClock.now
        do { _ = try await store.history(conversationID: "first"); XCTFail("A FIFO is not a transcript") } catch { }
        XCTAssertLessThan(start.duration(to: .now), .milliseconds(400))
        XCTAssertEqual(try Data(contentsOf: record), before)
        var info = stat()
        XCTAssertEqual(lstat(path, &info), 0)
        XCTAssertEqual(info.st_mode & S_IFMT, S_IFIFO)
        try await store.close()
    }

    func testOversizedEscapedResultCommitsOnceAndReplaysAfterRestart() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let location = root.appendingPathComponent("conversations"), auditURL = root.appendingPathComponent("audit.log")
        let store = NativeConversationStore(root: location, audit: NativeRuntimeAudit(url: auditURL))
        try await bind(store, "first", cwd: root.path)
        let fingerprint = String(repeating: "e", count: 64)
        _ = try await store.begin(conversationID: "first", messageID: "large", fingerprint: fingerprint, prompt: "one side effect")
        // JSON expands each control byte sixfold. The resulting envelope and
        // transcript must still fit their bounded readers after normalization.
        let original = String(repeating: "\u{01}", count: 8 * 1024 * 1024 + 1) + "😀"
        let result = NativeRunResult(text: original, sessionID: "preserved-session", model: "opus", usage: ["total_tokens": 12], turns: 2, costUSD: 0.5)
        try await store.commit(conversationID: "first", messageID: "large", result: result)
        try await store.commit(conversationID: "first", messageID: "large", result: result)
        let directory = location.appendingPathComponent("first")
        let record = try NativeFileIO.readObject(directory.appendingPathComponent("record.json"))
        let reference = try XCTUnwrap((record["prompt_turns"] as? [String: [String: Any]])?["large"]?["outcome_ref"] as? String)
        let envelopeURL = directory.appendingPathComponent(reference), bytes = try Data(contentsOf: envelopeURL)
        XCTAssertLessThan(bytes.count, 64 * 1024 * 1024)
        let outcome = try XCTUnwrap(try NativeFileIO.readObject(envelopeURL, maxBytes: 64 * 1024 * 1024)["outcome"] as? [String: Any])
        let retained = try XCTUnwrap(outcome["result"] as? String)
        XCTAssertLessThanOrEqual(retained.utf8.count, 8 * 1024 * 1024)
        XCTAssertTrue(retained.hasSuffix("[provider output truncated]"))
        XCTAssertFalse(retained.contains("�"))
        let metadata = try XCTUnwrap(outcome["output_truncation"] as? [String: Any])
        XCTAssertEqual(metadata["original_utf8_bytes"] as? Int, original.utf8.count)
        XCTAssertEqual(metadata["original_sha256"] as? String, AuditStore.digest(Data(original.utf8)))
        XCTAssertEqual(metadata["retained_utf8_bytes"] as? Int, retained.utf8.count)
        let history = try await store.history(conversationID: "first")
        XCTAssertEqual(history.last?["text"] as? String, retained)
        try await store.close()

        let restarted = NativeConversationStore(root: location, audit: NativeRuntimeAudit(url: auditURL))
        try await bind(restarted, "first", cwd: root.path)
        guard case .replay(let replay) = try await restarted.begin(conversationID: "first", messageID: "large", fingerprint: fingerprint, prompt: "one side effect") else { return XCTFail("completed provider execution must replay") }
        XCTAssertEqual(replay.text, retained); XCTAssertEqual(replay.sessionID, "preserved-session")
        XCTAssertEqual(replay.usage, result.usage); XCTAssertEqual(replay.turns, 2); XCTAssertEqual(replay.costUSD, 0.5)
        XCTAssertEqual(replay.outputTruncation?.originalUTF8Bytes, original.utf8.count)
        try await restarted.commit(conversationID: "first", messageID: "large", result: replay)
        let events = try String(contentsOf: auditURL).split(separator: "\n").map {
            try XCTUnwrap(JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any])
        }
        let commits = events.filter { $0["event"] as? String == "conversation.turn_committed" }
        XCTAssertEqual(commits.count, 1); XCTAssertEqual(commits.first?["result"] as? String, retained)
        XCTAssertEqual((commits.first?["output_truncation"] as? [String: Any])?["original_sha256"] as? String, replay.outputTruncation?.originalSHA256)
        XCTAssertEqual(try Data(contentsOf: envelopeURL), bytes)
        try await restarted.close()
    }

    func testPreviouslyCommittedOversizedCompactionFinishesWithoutRewritingOutcome() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let location = root.appendingPathComponent("conversations"), auditURL = root.appendingPathComponent("audit.log")
        let store = NativeConversationStore(root: location, audit: NativeRuntimeAudit(url: auditURL))
        try await bind(store, "first", cwd: root.path)
        let fingerprint = String(repeating: "f", count: 64), original = String(repeating: "Summary 😀\u{01}", count: 30_000)
        XCTAssertGreaterThan(original.utf8.count, 300 * 1024)
        _ = try await store.begin(conversationID: "first", messageID: "compact", fingerprint: fingerprint, prompt: "compact")
        // This is the durable state written by the old host before its summary
        // limit rejected compaction; preserve the original completed outcome.
        try await store.commit(conversationID: "first", messageID: "compact", result: .init(text: original, model: "opus"))
        let directory = location.appendingPathComponent("first")
        let record = try NativeFileIO.readObject(directory.appendingPathComponent("record.json"))
        let reference = try XCTUnwrap((record["prompt_turns"] as? [String: [String: Any]])?["compact"]?["outcome_ref"] as? String)
        let outcomeURL = directory.appendingPathComponent(reference), before = try Data(contentsOf: outcomeURL)
        try await store.close()
        let restarted = NativeConversationStore(root: location, audit: NativeRuntimeAudit(url: auditURL))
        try await bind(restarted, "first", cwd: root.path)
        guard case .replay(let replay) = try await restarted.begin(conversationID: "first", messageID: "compact", fingerprint: fingerprint, prompt: "compact") else { return XCTFail("summary must replay") }
        XCTAssertEqual(replay.text, original)
        try await restarted.compact(conversationID: "first", summary: replay.text, messageID: "compact")
        try await restarted.compact(conversationID: "first", summary: replay.text, messageID: "compact")
        let updated = try NativeFileIO.readObject(directory.appendingPathComponent("record.json"))
        let summary = try XCTUnwrap(updated["pending_context_summary"] as? String)
        XCTAssertLessThanOrEqual(summary.utf8.count, 256 * 1024)
        XCTAssertTrue(summary.hasSuffix("[compaction summary truncated]")); XCTAssertFalse(summary.contains("�"))
        XCTAssertEqual(updated["compactions_count"] as? Int, 1)
        XCTAssertEqual(try Data(contentsOf: outcomeURL), before)
        guard case .new = try await restarted.begin(conversationID: "first", messageID: "next", fingerprint: fingerprint, prompt: "continue") else { return XCTFail("compaction must not block subsequent work") }
        try await restarted.commit(conversationID: "first", messageID: "next", result: .init(text: "Next answer", model: "opus"))
        let events = try String(contentsOf: auditURL).split(separator: "\n").compactMap { (try? JSONSerialization.jsonObject(with: Data($0.utf8))) as? [String: Any] }
        let compact = events.filter { $0["event"] as? String == "conversation.compact" }
        XCTAssertEqual(compact.count, 1)
        XCTAssertEqual((compact.first?["output_truncation"] as? [String: Any])?["original_utf8_bytes"] as? Int, original.utf8.count)
        try await restarted.close()
    }

    func testLargeCompletedResultsSurviveCapacityPressureWithoutRepeatingRetiredMessages() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let location = root.appendingPathComponent("conversations"), auditURL = root.appendingPathComponent("audit.log")
        let store = NativeConversationStore(root: location, audit: NativeRuntimeAudit(url: auditURL))
        try await bind(store, "first", cwd: root.path)
        let fingerprint = String(repeating: "a", count: 64)
        _ = try await store.begin(conversationID: "first", messageID: "ambiguous", fingerprint: fingerprint, prompt: "unknown side effect")
        let output = String(repeating: "x", count: 8 * 1024 * 1024)
        for number in 1...6 {
            let message = "large-\(number)"
            guard case .new = try await store.begin(conversationID: "first", messageID: message, fingerprint: fingerprint, prompt: "request") else { return XCTFail("expected admission") }
            try await store.commit(conversationID: "first", messageID: message, result: .init(text: output, model: "opus"))
        }
        let recordURL = location.appendingPathComponent("first/record.json")
        XCTAssertLessThan(try Data(contentsOf: recordURL).count, 64 * 1024)
        try await store.close()
        let restarted = NativeConversationStore(root: location, audit: NativeRuntimeAudit(url: auditURL))
        try await bind(restarted, "first", cwd: root.path)
        guard case .replay(let result) = try await restarted.begin(conversationID: "first", messageID: "large-6", fingerprint: fingerprint, prompt: "request") else { return XCTFail("completed result must replay after restart") }
        XCTAssertEqual(result.text, output)
        guard case .replayError(let error) = try await restarted.begin(conversationID: "first", messageID: "large-1", fingerprint: fingerprint, prompt: "request") else { return XCTFail("retired output must never admit the same message again") }
        XCTAssertEqual(error, "conversation_outcome_expired")
        guard case .pending = try await restarted.begin(conversationID: "first", messageID: "ambiguous", fingerprint: fingerprint, prompt: "unknown side effect") else { return XCTFail("ambiguous admission must remain") }
        let auditLines = try String(contentsOf: auditURL).split(separator: "\n")
        XCTAssertEqual(auditLines.filter { $0.contains("conversation.turn_committed") }.count, 6)
        try await restarted.close()
    }

    func testMetadataCapacityRejectsBeforeAdmittingNewWork() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let store = NativeConversationStore(root: root.appendingPathComponent("conversations"), maxRecordBytes: 2 * 1024 * 1024)
        try await bind(store, "first", cwd: root.path)
        try change(root, "first", fields: ["future_metadata": String(repeating: "m", count: 1200 * 1024)])
        let url = root.appendingPathComponent("conversations/first/record.json"), before = try Data(contentsOf: root.appendingPathComponent("conversations/first/record.json"))
        do {
            _ = try await store.begin(conversationID: "first", messageID: "not-admitted", fingerprint: String(repeating: "b", count: 64), prompt: "must not execute")
            XCTFail("capacity must be reserved before provider admission")
        } catch { XCTAssertEqual(error.localizedDescription, "conversation_storage_full") }
        XCTAssertEqual(try Data(contentsOf: url), before)
        try await store.close()
    }

    func testPublishedOutcomeRecoversInterruptedRecordCommitAndStatelessIntent() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let location = root.appendingPathComponent("conversations"), auditURL = root.appendingPathComponent("audit.log")
        let store = NativeConversationStore(root: location, audit: NativeRuntimeAudit(url: auditURL))
        try await bind(store, "first", cwd: root.path)
        try change(root, "first", fields: ["provider_session_id": "old-session", "pending_context_summary": "old summary"])
        let fingerprint = String(repeating: "c", count: 64), message = "interrupted"
        _ = try await store.begin(conversationID: "first", messageID: message, fingerprint: fingerprint, prompt: "request")
        // Simulate the precise crash boundary: outcome fsynced, record still executing.
        let outcome: [String: Any] = ["result": "durable answer", "model": "opus", "usage": [:], "turns": 1, "session_id": NSNull()]
        let outcomeURL = location.appendingPathComponent("first/outcome-" + AuditStore.digest(Data(message.utf8)) + ".json")
        try NativeFileIO.writeObject(["version": 1, "conversation_id": "first", "message_id": message,
            "fingerprint": fingerprint, "outcome": outcome, "clear_provider_session": true], to: outcomeURL)
        try await store.close()
        let restarted = NativeConversationStore(root: location, audit: NativeRuntimeAudit(url: auditURL))
        let conversation = try await restarted.bind(id: "first", requesterID: "alice", deviceID: "device", cwd: root.path, provider: "claude", model: "opus")
        XCTAssertNil(conversation.providerSessionID); XCTAssertNil(conversation.contextSummary)
        for _ in 0..<2 {
            guard case .replay(let result) = try await restarted.begin(conversationID: "first", messageID: message, fingerprint: fingerprint, prompt: "request") else { return XCTFail("published output must recover") }
            XCTAssertEqual(result.text, "durable answer")
        }
        let history = try await restarted.history(conversationID: "first")
        XCTAssertEqual(history.filter { $0["role"] as? String == "assistant" }.count, 1)
        XCTAssertEqual(try String(contentsOf: auditURL).split(separator: "\n").filter { $0.contains("conversation.turn_committed") }.count, 1)
        try await restarted.close()
    }

    func testLegacyInlineOutcomeStillReplaysAndEscapedResultRemainsReadable() async throws {
        let root = try root(); defer { try? FileManager.default.removeItem(at: root) }
        let store = NativeConversationStore(root: root.appendingPathComponent("conversations"))
        try await bind(store, "first", cwd: root.path)
        let fingerprint = String(repeating: "d", count: 64)
        _ = try await store.begin(conversationID: "first", messageID: "legacy", fingerprint: fingerprint, prompt: "old request")
        let url = root.appendingPathComponent("conversations/first/record.json")
        var record = try NativeFileIO.readObject(url), turns = record["prompt_turns"] as! [String: [String: Any]]
        turns["legacy"]?["state"] = "committed"
        turns["legacy"]?["outcome"] = ["result": "old answer", "model": "opus", "usage": [:], "turns": 1]
        record["prompt_turns"] = turns; try NativeFileIO.writeObject(record, to: url)
        guard case .replay(let old) = try await store.begin(conversationID: "first", messageID: "legacy", fingerprint: fingerprint, prompt: "old request") else { return XCTFail("v1 inline outcomes must remain readable") }
        XCTAssertEqual(old.text, "old answer")
        let escaped = String(repeating: "\u{01}", count: 3 * 1024 * 1024)
        _ = try await store.begin(conversationID: "first", messageID: "escaped", fingerprint: fingerprint, prompt: "new request")
        try await store.commit(conversationID: "first", messageID: "escaped", result: .init(text: escaped, sessionID: "new-session", model: "opus"), clearProviderSession: true)
        let history = try await store.history(conversationID: "first")
        XCTAssertEqual(history.last?["text"] as? String, escaped)
        let rebound = try await store.bind(id: "first", requesterID: "alice", deviceID: "device", cwd: root.path, provider: "claude", model: "opus")
        XCTAssertNil(rebound.providerSessionID)
        try await store.close()
    }
}
