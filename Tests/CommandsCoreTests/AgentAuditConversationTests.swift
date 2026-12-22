import XCTest
@testable import CommandsCore

final class AgentAuditConversationTests: XCTestCase {
    func testNativeConversationKeepsCompleteMessagesAndTurnFailuresWithoutChangingJournal() async throws {
        let rows: [[String: Any]] = [
            ["event": "runtime.connected"],
            ["event": "session.message.received", "conversation_id": "conversation", "session_id": "transport", "prompt": "Read the report"],
            ["event": "provider_start"],
            ["event": "provider_text_delta", "delta": "Partial reply"],
            ["event": "tool_activity_observed", "detail": "Read tool"],
            ["event": "tool_decision", "allowed": true],
            ["event": "conversation.turn_committed", "conversation_id": "conversation", "result": "Complete reply\n\nWith details."],
            ["event": "provider_end", "model": "fixture"],
            ["event": "conversation.turn_failed", "error": "provider_timeout"],
            ["event": "session.message.failed", "error": "inbound_turn_cancelled"],
            ["event": "conversation.archived"],
            ["event": "conversation.upload.complete"],
            ["event": "provider_error", "error": "Internal retry"],
            ["event": "unrecognized_future_event"]
        ]
        let snapshot = try await read(rows)
        let projected = AgentAuditConversation.records(from: snapshot.records)
        XCTAssertEqual(projected.map(\.kind), ["session.message.failed", "conversation.turn_failed", "conversation.turn_committed", "session.message.received"])
        XCTAssertEqual(projected.map(\.title), ["Request cancelled", "Request failed", "Assistant", "User message"])
        XCTAssertEqual(projected[2].conversationText, "Complete reply\n\nWith details.")
        XCTAssertEqual(projected[2].rawJSON, snapshot.records.first { $0.kind == "conversation.turn_committed" }?.rawJSON)
    }

    func testApplicationShowsLatestPromptAndOneWhitespacePreservingReplyPerSourceAndRequest() async throws {
        let history = #"[{"role":"system","content":"System instruction"},{"role":"user","content":"Earlier question"},{"role":"assistant","content":"Earlier answer"},{"role":"user","content":"Latest question"}]"#
        let rows: [[String: Any]] = [
            ["kind": "request.started", "requestID": "r1", "metadata": ["messages": history]],
            ["kind": "response.received", "requestID": "r1", "metadata": ["content": "Hello"]],
            ["kind": "response.received", "requestID": "r2", "metadata": ["content": "Separate"]],
            ["kind": "response.received", "requestID": "r1", "metadata": ["content": " \n"]],
            ["kind": "response.received", "requestID": "r1", "metadata": ["content": "world"]],
            ["kind": "request.completed", "requestID": "r1"]
        ]
        let first = try await read(rows, format: .application)
        let second = try await read([["kind": "response.received", "requestID": "r1", "metadata": ["content": "Other source"]]], id: "other", format: .application)
        let projected = AgentAuditConversation.records(from: second.records + first.records)
        XCTAssertEqual(projected.count, 4)
        XCTAssertEqual(projected.map(\.conversationText), ["Other source", "Separate", "Hello \nworld", "Latest question"])
        let response = try XCTUnwrap(projected.first { $0.conversationText == "Hello \nworld" })
        let recentOnly = first.records.filter { $0.fields.contains { $0.name == "metadata.content" && $0.value == "world" } }
        XCTAssertEqual(response.id, AgentAuditConversation.records(from: recentOnly).first?.id, "Loading earlier chunks keeps the same reply selected")
        let rawChunks = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(response.rawJSON.utf8)) as? [[String: Any]])
        XCTAssertEqual(rawChunks.count, 3)
        XCTAssertEqual((rawChunks[1]["metadata"] as? [String: String])?["content"], " \n")
    }

    func testRepliesWithoutUnambiguousRequestIdentityAreNeverCombined() async throws {
        let snapshot = try await read([
            ["kind": "response.received", "metadata": ["content": "First"]],
            ["kind": "response.received", "metadata": ["content": "Second"]],
            ["kind": "response.received", "requestID": "one", "metadata": ["request_id": "two", "content": "Conflicting"]]
        ], format: .application)
        let projected = AgentAuditConversation.records(from: snapshot.records)
        XCTAssertEqual(projected.map(\.conversationText), ["Conflicting", "Second", "First"])
    }

    func testLegacyRepliesAndAppFailuresRemainVisibleWithoutCompletionBookkeeping() async throws {
        let snapshot = try await read([
            ["event": "session.result", "result": "Legacy reply"],
            ["kind": "request.failed", "detail": "Connection lost"],
            ["kind": "request.cancelled", "detail": "Cancelled"],
            ["kind": "request.completed", "detail": "Completed"]
        ])
        let projected = AgentAuditConversation.records(from: snapshot.records)
        XCTAssertEqual(projected.map(\.conversationText), ["Cancelled", "Connection lost", "Legacy reply"])
        XCTAssertEqual(projected.map(\.category), [.errors, .errors, .requests])
    }

    func testClockRollbackDoesNotReverseResponseChunks() async throws {
        let snapshot = try await read([
            ["kind": "response.received", "requestID": "request", "timestamp": "2026-12-08T10:00:02Z", "metadata": ["content": "Hello "]],
            ["kind": "response.received", "requestID": "request", "timestamp": "2026-12-08T10:00:01Z", "metadata": ["content": "world"]]
        ], format: .application)
        XCTAssertEqual(AgentAuditConversation.records(from: snapshot.records).map(\.conversationText), ["Hello world"])
    }

    func testConflictingRecordedActorsOrConversationsNeverMergeReplies() async throws {
        for field in ["requester_uid", "requester_email", "conversation_id", "session_id"] {
            let snapshot = try await read([
                ["kind": "response.received", "requestID": "request", field: "one", "metadata": ["content": "First"]],
                ["kind": "response.received", "requestID": "request", field: "two", "metadata": ["content": "Second"]]
            ], format: .application)
            XCTAssertEqual(AgentAuditConversation.records(from: snapshot.records).map(\.conversationText), ["Second", "First"], field)
        }
        let unlinked = try await read([
            ["kind": "response.received", "requestID": "request", "requester_uid": "alice", "metadata": ["content": "First"]],
            ["kind": "response.received", "requestID": "request", "requester_email": "bob@example.test", "metadata": ["content": "Second"]]
        ], format: .application)
        XCTAssertEqual(AgentAuditConversation.records(from: unlinked.records).map(\.conversationText), ["Second", "First"])
        for field in ["requester_uid", "conversation_id", "session_id"] {
            let conflictingEnvelope = try await read([
                ["kind": "response.received", "requestID": "request", field: "one", "metadata": ["content": "First"]],
                ["kind": "response.received", "requestID": "request", field: "two", "metadata": [field: "three", "content": "Second"]]
            ], format: .application)
            XCTAssertEqual(AgentAuditConversation.records(from: conflictingEnvelope.records).map(\.conversationText), ["Second", "First"], field)
        }
    }

    private func read(_ rows: [[String: Any]], id: String = "runtime", format: AgentAuditSource.Format = .runtime) async throws -> AgentAuditSnapshot {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("audit-conversation-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("audit.jsonl")
        var bytes = Data()
        for row in rows {
            var row = row
            row["agentID"] = "agent"
            // Equal timestamps exercise numeric file order rather than lexical IDs.
            if row["timestamp"] == nil { row["timestamp"] = "2026-12-08T10:00:00Z" }
            bytes.append(try JSONSerialization.data(withJSONObject: row, options: [.sortedKeys]))
            bytes.append(10)
        }
        try bytes.write(to: url)
        let snapshot = try await AgentAuditReader().read(sources: [.init(id: id, title: id, url: url, format: format)], agentID: "agent")
        _ = AgentAuditConversation.records(from: snapshot.records)
        XCTAssertEqual(try Data(contentsOf: url), bytes, "Conversation presentation must not rewrite the audit file")
        return snapshot
    }
}
