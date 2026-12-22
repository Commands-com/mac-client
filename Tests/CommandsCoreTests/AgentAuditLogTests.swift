import XCTest
@testable import CommandsCore

final class AgentAuditLogTests: XCTestCase {
    private var root: URL!
    private let agentID = "dev_fixture"

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("agent-audit-view-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }
    override func tearDownWithError() throws { try FileManager.default.removeItem(at: root) }

    func testReadsOriginalNativeEnvelopeAndApplicationSchemasWithoutForeignAgents() async throws {
        let runtime = try source("runtime", rows: [
            ["event": "session.message.received", "at": "2026-11-06T10:00:00.123Z", "device_id": agentID,
             "session_id": "session-one", "requester_uid": "alice", "requester_email": "alice@example.invalid",
             "requester_display_name": "Alice", "prompt": "A fixture request"],
            ["event": "provider_start", "at": "2026-11-06T10:00:01Z", "session_id": "session-one"],
            ["timestamp": "2026-11-06T10:00:02Z", "payload": ["event": "tool_activity_observed",
                "sessionId": "session-one", "conversationId": "conversation-one", "activity": ["name": "Read"]]],
            ["event": "runtime.connected", "device_id": "foreign", "at": "2026-11-06T10:00:03Z"]
        ])
        let application = try source("application", format: .application, rows: [
            ["id": "app-one", "kind": "agent.started", "timestamp": "2026-11-06T10:00:04Z",
             "agentID": agentID, "detail": "Fixture started", "metadata": ["permission_profile": "read-only"], "hash": "fixture"],
            ["kind": "agent.started", "agentID": "foreign"],
            ["kind": "account.signed_in", "detail": "Account event without an agent"]
        ])
        let snapshot = try await AgentAuditReader().read(sources: [runtime, application], agentID: agentID)
        XCTAssertEqual(snapshot.sourceCount, 2)
        XCTAssertTrue(snapshot.warnings.isEmpty)
        XCTAssertEqual(snapshot.records.map(\.kind), ["agent.started", "tool_activity_observed", "provider_start", "session.message.received"])
        XCTAssertEqual(snapshot.records.map(\.category), [.lifecycle, .tools, .requests, .requests])
        let tool = try XCTUnwrap(snapshot.records.first { $0.category == .tools })
        XCTAssertEqual(tool.sessionID, "session-one")
        XCTAssertEqual(tool.conversationID, "conversation-one")
        XCTAssertEqual(tool.personID, "alice")
        XCTAssertEqual(tool.personName, "Alice")
        XCTAssertEqual(tool.personEmail, "alice@example.invalid")
        XCTAssertEqual(snapshot.records.last?.title, "Request received")
        XCTAssertEqual(snapshot.records.last?.summary, "A fixture request")
    }

    func testPersonAssociationIsScopedToOneSourceAndSessionNotConversation() async throws {
        let first = try source("first", rows: [
            ["event": "session.message.received", "session_id": "shared-session", "conversation_id": "conversation",
             "requester": ["uid": "alice", "email": "alice@example.invalid", "display_name": "Alice"]],
            ["event": "tool_use", "session_id": "shared-session"],
            ["event": "tool_result", "session_id": "another-session", "conversation_id": "conversation"],
            ["event": "provider_end", "conversation_id": "conversation"]
        ])
        let second = try source("second", rows: [["event": "tool_use", "session_id": "shared-session"]])
        let records = try await AgentAuditReader().read(sources: [first, second], agentID: agentID).records
        XCTAssertEqual(records.first { $0.sourceID == "first" && $0.kind == "tool_use" }?.personID, "alice")
        XCTAssertNil(records.first { $0.sourceID == "second" }?.personID)
        XCTAssertNil(records.first { $0.kind == "tool_result" }?.personID)
        XCTAssertNil(records.first { $0.kind == "provider_end" }?.personID)
    }

    func testConflictingAndUnlinkedIdentitiesAreNeverAssignedToAnonymousRecords() async throws {
        let runtime = try source("identities", rows: [
            ["event": "request", "session_id": "conflict", "requester_uid": "alice"],
            ["event": "request", "session_id": "conflict", "requester_uid": "bob"],
            ["event": "tool_use", "session_id": "conflict"],
            ["event": "request", "session_id": "unlinked", "requester_uid": "alice"],
            ["event": "request", "session_id": "unlinked", "requester_email": "bob@example.invalid"],
            ["event": "tool_use", "session_id": "unlinked"],
            ["event": "request", "session_id": "name-only", "actor": ["name": "Alex"]],
            ["event": "tool_use", "session_id": "name-only"],
            ["event": "request", "session_id": "contradictory-envelope", "requester_uid": "alice",
             "payload": ["requester_uid": "bob"]],
            ["event": "tool_use", "session_id": "contradictory-envelope"]
        ])
        let records = try await AgentAuditReader().read(sources: [runtime], agentID: agentID).records
        for record in records where record.kind == "tool_use" {
            XCTAssertNil(record.personID, record.sessionID ?? "")
            XCTAssertNil(record.personEmail, record.sessionID ?? "")
            XCTAssertNil(record.personName, record.sessionID ?? "")
        }
        XCTAssertEqual(records.filter { $0.sessionID == "conflict" }.compactMap(\.personID).sorted(), ["alice", "bob"])
        XCTAssertNil(records.first { $0.sessionID == "contradictory-envelope" && $0.kind == "request" }?.personID)
    }

    func testMalformedTailMissingAndUnsafeSourcesAreReadOnlyWarnings() async throws {
        let runtime = try source("damaged", rows: [["event": "runtime.connected"], ["custom_field": "Unknown schema"]])
        let handle = try FileHandle(forWritingTo: runtime.url)
        try handle.seekToEnd()
        try handle.write(contentsOf: Data("not-json\n{\"event\":\"unfinished".utf8))
        try handle.close()
        let original = try Data(contentsOf: runtime.url)
        let symlink = root.appendingPathComponent("linked.jsonl")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: runtime.url)
        let missing = root.appendingPathComponent("missing-parent/missing.jsonl")
        let sources = [runtime,
            AgentAuditSource(id: "symlink", title: "Symlink", url: symlink, format: .runtime),
            AgentAuditSource(id: "directory", title: "Directory", url: root, format: .runtime),
            AgentAuditSource(id: "missing", title: "Missing", url: missing, format: .runtime)]
        let snapshot = try await AgentAuditReader().read(sources: sources, agentID: agentID)
        XCTAssertEqual(snapshot.records.count, 2)
        XCTAssertEqual(snapshot.sourceCount, 1)
        XCTAssertTrue(snapshot.warnings.contains { $0.contains("2 malformed") })
        XCTAssertTrue(snapshot.warnings.contains { $0.contains("final line") })
        XCTAssertTrue(snapshot.warnings.contains { $0.contains("Other") })
        XCTAssertTrue(snapshot.warnings.contains { $0.hasPrefix("Symlink:") })
        XCTAssertTrue(snapshot.warnings.contains { $0.hasPrefix("Directory:") })
        XCTAssertFalse(snapshot.warnings.contains { $0.hasPrefix("Missing:") })
        XCTAssertEqual(try Data(contentsOf: runtime.url), original)
        XCTAssertFalse(FileManager.default.fileExists(atPath: missing.deletingLastPathComponent().path))
        XCTAssertEqual(Set(try FileManager.default.contentsOfDirectory(atPath: root.path)), ["damaged.jsonl", "linked.jsonl"])
    }

    func testChronologyAndStableIDsSurviveRefreshAndAppend() async throws {
        let first = try source("a", rows: [
            ["event": "old", "at": "2026-11-06T10:00:00Z"],
            ["event": "no-date"],
            ["event": "same-time-a", "at": "2026-11-06T10:00:02Z"]
        ])
        let second = try source("b", rows: [["event": "same-time-b", "timestamp": "2026-11-06T10:00:02Z"]])
        let reader = AgentAuditReader()
        let initial = try await reader.read(sources: [second, first], agentID: agentID)
        XCTAssertEqual(initial.records.map(\.kind), ["same-time-a", "same-time-b", "old", "no-date"])
        let repeated = try await reader.read(sources: [first, second], agentID: agentID)
        XCTAssertEqual(initial.records.map(\.id), repeated.records.map(\.id))
        let handle = try FileHandle(forWritingTo: first.url)
        try handle.seekToEnd(); try handle.write(contentsOf: line(["event": "new", "at": "2026-11-06T10:00:03Z"])); try handle.close()
        let appended = try await reader.read(sources: [first, second], agentID: agentID)
        XCTAssertEqual(appended.records.first?.kind, "new")
        XCTAssertEqual(appended.records.dropFirst().map(\.id), initial.records.map(\.id))
    }

    func testByteAndRecordLimitsReturnNewestRecordsWithExplicitWarnings() async throws {
        let rows: [[String: Any]] = (0..<12).map { ["event": "entry-\($0)", "timestamp": 1_700_000_000 + $0, "message": String(repeating: "fixture", count: 10)] }
        let runtime = try source("bounded", rows: rows)
        let bytes = try Data(contentsOf: runtime.url)
        let byteLimited = try await AgentAuditReader(maxBytesPerSource: try line(rows[11]).count * 3 + 20)
            .read(sources: [runtime], agentID: agentID)
        XCTAssertTrue(byteLimited.truncated)
        XCTAssertEqual(byteLimited.records.first?.kind, "entry-11")
        XCTAssertLessThanOrEqual(byteLimited.records.count, 3)
        XCTAssertTrue(byteLimited.warnings.contains { $0.contains("bytes") })
        XCTAssertFalse(byteLimited.warnings.contains { $0.contains("malformed") }, "A discarded window boundary is not a damaged record.")

        let other = try source("other", rows: [["event": "newest", "timestamp": 1_700_000_100]])
        let limited = try await AgentAuditReader(maxRecords: 3).read(sources: [runtime, other], agentID: agentID)
        XCTAssertEqual(limited.records.map(\.kind), ["newest", "entry-11", "entry-10"])
        XCTAssertTrue(limited.truncated)
        XCTAssertTrue(limited.warnings.contains { $0.contains("across all sources") })
        XCTAssertEqual(try Data(contentsOf: runtime.url), bytes)
    }

    func testFieldsPreserveScalarValuesArraysAndRawJSON() async throws {
        let runtime = try source("fields", rows: [["event": "tool_use", "allowed": true, "empty": "", "null": NSNull(),
            "requester": ["uid": "fixture-user"], "items": ["one", "two"], "literal.key": "one", "literal": ["key": "two"]]])
        let snapshot = try await AgentAuditReader().read(sources: [runtime], agentID: agentID)
        let record = try XCTUnwrap(snapshot.records.first)
        let fields = Dictionary(uniqueKeysWithValues: record.fields.map { ($0.name, $0.value) })
        XCTAssertEqual(fields["allowed"], "true")
        XCTAssertEqual(fields["empty"], "")
        XCTAssertEqual(fields["null"], "null")
        XCTAssertEqual(fields["requester.uid"], "fixture-user")
        XCTAssertTrue(fields["items"]?.contains("two") == true)
        XCTAssertEqual(fields["literal.key"], "two")
        XCTAssertEqual(fields["[\"literal.key\"]"], "one")
        let raw = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(record.rawJSON.utf8)) as? [String: Any])
        XCTAssertEqual(raw["items"] as? [String], ["one", "two"])
    }

    func testBooleanIdentityAndTimeCannotMasqueradeAsNumericValues() async throws {
        let runtime = try source("boolean-identity", rows: [
            ["event": "invalid_identity", "session_id": "session", "requester_id": true, "timestamp": true, "allowed": true],
            ["event": "numeric_identity", "session_id": "session", "requester_id": 1, "timestamp": 1],
            ["event": "anonymous", "session_id": "session"],
            ["event": "nested_boolean", "session_id": "other-session", "actor": ["id": false], "allowed": false]
        ])
        let records = try await AgentAuditReader().read(sources: [runtime], agentID: agentID).records
        let invalid = try XCTUnwrap(records.first { $0.kind == "invalid_identity" })
        XCTAssertNil(invalid.personID)
        XCTAssertNil(invalid.date)
        XCTAssertEqual(invalid.timestamp, "")
        XCTAssertEqual(invalid.fields.first { $0.name == "allowed" }?.value, "true")
        let numeric = try XCTUnwrap(records.first { $0.kind == "numeric_identity" })
        XCTAssertEqual(numeric.personID, "1")
        XCTAssertEqual(numeric.date, Date(timeIntervalSince1970: 1))
        XCTAssertNil(records.first { $0.kind == "anonymous" }?.personID)
        let nested = try XCTUnwrap(records.first { $0.kind == "nested_boolean" })
        XCTAssertNil(nested.personID)
        XCTAssertEqual(nested.fields.first { $0.name == "allowed" }?.value, "false")
    }

    func testBoundSourceAndApplicationRequireMatchingAgent() async throws {
        let runtime = try source("runtime", rows: [["event": "runtime.connected"]])
        let foreign = AgentAuditSource(id: runtime.id, title: runtime.title, url: runtime.url, format: .runtime, agentID: "foreign")
        let application = try source("application", format: .application, rows: [
            ["kind": "agent.started", "agentID": agentID],
            ["kind": "agent.stopped", "agentID": agentID, "metadata": ["device_id": "foreign"]],
            ["kind": "account.signed_in"]
        ])
        let snapshot = try await AgentAuditReader().read(sources: [foreign, application], agentID: agentID)
        XCTAssertEqual(snapshot.records.map(\.kind), ["agent.started"])
        XCTAssertTrue(snapshot.warnings.contains { $0.contains("different agent") })
    }

    func testApplicationGatewayBindingAndRequestSessionsFailClosedAcrossSources() async throws {
        let selected = "https://gateway.example:8443/base"
        let foreign = "https://gateway.example:9443/base"
        let application = try source("gateway-filter", format: .application, rows: [
            ["kind": "request.started", "agentID": agentID, "requestID": "selected", "metadata": ["gateway": selected + "/"]],
            ["kind": "response.received", "agentID": agentID, "requestID": "selected", "metadata": ["content": "Fixture reply"]],
            ["kind": "request.completed", "agentID": agentID, "requestID": "selected"],
            ["kind": "request.started", "agentID": agentID, "requestID": "foreign", "metadata": ["gateway": foreign]],
            ["kind": "request.completed", "agentID": agentID, "requestID": "foreign"],
            ["kind": "request.started", "agentID": agentID, "requestID": "ambiguous", "metadata": ["gateway": selected]],
            ["kind": "request.started", "agentID": agentID, "requestID": "ambiguous", "metadata": ["gateway": foreign]],
            ["kind": "request.completed", "agentID": agentID, "requestID": "ambiguous"],
            ["kind": "agent.stopped", "agentID": agentID],
            ["kind": "agent.started", "agentID": agentID, "metadata": ["gateway": selected + "/different-path"]]
        ])
        let terminalOnly = try source("another-file", format: .application, rows: [
            ["kind": "request.completed", "agentID": agentID, "requestID": "selected"]
        ])
        let filtered = [application, terminalOnly].map {
            AgentAuditSource(id: $0.id, title: $0.title, url: $0.url, format: .application, gatewayURL: URL(string: selected)!)
        }
        let snapshot = try await AgentAuditReader().read(sources: filtered, agentID: agentID)
        XCTAssertEqual(snapshot.records.count, 4)
        XCTAssertEqual(snapshot.records.filter { $0.sessionID == "request:selected" }.count, 3)
        XCTAssertEqual(snapshot.records.filter { $0.sessionID == "request:ambiguous" }.map(\.kind), ["request.started"])
        XCTAssertFalse(snapshot.records.contains { $0.sourceID == terminalOnly.id })
        XCTAssertTrue(snapshot.warnings.contains { $0.hasPrefix("gateway-filter:") && $0.contains("excluded 2") })
        XCTAssertTrue(snapshot.warnings.contains { $0.hasPrefix("another-file:") && $0.contains("excluded 1") })
    }

    func testLegacySharingOutcomesInheritOnlyAnUnambiguousGateway() async throws {
        let gateway = "https://gateway.example.test"
        let original = try source("sharing", format: .application, rows: [
            ["kind": "share.invite.started", "agentID": agentID, "requestID": "invite", "metadata": ["gateway": gateway]],
            ["kind": "share.invite.completed", "agentID": agentID, "requestID": "invite"],
            ["kind": "share.revoke.started", "agentID": agentID, "requestID": "revoke", "metadata": ["gateway": gateway]],
            ["kind": "share.revoke.failed", "agentID": agentID, "requestID": "revoke"],
            ["kind": "share.invite.started", "agentID": agentID, "requestID": "ambiguous", "metadata": ["gateway": gateway]],
            ["kind": "share.invite.started", "agentID": agentID, "requestID": "ambiguous", "metadata": ["gateway": "https://another.example.test"]],
            ["kind": "share.invite.completed", "agentID": agentID, "requestID": "ambiguous"]
        ])
        let filtered = AgentAuditSource(id: original.id, title: original.title, url: original.url,
            format: .application, gatewayURL: URL(string: gateway)!)
        let snapshot = try await AgentAuditReader().read(sources: [filtered], agentID: agentID)
        XCTAssertEqual(snapshot.records.filter { $0.kind == "share.invite.completed" }.count, 1)
        XCTAssertEqual(snapshot.records.filter { $0.kind == "share.revoke.failed" }.count, 1)
        XCTAssertTrue(snapshot.warnings.contains { $0.contains("excluded 1") })
    }

    func testNonfiniteForeignRecordIsSkippedWithoutSerializerException() async throws {
        let url = root.appendingPathComponent("nonfinite.jsonl")
        let bytes = Data("{\"event\":\"bad\",\"metadata\":{\"n\":-1e999}}\n{\"event\":\"good\"}\n".utf8)
        try bytes.write(to: url)
        let snapshot = try await AgentAuditReader().read(sources: [.init(id: "fixture", title: "Fixture", url: url, format: .runtime)], agentID: agentID)
        XCTAssertEqual(snapshot.records.map(\.kind), ["good"])
        XCTAssertTrue(snapshot.warnings.contains { $0.contains("malformed") })
        XCTAssertEqual(try Data(contentsOf: url), bytes)
    }

    private func source(_ id: String, format: AgentAuditSource.Format = .runtime, rows: [[String: Any]]) throws -> AgentAuditSource {
        let url = root.appendingPathComponent(id + ".jsonl")
        var data = Data()
        for row in rows { data.append(try line(row)) }
        try data.write(to: url)
        return AgentAuditSource(id: id, title: id, url: url, format: format)
    }
    private func line(_ object: [String: Any]) throws -> Data {
        var data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
        data.append(10); return data
    }
}
