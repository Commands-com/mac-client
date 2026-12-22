#if !SWIFT_PACKAGE
import XCTest
@testable import CommandsCore

@MainActor
final class AgentAuditViewModelTests: XCTestCase {
    func testLargeLogFilteringCoalescesTypingAndOnlyPublishesLatestQuery() async {
        let rows = (0..<1400).map { index in
            event("event-\(index)", session: "session-\(index % 4)", person: "person-\(index % 3)",
                  summary: index == 17 ? "latest needle" : "older activity")
        }
        let model = makeModel(rows)
        model.query = "older"; model.query = "missing"; model.query = "latest needle"
        await model.waitForPendingFiltering()
        XCTAssertEqual(model.filteredRecords.map(\.id), ["event-17"])
        XCTAssertEqual(model.conversationFacets.count, 1)
        XCTAssertEqual(model.peopleFacets.count, 1)
        model.clearFilters()
        await model.waitForPendingFiltering()
        XCTAssertEqual(model.matchingCount, 1400)
        XCTAssertEqual(model.visibleRecords.count, 500)
    }

    func testSearchCombinesMessageAndPersonTermsAndIgnoresAccents() {
        let model = makeModel([
            event("one", person: "ava", name: "Áva Martin", summary: "Read revenue report", raw: #"{"path":"/workspace/revenue.csv"}"#),
            event("two", person: "noah", name: "Noah", summary: "Read report")
        ])
        model.query = "ava REVENUE"
        XCTAssertEqual(model.filteredRecords.map(\.id), ["one"])
        XCTAssertEqual(model.peopleFacets.map(\.id), ["ava"])
        model.query = "does not exist"
        XCTAssertTrue(model.filteredRecords.isEmpty)
        XCTAssertNil(model.selectedRecord)
    }

    func testPersonConversationSearchAndDateFiltersIntersectAndCanBeCleared() {
        let model = makeModel([
            event("one", session: "s1", conversation: "c1", person: "ava", summary: "Weekly review"),
            event("two", date: Date().addingTimeInterval(-40 * 86_400), conversation: "c1", person: "ava", summary: "Weekly review"),
            event("three", conversation: "c2", person: "ava", summary: "Weekly review"),
            event("four", conversation: "c1", person: "noah", summary: "Weekly review"),
            event("internal", kind: "tool_decision", conversation: "c1", person: "ava", category: .access)
        ])
        model.selectConversation("native:conversation:c1"); model.selectPerson("ava")
        model.query = "weekly"; model.timeRange = .week
        XCTAssertEqual(model.filteredRecords.map(\.id), ["one"])
        XCTAssertTrue(model.hasActiveFilters)
        model.clearFilters()
        XCTAssertEqual(model.matchingCount, 4)
        XCTAssertFalse(model.hasActiveFilters)
        XCTAssertNil(model.selectedConversationID)
        XCTAssertNil(model.selectedPersonID)
        XCTAssertEqual(model.query, "")
        XCTAssertEqual(model.timeRange, .all)
        XCTAssertFalse(model.records.contains { $0.id == "internal" })
    }

    func testConversationProjectionPrecedesCountsFacetsAndSearch() {
        let model = makeModel([
            event("prompt", conversation: "c1", person: "ava", summary: "Review the proposal"),
            event("reply", kind: "conversation.turn_committed", conversation: "c1", person: "ava", summary: "The proposal is ready"),
            event("failed", kind: "conversation.turn_failed", conversation: "c1", person: "ava", category: .errors, summary: "Provider unavailable"),
            event("cancelled", kind: "request.cancelled", conversation: "c1", person: "ava", category: .lifecycle, summary: "Cancelled by user"),
            event("tool", kind: "tool_activity_observed", conversation: "internal-only", person: "internal-actor", category: .tools, summary: "internal needle"),
            event("access", kind: "tool_decision", conversation: "internal-only", person: "internal-actor", category: .access),
            event("connection", kind: "runtime.connected", category: .lifecycle),
            event("unknown", kind: "new.telemetry.event", category: .other)
        ])
        XCTAssertEqual(Set(model.records.map(\.id)), ["prompt", "reply", "failed", "cancelled"])
        XCTAssertEqual(model.totalCount, 4)
        XCTAssertEqual(model.matchingCount, 4)
        XCTAssertEqual(model.conversationCount, 1)
        XCTAssertEqual(model.peopleCount, 1)
        XCTAssertEqual(model.conversationFacets.map(\.count), [4])
        XCTAssertEqual(model.peopleFacets.map(\.id), ["ava"])
        model.query = "internal needle"
        XCTAssertTrue(model.filteredRecords.isEmpty)
        XCTAssertTrue(model.conversationFacets.isEmpty)
        XCTAssertTrue(model.peopleFacets.isEmpty)
        model.clearFilters()
        XCTAssertEqual(model.matchingCount, 4)
    }

    func testFullConversationTextIsSearchableBeyondTheRowPreviewAndRawJSONIsRetained() {
        let fullText = String(repeating: "Detailed explanation. ", count: 30) + "Final searchable phrase"
        let model = makeModel([event("reply", kind: "conversation.turn_committed", summary: "Short preview",
            fields: [.init(name: "result", value: fullText)], raw: #"{"event":"conversation.turn_committed","fixture":true}"#)])
        model.query = "final searchable phrase"
        XCTAssertEqual(model.selectedRecord?.conversationText, fullText)
        XCTAssertFalse(model.selectedRecord?.summary.contains("Final searchable phrase") ?? true)
        XCTAssertEqual(model.selectedRecord?.rawJSON, #"{"event":"conversation.turn_committed","fixture":true}"#)
    }

    func testSearchExcludesHiddenPriorHistoryAndSupersededProgressButKeepsOriginalJSON() {
        let history = #"[{"role":"user","content":"vermilion"},{"role":"assistant","content":"Earlier answer"},{"role":"user","content":"Unrelated follow-up"}]"#
        let raw = #"{"metadata":{"messages":"vermilion history"}}"#
        let model = makeModel([
            event("original", summary: "vermilion"),
            event("later", kind: "request.started", fields: [.init(name: "metadata.messages", value: history)], raw: raw)
        ])
        model.query = "vermilion"
        XCTAssertEqual(model.filteredRecords.map(\.id), ["original"])
        model.query = "unrelated"
        XCTAssertEqual(model.selectedRecord?.id, "later")
        XCTAssertEqual(model.selectedRecord?.rawJSON, raw)
        let responseModel = makeModel([
            AgentAuditRecord(id: "final", kind: "response.replaced", title: "Assistant", summary: "", requestID: "r",
                sourceID: "app", sourceTitle: "App", sourceOffset: 2, fields: [.init(name: "metadata.content", value: "Final answer")]),
            AgentAuditRecord(id: "progress", kind: "response.received", title: "Assistant", summary: "", requestID: "r",
                sourceID: "app", sourceTitle: "App", sourceOffset: 1, fields: [.init(name: "metadata.content", value: "superseded vermilion progress")])
        ])
        responseModel.query = "vermilion"
        XCTAssertTrue(responseModel.filteredRecords.isEmpty)
        responseModel.query = "final"
        XCTAssertEqual(responseModel.selectedRecord?.conversationText, "Final answer")
    }

    func testParticipantCountUsesIdentityAndEmptyFilterResultsKeepSelectedNames() {
        let model = makeModel([
            event("prompt", date: Date(timeIntervalSince1970: 1), session: "transport", conversation: "c1",
                person: "alice", name: "Alice", summary: "First question"),
            event("reply", kind: "conversation.turn_committed", conversation: "c1", person: "alice", summary: "Reply")
        ])
        XCTAssertEqual(model.peopleCount, 1)
        XCTAssertEqual(model.peopleCountLabel, "1 person")
        XCTAssertEqual(model.conversationFacets.first?.subtitle, "Alice")
        model.selectConversation("native:conversation:c1"); model.selectPerson("alice")
        model.query = "absent term"
        XCTAssertTrue(model.filteredRecords.isEmpty)
        XCTAssertEqual(model.selectedConversationTitle, "First question")
        XCTAssertEqual(model.selectedPersonTitle, "Alice")

        let sameNames = makeModel([
            event("one", conversation: "c", person: "alice", name: "Alex"),
            event("two", conversation: "c", person: "bob", name: "Alex")
        ])
        XCTAssertEqual(sameNames.peopleCount, 2)
        XCTAssertEqual(sameNames.conversationFacets.first?.subtitle, "2 people")
    }

    func testAppTurnsShareConversationAndNewChatGetsSeparateFacet() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("audit-shared-chat-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("audit.jsonl")
        let chat = AuditedChat(audit: AuditStore(fileURL: url), gatewayURL: "https://gateway.example.test") { _, _, _, delta in try await delta("Answer") }
        for (context, question) in [("first", "First question"), ("first", "Follow-up"), ("new", "New chat")] {
            try await chat.send(agent: .init(id: "agent", name: "Agent"), messages: [.init(role: "user", content: question)],
                source: .chat, context: .conversation(id: context)) { _ in }
        }
        let model = AgentAuditViewModel(agentID: "agent", agentName: "Fixture", gatewayLabel: "gateway.example.test", sources: [
            .init(id: "app", title: "App", url: url, format: .application, gatewayURL: URL(string: "https://gateway.example.test")!)
        ])
        await model.refresh()
        XCTAssertEqual(model.conversationCount, 2)
        XCTAssertEqual(model.conversationFacets.map(\.count).sorted(), [2, 4])
        XCTAssertEqual(model.conversationFacets.first { $0.count == 4 }?.title, "First question")
    }

    func testDateOrderingAndMissingDatesDoNotInventActivityTimes() {
        let now = Date(), old = Date().addingTimeInterval(-40 * 86_400)
        let model = makeModel([event("old", date: old), event("new", date: now), event("missing", date: nil)])
        XCTAssertEqual(model.filteredRecords.map(\.id), ["new", "old", "missing"])
        model.newestFirst = false
        XCTAssertEqual(model.filteredRecords.map(\.id), ["old", "new", "missing"])
        model.timeRange = .week
        XCTAssertEqual(model.filteredRecords.map(\.id), ["new"])
        XCTAssertEqual(model.dayGroups.count, 1)
    }

    func testEqualTimestampsRetainNumericFileOrderAcrossRefreshAndDirectionChanges() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("audit-order-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("runtime.jsonl")
        func line(_ index: Int) throws -> Data {
            var data = try JSONSerialization.data(withJSONObject: ["event": "session.message.received", "prompt": "step-\(index)", "timestamp": "2026-11-06T10:00:00Z"], options: [.sortedKeys])
            data.append(10)
            return data
        }
        var bytes = Data()
        for index in 0..<12 { bytes.append(try line(index)) }
        try bytes.write(to: url)
        let model = AgentAuditViewModel(agentID: "agent", agentName: "Fixture", gatewayLabel: "gateway.test",
            sources: [.init(id: "runtime", title: "Runtime", url: url, format: .runtime)])

        await model.refresh()
        XCTAssertEqual(model.filteredRecords.compactMap(\.conversationText), (0..<12).reversed().map { "step-\($0)" })
        model.newestFirst = false
        XCTAssertEqual(model.filteredRecords.compactMap(\.conversationText), (0..<12).map { "step-\($0)" })
        let handle = try FileHandle(forWritingTo: url)
        try handle.seekToEnd(); try handle.write(contentsOf: line(12)); try handle.close()
        await model.refresh()
        XCTAssertEqual(model.filteredRecords.compactMap(\.conversationText), (0...12).map { "step-\($0)" })
        model.newestFirst = true
        XCTAssertEqual(model.filteredRecords.compactMap(\.conversationText), (0...12).reversed().map { "step-\($0)" })
    }

    func testPaginationSearchesBeyondVisibleRowsAndKeepsSelectionWithinResults() {
        let rows = (0..<620).map { index in
            event("event-\(index)", date: Date(timeIntervalSince1970: Double(index)), summary: index == 0 ? "needle" : "Activity")
        }
        let model = makeModel(rows)
        XCTAssertEqual(model.visibleRecords.count, 500)
        XCTAssertTrue(model.canShowMore)
        model.showMore()
        XCTAssertEqual(model.visibleRecords.count, 620)
        model.query = "needle"
        XCTAssertEqual(model.selectedRecord?.id, "event-0")
        XCTAssertEqual(model.visibleRecords.count, 1)
        model.clearFilters()
        XCTAssertEqual(model.visibleRecords.count, 500)
    }

    func testMissingActorIsNotMisrepresentedAsAPersonOrSystemAction() {
        let model = makeModel([event("request", category: .requests), event("runtime", kind: "runtime.connected", category: .lifecycle)])
        XCTAssertEqual(model.peopleCount, 0)
        XCTAssertEqual(Set(model.peopleFacets.map(\.title)), ["Not recorded"])
        model.selectPerson("__unattributed__")
        XCTAssertEqual(model.filteredRecords.map(\.id), ["request"])
    }

    func testPreviewDoesNotReadFilesAndRetainsSourceWarnings() async {
        let model = AgentAuditViewModel(agentID: "agent", agentName: "Fixture", gatewayLabel: "gateway.test", sources: [],
            snapshot: AgentAuditSnapshot(records: [event("one")], warnings: ["Older activity is not loaded"], sourceCount: 2, truncated: true))
        await model.refresh()
        XCTAssertEqual(model.totalCount, 1)
        XCTAssertEqual(model.sourceCount, 2)
        XCTAssertTrue(model.truncated)
        XCTAssertEqual(model.warnings, ["Older activity is not loaded"])
    }

    func testSessionFallbackKeepsIdenticalIDsInSeparateRuntimeLogsSeparate() {
        let model = makeModel([
            AgentAuditRecord(id: "original-event", kind: "session.message.received", title: "Request", summary: "Original request",
                sessionID: "same-id", category: .requests, sourceID: "original", sourceTitle: "Original runtime"),
            AgentAuditRecord(id: "native-event", kind: "session.message.received", title: "Request", summary: "Native request",
                sessionID: "same-id", category: .requests, sourceID: "native", sourceTitle: "Swift runtime")
        ])
        XCTAssertEqual(model.conversationCount, 2)
        XCTAssertEqual(model.conversationFacets.count, 2)
        model.selectConversation("original:session:same-id")
        XCTAssertEqual(model.filteredRecords.map(\.id), ["original-event"])
    }

    func testConversationIDKeepsPromptAndRepliesTogetherAcrossSessionChanges() {
        let model = makeModel([
            event("first", date: Date(timeIntervalSince1970: 1), session: "s1", conversation: "c1", person: "ava", summary: "First question"),
            event("reply", kind: "conversation.turn_committed", conversation: "c1", person: "ava", summary: "Answer"),
            event("followup", session: "s2", conversation: "c1", person: "ava", summary: "Follow-up")
        ])
        XCTAssertEqual(model.conversationCount, 1)
        XCTAssertEqual(model.conversationFacets.map(\.id), ["native:conversation:c1"])
        XCTAssertEqual(model.conversationFacets.first?.title, "First question")
        model.selectConversation("native:conversation:c1")
        XCTAssertEqual(Set(model.filteredRecords.map(\.id)), ["first", "reply", "followup"])
    }

    func testConversationGroupingPreservesSourcesIncludingMissingIdentifiers() {
        let model = makeModel([
            event("original", conversation: "same-id", source: "original"),
            event("native", conversation: "same-id", source: "native"),
            event("original-missing", source: "original"),
            event("native-missing", source: "native")
        ])
        XCTAssertEqual(model.conversationCount, 2)
        XCTAssertEqual(model.conversationFacets.count, 4)
        model.selectConversation("original:conversation:same-id")
        XCTAssertEqual(model.filteredRecords.map(\.id), ["original"])
        model.selectConversation("original:unattributed")
        XCTAssertEqual(model.filteredRecords.map(\.id), ["original-missing"])
        XCTAssertEqual(model.conversationFacets.first { $0.id == "original:unattributed" }?.title, "Conversation not recorded")
    }

    private func makeModel(_ records: [AgentAuditRecord]) -> AgentAuditViewModel {
        AgentAuditViewModel(agentID: "agent", agentName: "Fixture", gatewayLabel: "gateway.test", sources: [],
                           snapshot: AgentAuditSnapshot(records: records, sourceCount: 1))
    }
    private func event(_ id: String, kind: String = "session.message.received", date: Date? = Date(),
                       session: String? = nil, conversation: String? = nil, person: String? = nil,
                       name: String? = nil, category: AgentAuditRecord.Category = .requests,
                       summary: String = "Message", source: String = "native", fields: [AgentAuditField] = [],
                       raw: String = "{}") -> AgentAuditRecord {
        AgentAuditRecord(id: id, date: date, kind: kind, title: "User message", summary: summary,
                         sessionID: session, conversationID: conversation, personID: person, personName: name, category: category,
                         sourceID: source, sourceTitle: source == "native" ? "Swift runtime" : "Original runtime", fields: fields, rawJSON: raw)
    }
}
#endif
