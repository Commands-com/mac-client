import Darwin
import XCTest
@testable import CommandsCore

final class AuditStoreTests: XCTestCase {
    private var folder: URL!
    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.appendingPathComponent("audit-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    }
    override func tearDownWithError() throws { try FileManager.default.removeItem(at: folder) }
    private var url: URL { folder.appendingPathComponent("audit.jsonl") }

    func testReplyCapacityIsReservedBeforeRemoteExecution() async throws {
        // A start fits comfortably, but the maximum gateway reply does not.
        let store = AuditStore(fileURL: url, maxBytes: 128 * 1024)
        let called = Flag()
        let chat = AuditedChat(audit: store) { _, _, _, _ in await called.set() }
        do {
            try await chat.send(agent: .init(id: "test", name: "Test"), messages: [.init(role: "user", content: "Hello")],
                                source: .chat, onDelta: { _ in })
            XCTFail("Do not execute when only the request audit would fit")
        } catch { XCTAssertTrue(error.localizedDescription.contains("full")) }
        let executed = await called.value
        XCTAssertFalse(executed)
        let rows = try await store.recent()
        XCTAssertTrue(rows.isEmpty)
    }

    func testIndependentWriterCannotSpendReplyOrTerminalReservation() async throws {
        let limit = 80 * 1024
        let first = AuditStore(fileURL: url, maxBytes: limit)
        let second = AuditStore(fileURL: url, maxBytes: limit)
        let called = Flag()
        let chat = AuditedChat(audit: first, maximumResponseBytes: 20_000) { _, _, _, delta in
            await called.set()
            // No journal lock is held during this callback. An independent actor
            // may append, but cannot consume the reply or terminal allocation.
            try await second.append(.init(kind: "other", source: .system, detail: String(repeating: "x", count: 10_000)))
            do {
                try await second.append(.init(kind: "other", source: .system, detail: String(repeating: "x", count: 30_000)))
                XCTFail("The writer must respect another actor's durable reservation")
            } catch { XCTAssertTrue(error.localizedDescription.contains("full")) }
            try await delta(String(repeating: "r", count: 20_000))
        }
        try await chat.send(agent: .init(id: "test", name: "Test"), messages: [.init(role: "user", content: "Hello")],
                            source: .chat, onDelta: { _ in })
        let executed = await called.value
        XCTAssertTrue(executed)
        let rows = try await second.recent()
        XCTAssertEqual(rows.first?.kind, "request.completed")
        XCTAssertEqual(rows.filter { $0.kind == "response.received" }.count, 1)
        XCTAssertLessThanOrEqual(try Data(contentsOf: url).count, limit)
        // Unspent terminal space becomes available immediately after completion.
        try await second.append(.init(kind: "after", source: .system, detail: String(repeating: "x", count: 30_000)))
    }

    func testMultipleChunksPreserveFailureTerminalAtCapacity() async throws {
        let store = AuditStore(fileURL: url, maxBytes: 50_000)
        let delivered = Counter()
        let chat = AuditedChat(audit: store, maximumResponseBytes: 1000) { _, _, _, delta in
            for _ in 0..<30 { try await delta(String(repeating: "x", count: 1000)) }
        }
        do {
            try await chat.send(agent: .init(id: "test", name: "Test"), messages: [], source: .chat) { _ in
                await delivered.increment()
            }
            XCTFail("Generic completions must stop before spending terminal capacity")
        } catch { XCTAssertTrue(error.localizedDescription.contains("audit capacity")) }
        let rows = try await store.recent()
        let count = await delivered.value
        XCTAssertGreaterThan(count, 1)
        XCTAssertEqual(rows.filter { $0.kind == "response.received" }.count, count)
        XCTAssertEqual(rows.first?.kind, "request.failed")
        XCTAssertLessThanOrEqual(try Data(contentsOf: url).count, 50_000)
    }

    func testReopenedReservationUsesCommittedBytesAndRetainsLiveOwner() async throws {
        let limit = 64_000, id = "fixture-request"
        let first = AuditStore(fileURL: url, maxBytes: limit)
        let start = AuditEvent(kind: "request.started", source: .chat, requestID: id, detail: "start")
        let response = AuditEvent(kind: "response.received", source: .chat, requestID: id, detail: "reply", metadata: ["content": ""])
        let terminal = AuditEvent(kind: "request.completed", source: .chat, requestID: id, detail: "done")
        try await first.beginRequest(start, responseTemplate: response, terminalTemplate: terminal, maximumResponseBytes: 20_000)
        var chunk = response; chunk.metadata["content"] = String(repeating: "x", count: 15_000)
        try await first.append(chunk, reservationID: id)
        let reopened = AuditStore(fileURL: url, maxBytes: limit)
        // A naive second subtraction of the original full budget would reject
        // this; committed chunk bytes have already consumed that reservation.
        try await reopened.append(.init(kind: "other", source: .system, detail: String(repeating: "x", count: 5000)))
        do {
            try await reopened.append(.init(kind: "other", source: .system, detail: String(repeating: "x", count: 10_000)))
            XCTFail("A live owner's remaining reservation survives reopening")
        } catch { XCTAssertTrue(error.localizedDescription.contains("full")) }
        try await reopened.append(terminal, reservationID: id, terminal: true)
        let rows = try await reopened.recent()
        XCTAssertEqual(rows.first?.kind, "request.completed")
    }

    func testDeadReservationOwnerIsReclaimedButLiveChildIsRetained() async throws {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        defer { if child.isRunning { child.terminate(); child.waitUntilExit() } }
        var info = proc_bsdinfo()
        XCTAssertEqual(proc_pidinfo(child.processIdentifier, PROC_PIDTBSDINFO, 0, &info,
                                   Int32(MemoryLayout<proc_bsdinfo>.size)), Int32(MemoryLayout<proc_bsdinfo>.size))
        let reservations = url.appendingPathExtension("reservations.json")
        try NativeFileIO.writeObject(["foreign": ["pid": child.processIdentifier,
            "seconds": info.pbi_start_tvsec, "microseconds": info.pbi_start_tvusec,
            "budget": 45_000, "terminalBytes": 32_000]], to: reservations)
        let store = AuditStore(fileURL: url, maxBytes: 50_000)
        do {
            try await store.append(.init(kind: "other", source: .system, detail: String(repeating: "x", count: 10_000)))
            XCTFail("A live process owns its reservation")
        } catch { XCTAssertTrue(error.localizedDescription.contains("full")) }
        child.terminate(); child.waitUntilExit()
        try await store.append(.init(kind: "other", source: .system, detail: String(repeating: "x", count: 10_000)))
        let rows = try await store.recent()
        XCTAssertEqual(rows.count, 1)
    }

    func testInvalidReservationSidecarFailsClosedWithoutBlockingOnFIFO() async throws {
        let reservations = url.appendingPathExtension("reservations.json")
        XCTAssertEqual(mkfifo(reservations.path, 0o600), 0)
        let store = AuditStore(fileURL: url)
        do {
            try await store.append(.init(kind: "other", source: .system, detail: "test"))
            XCTFail("A special reservation file must fail closed")
        } catch { XCTAssertTrue(error.localizedDescription.contains("reservations")) }
        var info = stat(); XCTAssertEqual(lstat(reservations.path, &info), 0)
        XCTAssertEqual(info.st_mode & S_IFMT, S_IFIFO)
    }

    func testTerminalFlushRetryReleasesReservationWithoutDiscardingEvidence() async throws {
        let flush = FailingJournalFlush(failures: 0)
        let first = AuditStore(fileURL: url, maxBytes: 45_000, syncJournal: { flush.sync($0) })
        let id = "terminal-retry"
        let start = AuditEvent(kind: "request.started", source: .chat, requestID: id, detail: "start")
        let response = AuditEvent(kind: "response.received", source: .chat, requestID: id, detail: "reply")
        let terminal = AuditEvent(kind: "request.completed", source: .chat, requestID: id, detail: "done")
        try await first.beginRequest(start, responseTemplate: response, terminalTemplate: terminal, maximumResponseBytes: 1000)
        flush.failAfter(successfulCalls: 1) // Reservation recovery sync, then terminal append sync.
        do { try await first.append(terminal, reservationID: id, terminal: true); XCTFail("The terminal flush fails") }
        catch { XCTAssertTrue(error.localizedDescription.contains("flush")) }
        XCTAssertTrue(try String(contentsOf: url, encoding: .utf8).contains("request.completed"))
        let reopened = AuditStore(fileURL: url, maxBytes: 45_000, syncJournal: { flush.sync($0) })
        try await reopened.append(terminal, reservationID: id, terminal: true)
        try await reopened.append(.init(kind: "after", source: .system, detail: String(repeating: "x", count: 20_000)))
        let rows = try await reopened.recent()
        XCTAssertEqual(rows.filter { $0.kind == "request.completed" }.count, 1)
    }

    func testIdempotentDurableAppendAndPermissions() async throws {
        let store = AuditStore(fileURL: url)
        let event = AuditEvent(id: "one", kind: "request.started", source: .chat, detail: "First")
        try await store.append(event); try await store.append(event)
        let restored = AuditStore(fileURL: url)
        let rows = try await restored.recent()
        XCTAssertEqual(rows.count, 1); XCTAssertEqual(rows.first?.id, "one")
        XCTAssertEqual(rows.first?.hash.count, 64)
        let mode = try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o600)
    }

    func testDuplicateIDRejectsChangedContentWithoutReplacingEvidence() async throws {
        let store = AuditStore(fileURL: url)
        let event = AuditEvent(id: "fixed-id", kind: "test", source: .system, detail: "Original")
        try await store.append(event)
        let before = try Data(contentsOf: url)
        var changed = event; changed.detail = "Different effect"
        do { try await store.append(changed); XCTFail("Conflicting identity must fail closed") }
        catch { XCTAssertTrue(error.localizedDescription.contains("different content")) }
        XCTAssertEqual(try Data(contentsOf: url), before)
        var same = event; same.hash = "ignored"; same.previousHash = "ignored"
        try await store.append(same)
        XCTAssertEqual(try Data(contentsOf: url), before)
        changed = event; changed.timestamp = "changed timestamp"
        do { try await store.append(changed); XCTFail("Timestamp is part of the app journal event") }
        catch { XCTAssertTrue(error.localizedDescription.contains("different content")) }
    }

    func testConcurrentWritersPreserveOneHashChain() async throws {
        let first = AuditStore(fileURL: url), second = AuditStore(fileURL: url)
        try await withThrowingTaskGroup(of: Void.self) { group in
            for index in 0..<40 {
                group.addTask {
                    try await (index.isMultiple(of: 2) ? first : second).append(
                        AuditEvent(id: "event-\(index)", kind: "test", source: .system, detail: "Event \(index)"))
                }
            }
            try await group.waitForAll()
        }
        let rows = try await AuditStore(fileURL: url).recent()
        XCTAssertEqual(rows.count, 40)
        XCTAssertEqual(Set(rows.map(\.hash)).count, 40)
    }

    func testDuplicateRetryRequiresSuccessfulFlushAfterFailedAppendAndReopen() async throws {
        let flush = FailingJournalFlush(failures: 2)
        let store = AuditStore(fileURL: url, syncJournal: { flush.sync($0) })
        let event = AuditEvent(id: "retry", kind: "test", source: .system, detail: "Durable once")
        do { try await store.append(event); XCTFail("The first flush must fail") }
        catch { XCTAssertTrue(error.localizedDescription.contains("flush")) }
        let written = try Data(contentsOf: url)
        XCTAssertEqual(written.split(separator: 10).count, 1)

        // Reload finds the complete line, but that does not make it durable.
        do { try await store.append(event); XCTFail("A duplicate must retry the failed flush") }
        catch { XCTAssertTrue(error.localizedDescription.contains("flush")) }
        XCTAssertEqual(flush.calls, 2)
        XCTAssertEqual(try Data(contentsOf: url), written)

        let reopened = AuditStore(fileURL: url, syncJournal: { flush.sync($0) })
        try await reopened.append(event)
        XCTAssertEqual(flush.calls, 3)
        XCTAssertEqual(try Data(contentsOf: url), written)
        let events = try await reopened.recent()
        XCTAssertEqual(events.map(\.id), ["retry"])
    }

    func testInterruptedTailIsPreservedAndRecovered() async throws {
        let store = AuditStore(fileURL: url)
        try await store.append(AuditEvent(id: "first", kind: "test", source: .system, detail: "First"))
        let file = try FileHandle(forWritingTo: url)
        try file.seekToEnd(); try file.write(contentsOf: Data("{\"torn\":".utf8)); try file.close()
        try await store.append(AuditEvent(id: "second", kind: "test", source: .system, detail: "Second"))
        let rows = try await store.recent()
        XCTAssertEqual(rows.count, 2)
        let recovered = try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).filter { $0.pathExtension == "fragment" }
        XCTAssertEqual(recovered.count, 1)
        XCTAssertEqual(try String(contentsOf: recovered[0], encoding: .utf8), "{\"torn\":")
    }

    func testTamperingFailsClosed() async throws {
        let store = AuditStore(fileURL: url)
        try await store.append(AuditEvent(kind: "test", source: .system, detail: "original"))
        let modified = try String(contentsOf: url, encoding: .utf8).replacingOccurrences(of: "original", with: "tampered")
        try modified.write(to: url, atomically: false, encoding: .utf8)
        do {
            try await store.append(AuditEvent(kind: "test", source: .system, detail: "Next"))
            XCTFail("Tampered journals must reject new writes")
        } catch { XCTAssertTrue(error.localizedDescription.contains("integrity")) }
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), modified)
    }

    func testAuditFailurePreventsRemoteExecution() async throws {
        let store = AuditStore(fileURL: url, maxBytes: 10)
        let called = Flag()
        let chat = AuditedChat(audit: store) { _, _, _, _ in await called.set() }
        do {
            try await chat.send(agent: SharedAgent(id: "test", name: "Test"),
                messages: [ChatMessage(role: "user", content: "Hello")], source: .ollama, onDelta: { _ in })
            XCTFail("Full audit journal must reject admission")
        } catch { XCTAssertTrue(error.localizedDescription.contains("full")) }
        let wasCalled = await called.value
        XCTAssertFalse(wasCalled)
    }

    func testResponseIsAuditedBeforeDeliveryAndCorrelated() async throws {
        let store = AuditStore(fileURL: url)
        let gateway = "https://gateway.example.test"
        let chat = AuditedChat(audit: store, gatewayURL: gateway) { _, _, _, delta in try await delta("Answer") }
        try await chat.send(agent: SharedAgent(id: "test", name: "Test"),
            messages: [ChatMessage(role: "user", content: "Question")], source: .ollama) { text in
                let rows = try await store.recent()
                XCTAssertEqual(rows.first?.kind, "response.received")
                XCTAssertEqual(rows.first?.metadata["content"], text)
            }
        let rows = try await store.recent()
        XCTAssertEqual(rows.map(\.kind), ["request.completed", "response.received", "request.started"])
        XCTAssertEqual(Set(rows.compactMap(\.requestID)).count, 1)
        XCTAssertTrue(rows.allSatisfy { $0.metadata["gateway"] == gateway })
        let tailBytes = try Data(contentsOf: url).split(separator: 10).suffix(2).reduce(0) { $0 + $1.count + 1 }
        let snapshot = try await AgentAuditReader(maxBytesPerSource: tailBytes).read(sources: [
            .init(id: "app", title: "App", url: url, format: .application, gatewayURL: URL(string: gateway)!)
        ], agentID: "test")
        XCTAssertEqual(Set(snapshot.records.map(\.kind)), ["response.received", "request.completed"])
        XCTAssertFalse(snapshot.warnings.contains { $0.contains("excluded") })
    }

    func testFailedAndCancelledChatEventsRetainGatewayWithoutTheirStart() async throws {
        let store = AuditStore(fileURL: url)
        let gateway = "https://gateway.example.test"
        for cancelled in [false, true] {
            let chat = AuditedChat(audit: store, gatewayURL: gateway) { _, _, _, _ in
                if cancelled { throw CancellationError() }
                throw CommandsError("Fixture failure")
            }
            do {
                try await chat.send(agent: SharedAgent(id: "test", name: "Test"),
                    messages: [.init(role: "user", content: "Fixture")], source: .chat, onDelta: { _ in })
                XCTFail("Fixture must fail")
            } catch { }
            let rows = try await store.recent()
            XCTAssertEqual(rows.first?.kind, cancelled ? "request.cancelled" : "request.failed")
            XCTAssertEqual(rows.first?.metadata["gateway"], gateway)
        }
    }

    func testLongConversationRecordsInitialHistoryOnceAndKeepsScopedConversationAcrossRestart() async throws {
        let reply = String(repeating: "r", count: 100_000)
        let agent = SharedAgent(id: "shared-agent", name: "Shared agent")
        let gateway = "https://gateway.example.test"
        var history = [ChatMessage(role: "system", content: "Initial instruction"),
                       ChatMessage(role: "user", content: "Imported prompt"),
                       ChatMessage(role: "assistant", content: "Imported answer")]
        var store = AuditStore(fileURL: url)
        var chat = AuditedChat(audit: store, gatewayURL: gateway) { _, _, _, delta in try await delta(reply) }
        for turn in 0..<45 {
            if turn == 20 {
                store = AuditStore(fileURL: url)
                chat = AuditedChat(audit: store, gatewayURL: gateway) { _, _, _, delta in try await delta(reply) }
            }
            history.append(.init(role: "user", content: "Turn \(turn)"))
            try await chat.send(agent: agent, messages: history, source: .chat, context: .conversation(id: "chat-one")) { _ in }
            history.append(.init(role: "assistant", content: reply))
        }
        let rows = try await store.recent(limit: 1000)
        let starts = rows.filter { $0.kind == "request.started" }.reversed()
        XCTAssertEqual(starts.count, 45)
        let first = try XCTUnwrap(starts.first)
        XCTAssertEqual(first.metadata["history_mode"], "initial")
        let initial = try JSONDecoder().decode([ChatMessage].self, from: Data(try XCTUnwrap(first.metadata["messages"]).utf8))
        XCTAssertEqual(initial.count, 4)
        XCTAssertEqual(initial.first?.content, "Initial instruction")
        for (index, start) in starts.dropFirst().enumerated() {
            let recorded = try JSONDecoder().decode([ChatMessage].self, from: Data(try XCTUnwrap(start.metadata["messages"]).utf8))
            XCTAssertEqual(recorded, [.init(role: "user", content: "Turn \(index + 1)")])
            XCTAssertEqual(start.metadata["history_mode"], "turn")
            XCTAssertNotNil(start.metadata["history_base_request_id"])
        }
        XCTAssertEqual(Set(rows.compactMap { $0.metadata["conversation_id"] }).count, 1)
        XCTAssertEqual(rows.filter { $0.kind == "response.received" }.count, 45)
        XCTAssertLessThan(try Data(contentsOf: url).count, 6_000_000, "Journal growth must follow new turns, not repeated history")
        let oldID = try XCTUnwrap(first.metadata["conversation_id"])
        for (selectedAgent, selectedGateway, context) in [
            (agent, gateway, ChatContext.conversation(id: "chat-two")),
            (SharedAgent(id: "another-agent", name: "Another"), gateway, .conversation(id: "chat-one")),
            (agent, "https://another.example.test", .conversation(id: "chat-one"))
        ] {
            let other = AuditedChat(audit: store, gatewayURL: selectedGateway) { _, _, _, _ in }
            try await other.send(agent: selectedAgent, messages: [.init(role: "user", content: "New scope")], source: .chat, context: context) { _ in }
            let recent = try await store.recent()
            let start = try XCTUnwrap(recent.first { $0.kind == "request.started" })
            XCTAssertNotEqual(start.metadata["conversation_id"], oldID)
            XCTAssertEqual(start.metadata["history_mode"], "initial")
        }
    }

    func testStatelessRequestsAlwaysRetainFullIndependentHistory() async throws {
        let store = AuditStore(fileURL: url)
        let chat = AuditedChat(audit: store, gatewayURL: "https://gateway.example.test") { _, _, _, _ in }
        let history = [ChatMessage(role: "system", content: "Instructions"), .init(role: "user", content: "Earlier"),
                       .init(role: "assistant", content: "Context"), .init(role: "user", content: "Latest")]
        for _ in 0..<2 { try await chat.send(agent: .init(id: "agent", name: "Agent"), messages: history, source: .ollama) { _ in } }
        let rows = try await store.recent()
        for start in rows.filter({ $0.kind == "request.started" }) {
            XCTAssertEqual(try JSONDecoder().decode([ChatMessage].self, from: Data(try XCTUnwrap(start.metadata["messages"]).utf8)), history)
            XCTAssertEqual(start.metadata["history_mode"], "stateless")
            XCTAssertNil(start.metadata["conversation_id"])
        }
    }

    func testStreamedUpdatesAndAuthoritativeReplacementAreAuditedBeforeDisplay() async throws {
        let store = AuditStore(fileURL: url)
        let chat = AuditedChat(updateCompletion: { _, _, _, update in
            for _ in 0..<150 { try await update(.delta("progress ")) }
            try await update(.replace("Authoritative answer"))
        }, audit: store, gatewayURL: "https://gateway.example.test")
        try await chat.sendUpdates(agent: .init(id: "agent", name: "Agent"), messages: [.init(role: "user", content: "Question")],
            source: .chat, context: .conversation(id: "fixture")) { update in
            let last = try await store.recent(limit: 1).first
            switch update {
            case .delta(let text): XCTAssertEqual(last?.kind, "response.received"); XCTAssertEqual(last?.metadata["content"], text)
            case .replace(let text): XCTAssertEqual(last?.kind, "response.replaced"); XCTAssertEqual(last?.metadata["content"], text)
            }
        }
        let activity = try await store.recentActivity(limit: 10)
        XCTAssertEqual(activity.map(\.kind), ["request.completed", "request.started"])
        let snapshot = try await AgentAuditReader().read(sources: [.init(id: "app", title: "App", url: url, format: .application)], agentID: "agent")
        let replies = AgentAuditConversation.records(from: snapshot.records).filter { $0.title == "Assistant" }
        XCTAssertEqual(replies.count, 1)
        XCTAssertEqual(replies.first?.conversationText, "Authoritative answer")
        XCTAssertEqual((try JSONSerialization.jsonObject(with: Data(try XCTUnwrap(replies.first?.rawJSON).utf8)) as? [Any])?.count, 151)
    }

    func testFinalDeduplicationUsesExactUTF8AndPreservesCanonicalReplacement() async throws {
        for (index, pair) in [("same", "same"), ("e\u{301}", "\u{e9}")].enumerated() {
            let store = AuditStore(fileURL: folder.appendingPathComponent("dedup-\(index).jsonl"))
            let chat = AuditedChat(updateCompletion: { _, _, _, update in
                try await update(.delta(pair.0)); try await update(.replace(pair.1))
            }, audit: store)
            try await chat.sendUpdates(agent: .init(id: "agent", name: "Agent"), messages: [.init(role: "user", content: "Question")], source: .chat) { _ in }
            let rows = try await store.recent()
            XCTAssertEqual(rows.filter { $0.kind == "response.replaced" }.count, index)
            XCTAssertEqual(rows.filter { $0.kind == "response.received" }.count, 1)
        }
    }

    func testBoundedProgressAndDivergentFinalRetainReservedCapacityWithAnotherWriter() async throws {
        let limit = 18 * 1024 * 1024
        let store = AuditStore(fileURL: url, maxBytes: limit), other = AuditStore(fileURL: url, maxBytes: limit)
        // A six-byte JSON escape is the worst expansion of one source byte.
        let chunk = String(repeating: "\u{000b}", count: GatewayClient.maximumProgressBytes / GatewayClient.maximumProgressUpdates)
        let final = String(repeating: "\u{000c}", count: GatewayClient.maximumResponseBytes)
        let chat = AuditedChat(updateCompletion: { _, _, _, update in
            try await other.append(.init(kind: "other.activity", source: .system, detail: String(repeating: "x", count: 1_000_000)))
            do {
                try await other.append(.init(kind: "other.activity", source: .system, detail: String(repeating: "x", count: 4_000_000)))
                XCTFail("Unrelated work cannot spend the stream or final reply reservation")
            } catch { XCTAssertTrue(error.localizedDescription.contains("full")) }
            for _ in 0..<GatewayClient.maximumProgressUpdates { try await update(.delta(chunk)) }
            try await update(.replace(final))
        }, audit: store)
        try await chat.sendUpdates(agent: .init(id: "agent", name: "Agent"), messages: [.init(role: "user", content: "Question")], source: .chat) { _ in }
        let rows = try await store.recent(limit: 1000)
        XCTAssertEqual(rows.first?.kind, "request.completed")
        XCTAssertEqual(rows.filter { $0.kind == "response.received" }.count, GatewayClient.maximumProgressUpdates)
        XCTAssertEqual(rows.first { $0.kind == "response.replaced" }?.metadata["content"], final)
        XCTAssertLessThanOrEqual(try Data(contentsOf: url).count, limit)
    }
}

private actor Flag {
    var value = false
    func set() { value = true }
}

private final class FailingJournalFlush: @unchecked Sendable {
    private let lock = NSLock()
    private var remainingFailures: Int
    private var count = 0
    private var successfulCallsBeforeFailure = 0
    init(failures: Int) { remainingFailures = failures }
    var calls: Int { lock.lock(); defer { lock.unlock() }; return count }
    func failAfter(successfulCalls: Int) {
        lock.lock(); remainingFailures += 1; successfulCallsBeforeFailure = successfulCalls; lock.unlock()
    }
    func sync(_ fd: Int32) -> Int32 {
        lock.lock(); count += 1
        let fail = remainingFailures > 0 && successfulCallsBeforeFailure == 0
        if successfulCallsBeforeFailure > 0 { successfulCallsBeforeFailure -= 1 }
        if fail { remainingFailures -= 1 }
        lock.unlock()
        if fail { errno = EIO; return -1 }
        return Darwin.fsync(fd)
    }
}

private actor Counter {
    var value = 0
    func increment() { value += 1 }
}
