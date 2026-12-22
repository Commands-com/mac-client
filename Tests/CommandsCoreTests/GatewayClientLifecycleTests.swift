import CryptoKit
import Foundation
import XCTest
@testable import CommandsCore

final class GatewayClientLifecycleTests: XCTestCase {
    override func setUpWithError() throws {
        guard #available(macOS 26.0, *) else { throw XCTSkip("Native post-quantum relay requires macOS 26.") }
    }
    func testRelayLifetimeAllowsMaximumProviderDurationAndQueueTime() {
        XCTAssertGreaterThan(GatewayClient.relayConfiguration().timeoutIntervalForResource, 3600)
    }

    func testAuthenticatedProgressArrivesBeforeCompletionWithoutRepeatingFinalText() async throws {
        let peer = ClientProtocolPeer(mode: .manualStream), gateway = client(peer, identity: try fixture())
        let received = GatewayUpdateRecorder(), first = expectation(description: "First progress arrived")
        let agent = self.agent
        let request = Task {
            try await gateway.chatUpdates(agent: agent, messages: [.init(role: "user", content: "Stream")]) { update in
                await received.append(update)
                if update == .delta("First") { first.fulfill() }
            }
        }
        await peer.waitForPrompt()
        try await peer.emit(type: "session.progress", payload: ["delta": "First"])
        await fulfillment(of: [first], timeout: 3)
        let before = await received.values
        XCTAssertEqual(before, [.delta("First")], "The result is deliberately withheld")
        try await peer.emit(type: "session.progress", payload: ["delta": " second"])
        try await peer.emit(type: "session.result", payload: ["result": "First second"])
        try await request.value
        let values = await received.values
        XCTAssertEqual(values, [.delta("First"), .delta(" second")])
    }

    func testFinalExtensionDeliversOnlyMissingSuffixAfterProgressLimit() async throws {
        let peer = ClientProtocolPeer(mode: .manualStream), gateway = client(peer, identity: try fixture())
        let received = GatewayUpdateRecorder(), agent = self.agent
        let request = Task {
            try await gateway.chatUpdates(agent: agent, messages: [.init(role: "user", content: "Stream")]) { await received.append($0) }
        }
        await peer.waitForPrompt()
        let chunk = String(repeating: "x", count: 32 * 1024)
        for _ in 0..<20 { try await peer.emit(type: "session.progress", payload: ["delta": chunk]) }
        try await peer.emit(type: "session.result", payload: ["result": String(repeating: "x", count: 64 * 1024) + "\n[provider output truncated]"])
        try await request.value
        let values = await received.values
        let chunks = values.compactMap { update -> String? in if case .delta(let text) = update { return text }; return nil }
        XCTAssertEqual(chunks.count, values.count)
        XCTAssertEqual(chunks.joined(), String(repeating: chunk, count: 20))
        XCTAssertEqual(chunks.last?.utf8.count, 4 * 32 * 1024, "Only the collected tail beyond the progress limit is delivered at completion")
    }

    func testStreamingReconcilesDivergentAndTruncatedAuthoritativeResults() async throws {
        let full = String(repeating: "Full answer ", count: 7000)
        let truncated = String(full.prefix(200)) + "\n[provider output truncated]"
        for (progress, final, expected) in [("Earlier commentary", "Correct final answer", "Correct final answer"),
                                            (full, truncated, full)] {
            let peer = ClientProtocolPeer(mode: .manualStream), gateway = client(peer, identity: try fixture())
            let received = GatewayUpdateRecorder(), agent = self.agent
            let request = Task {
                try await gateway.chatUpdates(agent: agent, messages: [.init(role: "user", content: "Stream")]) { await received.append($0) }
            }
            await peer.waitForPrompt()
            try await peer.emit(type: "session.progress", payload: ["delta": progress])
            try await peer.emit(type: "session.result", payload: ["result": final])
            try await request.value
            let values = await received.values
            if progress == full { XCTAssertEqual(values, [.delta(expected)]) }
            else { XCTAssertEqual(values.last, .replace(expected)) }
        }
    }

    func testProgressRejectsTamperingContextMismatchSequenceMismatchAndNonText() async throws {
        for fault in ["tag", "conversation", "type", "sequence", "delta"] {
            let peer = ClientProtocolPeer(mode: .manualStream), gateway = client(peer, identity: try fixture())
            let received = GatewayUpdateRecorder(), agent = self.agent
            let request = Task {
                try await gateway.chatUpdates(agent: agent, messages: [.init(role: "user", content: "Stream")]) { await received.append($0) }
            }
            await peer.waitForPrompt()
            try await peer.emit(type: "session.progress", payload: ["delta": "Never display"], fault: fault)
            do { try await request.value; XCTFail("Accepted invalid progress: \(fault)") } catch { }
            let values = await received.values
            XCTAssertTrue(values.isEmpty, fault)
        }
    }

    func testProgressCoalescesTokenBurstsAndBoundsTotalResponse() async throws {
        for oversized in [false, true] {
            let peer = ClientProtocolPeer(mode: .manualStream), gateway = client(peer, identity: try fixture())
            let received = GatewayUpdateRecorder(), agent = self.agent
            let request = Task {
                try await gateway.chatUpdates(agent: agent, messages: [.init(role: "user", content: "Stream")]) { await received.append($0) }
            }
            await peer.waitForPrompt()
            if oversized {
                for _ in 0..<3 { try await peer.emit(type: "session.progress", payload: ["delta": String(repeating: "x", count: 700_001)]) }
                try await peer.emit(type: "session.result", payload: ["result": "Canonical answer after verbose progress"])
                try await request.value
                let values = await received.values
                XCTAssertEqual(values, [.replace("Canonical answer after verbose progress")])
            } else {
                for _ in 0..<1000 { try await peer.emit(type: "session.progress", payload: ["delta": "x"]) }
                try await peer.emit(type: "session.result", payload: ["result": String(repeating: "x", count: 1000)])
                try await request.value
                let values = await received.values
                XCTAssertLessThan(values.count, 100, "Nearby tokens should share audit-before-display writes")
                let chunks = values.compactMap { update -> String? in if case .delta(let text) = update { return text }; return nil }
                XCTAssertEqual(chunks.joined(), String(repeating: "x", count: 1000))
                XCTAssertEqual(chunks.count, values.count)
            }
        }
    }

    func testAppendOnlyReconciliationIsByteExactAndDoesNotDuplicateFinalText() {
        XCTAssertEqual(ChatResponseUpdate.replace("Hello world").appendedText(after: "Hello "), "world")
        XCTAssertEqual(ChatResponseUpdate.replace("Hello").appendedText(after: "Commentary\nHello"), "")
        XCTAssertEqual(ChatResponseUpdate.replace("Hello\n[provider output truncated]").appendedText(after: "Hello world"), "")
        XCTAssertEqual(ChatResponseUpdate.replace("different").appendedText(after: "Earlier"), "\n\n— Final response —\n\ndifferent")
        XCTAssertEqual(ChatResponseUpdate.replace("é").appendedText(after: "e\u{301}"), "\n\n— Final response —\n\né")
    }

    func testPostQuantumHandshakeRejectsDowngradeAndTamperingBeforeSendingContent() async throws {
        for mode in [ClientProtocolPeer.Mode.missingPQIdentity, .downgradedHandshake, .badPQSignature, .changedKEMCiphertext, .changedSuite, .missingTranscript] {
            let peer = ClientProtocolPeer(mode: mode), gateway = client(peer, identity: try fixture())
            do {
                try await gateway.chat(agent: agent, messages: [.init(role: "user", content: "Must never leave the client")], context: .stateless) { _ in }
                XCTFail("Unsafe handshake accepted: \(mode)")
            } catch { }
            let snapshot = await peer.snapshot()
            XCTAssertTrue(snapshot.prompts.isEmpty)
            XCTAssertEqual(snapshot.probes, 0)
        }
    }

    func testDefinitivelyRejectedFirstPromptRetainsHistoryButAmbiguousDispatchDoesNotReplay() async throws {
        for mode in [ClientProtocolPeer.Mode.rejectedFirstPrompt, .ambiguousFirstPrompt] {
            let peer = ClientProtocolPeer(mode: mode), gateway = client(peer, identity: try fixture())
            let first: [ChatMessage] = [.init(role: "system", content: "Keep initial instructions"), .init(role: "user", content: "First request")]
            do {
                try await gateway.chat(agent: agent, messages: first, context: .conversation(id: "retry-fixture")) { _ in }
                XCTFail("First dispatch must fail")
            } catch { }
            try await gateway.chat(agent: agent, messages: first + [.init(role: "user", content: "Follow-up")], context: .conversation(id: "retry-fixture")) { _ in }
            let snapshot = await peer.snapshot(), last = try XCTUnwrap(snapshot.prompts.last?.text)
            if mode == .rejectedFirstPrompt { XCTAssertTrue(last.contains("Keep initial instructions")); XCTAssertTrue(last.contains("First request")) }
            else { XCTAssertEqual(last, "Follow-up") }
        }
    }

    private func fixture() throws -> URL {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("commands-client-test-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        return root.appendingPathComponent("identity.json")
    }
    private func client(_ peer: ClientProtocolPeer, identity: URL, account: String = "alice", gateway: String = "https://fixture.invalid") -> GatewayClient {
        let payload = Data("{\"sub\":\"\(account)\"}".utf8).base64EncodedString()
        return GatewayClient(testingBaseURL: URL(string: gateway)!, identityFileURL: identity,
            token: { _ in "fixture.\(payload).signature" }, request: { try await peer.request($0) }, stream: { try await peer.stream($0) })
    }
    private let agent = SharedAgent(id: "agent-1", name: "Fixture", status: "online")

    private func cancellationToken(_ account: String, _ version: String) -> String {
        "fixture." + Data("{\"sub\":\"\(account)\"}".utf8).base64EncodedString() + "." + version
    }

    private func checkCancellation(currentToken: String, refreshedToken: String?, disconnect: Bool = false,
                                   acceptedToken: String, expectedTokens: [String]) async throws {
        let original = cancellationToken("alice", "old"), peer = ClientProtocolPeer(mode: .stall)
        let credentials = CancellationCredentials(original)
        let gateway = GatewayClient(testingBaseURL: URL(string: "https://fixture.invalid")!, identityFileURL: try fixture(),
            token: { try await credentials.token(forceRefresh: $0) },
            request: { try await peer.request($0) }, stream: { try await peer.stream($0) })
        let agent = self.agent
        let chat = Task { try await gateway.chat(agent: agent, messages: [.init(role: "user", content: "Working")]) { _ in } }
        let promptDeadline = Date().addingTimeInterval(2)
        while (await peer.snapshot()).prompts.isEmpty && Date() < promptDeadline { try await Task.sleep(for: .milliseconds(5)) }
        let started = await peer.snapshot()
        XCTAssertEqual(started.prompts.count, 1)
        await peer.requireCancellationToken(acceptedToken)
        await credentials.replace(current: currentToken, refreshed: refreshedToken)
        if disconnect { await gateway.disconnect() }
        chat.cancel()
        _ = await chat.result
        let deadline = Date().addingTimeInterval(2)
        while !(await peer.cancellationSnapshot()).accepted && Date() < deadline { try await Task.sleep(for: .milliseconds(5)) }
        let cancelled = await peer.cancellationSnapshot()
        XCTAssertTrue(cancelled.accepted)
        XCTAssertEqual(cancelled.tokens, expectedTokens.map { "Bearer " + $0 })
        XCTAssertEqual(Set(cancelled.keys).count, 1, "401 retry must reuse the same idempotency key")
        let refreshes = await credentials.refreshes
        XCTAssertEqual(refreshes, expectedTokens.count - 1)
    }

    func testCancellationUsesCurrentCredentialAfterTokenRotation() async throws {
        let fresh = cancellationToken("alice", "fresh")
        try await checkCancellation(currentToken: fresh, refreshedToken: nil, acceptedToken: fresh, expectedTokens: [fresh])
    }

    func testCancellationRefreshesOnceAfterUnauthorized() async throws {
        let old = cancellationToken("alice", "old"), fresh = cancellationToken("alice", "fresh")
        try await checkCancellation(currentToken: old, refreshedToken: fresh, acceptedToken: fresh, expectedTokens: [old, fresh])
    }

    func testCancellationNeverUsesReplacementAccountCredentials() async throws {
        let old = cancellationToken("alice", "old")
        try await checkCancellation(currentToken: cancellationToken("bob", "new"), refreshedToken: nil,
                                    acceptedToken: old, expectedTokens: [old])
    }

    func testDisconnectedChatStillCancelsWithOriginalAccount() async throws {
        let old = cancellationToken("alice", "old")
        try await checkCancellation(currentToken: cancellationToken("bob", "new"), refreshedToken: nil, disconnect: true,
                                    acceptedToken: old, expectedTokens: [old])
    }

    func testStatelessRequestsReuseDurableSlotAcrossRestartAndNegotiateEveryFreshSession() async throws {
        let identity = try fixture(), peer = ClientProtocolPeer(limit: 1)
        var gateway = client(peer, identity: identity)
        for index in 0..<55 {
            if index == 30 { gateway = client(peer, identity: identity) }
            try await gateway.chat(agent: agent, messages: [.init(role: "user", content: "Request \(index)")], context: .stateless) { _ in }
        }
        let snapshot = await peer.snapshot()
        XCTAssertEqual(snapshot.conversations.count, 1)
        XCTAssertEqual(snapshot.probes, 55)
        XCTAssertEqual(snapshot.prompts.count, 55)
        XCTAssertTrue(snapshot.prompts.allSatisfy { $0.stateless })
        XCTAssertEqual(snapshot.prompts.last?.text, "Request 54")
        XCTAssertEqual(snapshot.sessionIDs.count, 55, "Each request must get fresh transport keys")
        let bytes = try Data(contentsOf: identity)
        XCTAssertFalse(String(decoding: bytes, as: UTF8.self).contains("alice"))
        XCTAssertFalse(String(decoding: bytes, as: UTF8.self).contains("Request"))
    }

    func testLegacyCapabilityAndTamperedCapabilityNeverSendAPrompt() async throws {
        for mode in [ClientProtocolPeer.Mode.legacy, .tampered] {
            let peer = ClientProtocolPeer(mode: mode), gateway = client(peer, identity: try fixture())
            do {
                try await gateway.chat(agent: agent, messages: [.init(role: "user", content: "Do not execute")], context: .stateless) { _ in XCTFail("No result is authorized") }
                XCTFail("Unsupported or unauthenticated negotiation must fail")
            } catch {
                if mode == .legacy { XCTAssertTrue(error.localizedDescription.contains("Update this agent's host")) }
            }
            let snapshot = await peer.snapshot()
            XCTAssertEqual(snapshot.probes, 1)
            XCTAssertTrue(snapshot.prompts.isEmpty)
        }
    }

    func testStatefulChatReusesConversationAndSendsOnlyNewTurn() async throws {
        let peer = ClientProtocolPeer(mode: .legacy), gateway = client(peer, identity: try fixture())
        let first: [ChatMessage] = [.init(role: "system", content: "Be concise"), .init(role: "user", content: "First")]
        try await gateway.chat(agent: agent, messages: first, context: .conversation(id: "chat-1")) { _ in }
        try await gateway.chat(agent: agent, messages: first + [.init(role: "assistant", content: "Answer"), .init(role: "user", content: "Second")], context: .conversation(id: "chat-1")) { _ in }
        try await gateway.chat(agent: agent, messages: [.init(role: "user", content: "Fresh")], context: .conversation(id: "chat-2")) { _ in }
        let snapshot = await peer.snapshot()
        XCTAssertEqual(snapshot.conversations.count, 2)
        XCTAssertEqual(snapshot.probes, 0, "Existing hosts still support ordinary UI chats")
        XCTAssertTrue(snapshot.prompts[0].text.contains("Be concise"))
        XCTAssertEqual(snapshot.prompts[1].text, "Second")
        XCTAssertEqual(snapshot.prompts[0].conversation, snapshot.prompts[1].conversation)
        XCTAssertNotEqual(snapshot.prompts[1].conversation, snapshot.prompts[2].conversation)
        XCTAssertTrue(snapshot.prompts.allSatisfy { !$0.stateless })
    }

    func testContinuedChatLimitsOnlyTheNewPrompt() async throws {
        let peer = ClientProtocolPeer(answer: String(repeating: "x", count: 100_000))
        let gateway = client(peer, identity: try fixture())
        var messages: [ChatMessage] = []
        for turn in 1...10 {
            messages.append(.init(role: "user", content: "Turn \(turn)"))
            try await gateway.chat(agent: agent, messages: messages, context: .conversation(id: "long-chat")) { text in
                XCTAssertEqual(text.utf8.count, 100_000)
            }
            messages.append(.init(role: "assistant", content: String(repeating: "x", count: 100_000)))
        }
        messages.append(.init(role: "user", content: "Continue"))
        try await gateway.chat(agent: agent, messages: messages, context: .conversation(id: "long-chat")) { _ in }
        let snapshot = await peer.snapshot()
        XCTAssertEqual(snapshot.prompts.count, 11)
        XCTAssertEqual(snapshot.prompts.last?.text, "Continue")
        for context in [ChatContext.stateless, .conversation(id: "new-chat")] {
            do {
                try await gateway.chat(agent: agent, messages: messages, context: context) { _ in XCTFail("Oversized initial history must fail") }
                XCTFail("Oversized initial history must fail")
            } catch { XCTAssertTrue(error.localizedDescription.contains("1 MB")) }
        }
        do {
            try await gateway.chat(agent: agent, messages: [.init(role: "user", content: String(repeating: "x", count: 1_000_001))], context: .conversation(id: "long-chat")) { _ in }
            XCTFail("The new prompt must still be bounded")
        } catch { XCTAssertTrue(error.localizedDescription.contains("1 MB")) }
        let final = await peer.snapshot()
        XCTAssertEqual(final.prompts.count, 11)
    }

    func testStatelessRetirementRecoversBeforeDispatchAndPersistsAcrossRestart() async throws {
        let file = try fixture(), root = file.deletingLastPathComponent().appendingPathComponent("conversations")
        let store = NativeConversationStore(root: root)
        let peer = ClientProtocolPeer(store: store)
        var gateway = client(peer, identity: file)
        try await gateway.chat(agent: agent, messages: [.init(role: "user", content: "Before retirement")]) { _ in }
        let before = await peer.snapshot(), original = try XCTUnwrap(before.conversations.first)
        let recordURL = root.appendingPathComponent(original).appendingPathComponent("record.json")
        var record = try NativeFileIO.readObject(recordURL)
        let old = ISO8601DateFormatter().string(from: Date().addingTimeInterval(-100 * 86400))
        record["created_at"] = old; record["last_used_at"] = old
        record["status"] = "archived"; record["archived_at"] = old
        try NativeFileIO.writeObject(record, to: recordURL)
        let deleted = try await store.sweepRetention(settings: [:])
        XCTAssertTrue(deleted.contains(original))
        try await gateway.chat(agent: agent, messages: [.init(role: "user", content: "After retirement")]) { _ in }
        gateway = client(peer, identity: file)
        try await gateway.chat(agent: agent, messages: [.init(role: "user", content: "After restart")]) { _ in }
        let after = await peer.snapshot()
        XCTAssertEqual(after.conversations.count, 2)
        XCTAssertEqual(after.probes, 4, "Only the rejected probe may be retried")
        XCTAssertEqual(after.prompts.map(\.text), ["Before retirement", "After retirement", "After restart"])
        XCTAssertNotEqual(after.prompts[0].conversation, after.prompts[1].conversation)
        XCTAssertEqual(after.prompts[1].conversation, after.prompts[2].conversation)
        XCTAssertEqual(try NativeFileIO.readObject(recordURL)["status"] as? String, "deleted", "Recovery must preserve the old audit tombstone")
        try await store.close()
    }

    func testOnlyAuthenticatedPreDispatchDeletionCanRotateTheStatelessSlot() async throws {
        for mode in [ClientProtocolPeer.Mode.unsignedDeleted, .tamperedDeleted, .wrongContextDeleted, .legacyDeleted, .deletedOnPrompt] {
            let file = try fixture(), identity = GatewayConversationIdentity(fileURL: file)
            let original = try identity.conversationID(gatewayURL: URL(string: "https://fixture.invalid")!, agentID: agent.id, accountID: "alice", context: .stateless)
            let peer = ClientProtocolPeer(mode: mode), gateway = client(peer, identity: file)
            do {
                try await gateway.chat(agent: agent, messages: [.init(role: "user", content: "Do not repeat")]) { _ in XCTFail("Deletion fixture cannot succeed") }
                XCTFail("Deletion fixture cannot succeed")
            } catch { }
            XCTAssertEqual(original, try identity.conversationID(gatewayURL: URL(string: "https://fixture.invalid")!, agentID: agent.id, accountID: "alice", context: .stateless))
            let snapshot = await peer.snapshot()
            XCTAssertEqual(snapshot.probes, 1)
            XCTAssertEqual(snapshot.sessionIDs.count, 1)
            XCTAssertEqual(snapshot.prompts.count, mode == .deletedOnPrompt ? 1 : 0)
        }
        let peer = ClientProtocolPeer(mode: .deleted), gateway = client(peer, identity: try fixture())
        do {
            try await gateway.chat(agent: agent, messages: [.init(role: "user", content: "Bounded recovery")]) { _ in }
            XCTFail("Repeated retirement must fail after one recovery")
        } catch { XCTAssertTrue(error.localizedDescription.contains("retired")) }
        let snapshot = await peer.snapshot()
        XCTAssertEqual(snapshot.probes, 2)
        XCTAssertTrue(snapshot.prompts.isEmpty)
    }

    func testRetirementRotationIsScopedAndCompareAndReplace() throws {
        let identity = GatewayConversationIdentity(fileURL: try fixture()), gateway = URL(string: "https://fixture.invalid")!
        func id(_ agent: String = "one", _ account: String = "alice", _ context: ChatContext = .stateless, _ origin: URL? = nil) throws -> String {
            try identity.conversationID(gatewayURL: origin ?? gateway, agentID: agent, accountID: account, context: context)
        }
        let original = try id(), otherAgent = try id("two"), otherAccount = try id("one", "bob")
        let ui = try id("one", "alice", .conversation(id: "ui")), otherGateway = try id("one", "alice", .stateless, URL(string: "https://other.invalid")!)
        let replacement = try identity.replaceDeletedStatelessConversation(gatewayURL: gateway, agentID: "one", accountID: "alice", rejectedID: original)
        XCTAssertNotEqual(replacement, original)
        XCTAssertEqual(try id(), replacement)
        XCTAssertEqual(try identity.replaceDeletedStatelessConversation(gatewayURL: gateway, agentID: "one", accountID: "alice", rejectedID: original), replacement)
        XCTAssertEqual(try id("two"), otherAgent); XCTAssertEqual(try id("one", "bob"), otherAccount)
        XCTAssertEqual(try id("one", "alice", .conversation(id: "ui")), ui)
        XCTAssertEqual(try id("one", "alice", .stateless, URL(string: "https://other.invalid")!), otherGateway)
    }

    func testDurableIDsIsolateGatewayAccountAgentAndLogicalChat() throws {
        let file = try fixture(), store = GatewayConversationIdentity(fileURL: file)
        func id(_ gateway: String = "https://fixture.invalid/base/", _ account: String = "alice", _ agent: String = "one", _ context: ChatContext = .stateless) throws -> String {
            try store.conversationID(gatewayURL: URL(string: gateway)!, agentID: agent, accountID: account, context: context)
        }
        let baseline = try id()
        XCTAssertEqual(baseline, try id("https://fixture.invalid/base"))
        XCTAssertEqual(baseline, try GatewayConversationIdentity(fileURL: file).conversationID(gatewayURL: URL(string: "https://fixture.invalid/base")!, agentID: "one", accountID: "alice", context: .stateless))
        for other in [try id("https://fixture.invalid/other"), try id("https://fixture.invalid:8443/base"), try id("https://fixture.invalid/base", "bob"), try id("https://fixture.invalid/base", "alice", "two"), try id("https://fixture.invalid/base", "alice", "one", .conversation(id: "ui"))] { XCTAssertNotEqual(baseline, other) }
        let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        let bad = Data("{broken".utf8); try bad.write(to: file)
        XCTAssertThrowsError(try id())
        XCTAssertEqual(try Data(contentsOf: file), bad)
    }
}

private actor CancellationCredentials {
    private var current: String
    private var refreshed: String?
    private(set) var refreshes = 0
    init(_ token: String) { current = token }
    func replace(current: String, refreshed: String?) { self.current = current; self.refreshed = refreshed }
    func token(forceRefresh: Bool) throws -> String {
        if forceRefresh {
            refreshes += 1
            guard let refreshed else { throw GatewayError.signedOut }
            current = refreshed
        }
        return current
    }
}

private actor GatewayUpdateRecorder {
    private(set) var values: [ChatResponseUpdate] = []
    func append(_ update: ChatResponseUpdate) { values.append(update) }
}

private actor ClientProtocolPeer {
    enum Mode: Equatable { case current, stall, manualStream, legacy, tampered, deleted, unsignedDeleted, tamperedDeleted, wrongContextDeleted, legacyDeleted, deletedOnPrompt, rejectedFirstPrompt, ambiguousFirstPrompt, missingPQIdentity, downgradedHandshake, badPQSignature, changedKEMCiphertext, changedSuite, missingTranscript }
    struct Prompt { let text: String, conversation: String; let stateless: Bool }
    struct Snapshot { let conversations: Set<String>, sessionIDs: Set<String>, probes: Int, prompts: [Prompt] }
    private struct Session {
        let id: String, handshake: String, conversation: String, keys: RelayCrypto.Keys, ack: [String: Any]
        var incoming: UInt64 = 1, outgoing: UInt64 = 1
        var events: AsyncThrowingStream<UInt8, Error>.Continuation?
        var negotiated = false
    }
    private let identity = try? RuntimeIdentity(key: Curve25519.Signing.PrivateKey()).withEphemeralPQ()
    private let mode: Mode, limit: Int
    private let answer: String
    private let store: NativeConversationStore?
    private var sessions: [String: Session] = [:]
    private var conversations = Set<String>(), sessionIDs = Set<String>()
    private var probes = 0, prompts: [Prompt] = []
    private var promptAttempts = 0
    private var requiredCancellationToken: String?
    private var cancellationTokens: [String] = [], cancellationKeys: [String] = []
    private var cancellationAccepted = false
    private var promptWaiters: [CheckedContinuation<Void, Never>] = []
    private var streamingPrompt: (session: String, message: String)?
    func waitForPrompt() async {
        if streamingPrompt != nil { return }
        await withCheckedContinuation { promptWaiters.append($0) }
    }
    func emit(type: String, payload: [String: Any], fault: String? = nil) throws {
        let prompt = try XCTUnwrap(streamingPrompt)
        guard var session = sessions[prompt.session] else { return }
        var inner = payload
        inner.merge(["type": type, "session_id": session.id, "message_id": prompt.message, "conversation_id": session.conversation]) { _, new in new }
        if fault == "conversation" { inner["conversation_id"] = "conv_wrong" }
        if fault == "type" { inner["type"] = "session.result" }
        if fault == "delta" { inner["delta"] = 42 }
        var frame = try RelayCrypto.encrypt(JSONSerialization.data(withJSONObject: inner), key: session.keys.agentToClient,
            sessionID: session.id, messageID: prompt.message, sequence: fault == "sequence" ? session.outgoing + 1 : session.outgoing, direction: "agent_to_client")
        session.outgoing += 1
        frame.merge(["type": type, "session_id": session.id, "message_id": prompt.message, "handshake_id": session.handshake, "encrypted": true]) { _, new in new }
        if fault == "tag" { frame["tag"] = Data(repeating: 0, count: 16).base64EncodedString() }
        let event = Data("data: ".utf8) + (try JSONSerialization.data(withJSONObject: frame)) + Data("\n\n".utf8)
        for byte in event { session.events?.yield(byte) }
        if type == "session.result" { session.events?.finish() }
        sessions[session.id] = session
    }
    func requireCancellationToken(_ token: String) { requiredCancellationToken = "Bearer " + token }
    func cancellationSnapshot() -> (accepted: Bool, tokens: [String], keys: [String]) {
        (cancellationAccepted, cancellationTokens, cancellationKeys)
    }
    init(mode: Mode = .current, limit: Int = 1000, answer: String = "Fixture answer", store: NativeConversationStore? = nil) { self.mode = mode; self.limit = limit; self.answer = answer; self.store = store }
    func snapshot() -> Snapshot { .init(conversations: conversations, sessionIDs: sessionIDs, probes: probes, prompts: prompts) }

    func request(_ request: URLRequest) async throws -> (Data, URLResponse) {
        let url = request.url!, components = url.path.split(separator: "/").map(String.init)
        func response(_ value: [String: Any] = [:], status: Int = 200) throws -> (Data, URLResponse) {
            (try JSONSerialization.data(withJSONObject: value), HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil)!)
        }
        let identity = try XCTUnwrap(identity)
        if url.path.hasSuffix("identity-key") {
            if mode == .missingPQIdentity { return try response(["algorithm": "ed25519", "public_key": identity.publicRaw.base64EncodedString()]) }
            return try response(["algorithm": "ed25519", "public_key": identity.publicRaw.base64EncodedString(),
                "pq_algorithm": "ml-dsa-65", "pq_public_key": try XCTUnwrap(identity.pqPublicRaw).base64EncodedString()])
        }
        let id = components[3]
        if url.path.hasSuffix("/cancel") {
            let token = request.value(forHTTPHeaderField: "Authorization") ?? ""
            cancellationTokens.append(token)
            cancellationKeys.append(request.value(forHTTPHeaderField: "X-Idempotency-Key") ?? "")
            if let requiredCancellationToken, token != requiredCancellationToken { return try response(status: 401) }
            cancellationAccepted = true
            sessions[id]?.events?.finish(); sessions.removeValue(forKey: id); return try response()
        }
        if url.path.hasSuffix("/client-init") {
            let body = try JSONSerialization.jsonObject(with: request.httpBody!) as! [String: Any]
            let conversation = body["conversation_id"] as! String, handshake = body["handshake_id"] as! String
            if !conversations.contains(conversation), conversations.count >= limit { return try response(["error": "conversation_limit"], status: 409) }
            conversations.insert(conversation); sessionIDs.insert(id)
            XCTAssertEqual(body["protocol_version"] as? Int, 2)
            XCTAssertEqual(body["crypto_suite"] as? String, RelayCrypto.pqSuite)
            let kem = try RelayCrypto.encapsulatePQ(publicKey: body["client_ephemeral_public_key"] as! String)
            let transcript = try RelayCrypto.transcriptV2(sessionID: id, handshakeID: handshake,
                deviceID: body["device_id"] as! String, conversationID: conversation,
                clientKey: body["client_ephemeral_public_key"] as! String, nonce: body["client_session_nonce"] as! String,
                kemCiphertext: kem.ciphertext, edIdentity: identity.publicRaw.base64EncodedString(),
                pqIdentity: try XCTUnwrap(identity.pqPublicRaw).base64EncodedString())
            let keys = try RelayCrypto.keysV2(sharedSecret: kem.sharedSecret, transcript: transcript)
            var ack: [String: Any] = ["status": "agent_acknowledged", "protocol_version": 2, "crypto_suite": RelayCrypto.pqSuite,
                "agent_kem_ciphertext": kem.ciphertext, "agent_identity_signature": try identity.sign(transcript).base64EncodedString(),
                "agent_pq_identity_signature": try identity.signPQ(transcript).base64EncodedString(),
                "transcript_hash": transcript.base64EncodedString(), "conversation_id": conversation]
            if mode == .downgradedHandshake { ack["protocol_version"] = nil }
            if mode == .changedSuite { ack["crypto_suite"] = "classical" }
            if mode == .missingTranscript { ack["transcript_hash"] = nil }
            if mode == .badPQSignature { ack["agent_pq_identity_signature"] = Data(repeating: 0, count: 3309).base64EncodedString() }
            if mode == .changedKEMCiphertext {
                var bytes = Data(base64Encoded: kem.ciphertext)!; bytes[0] ^= 1
                ack["agent_kem_ciphertext"] = bytes.base64EncodedString()
            }
            sessions[id] = Session(id: id, handshake: handshake, conversation: conversation, keys: keys, ack: ack)
            return try response(["conversation_id": conversation])
        }
        guard var session = sessions[id] else { throw CommandsError("Unknown fixture session") }
        if components.contains("handshake") { return try response(session.ack) }
        guard url.path.hasSuffix("/messages") else { throw CommandsError("Unexpected fixture request") }
        let frame = try JSONSerialization.jsonObject(with: request.httpBody!) as! [String: Any], messageID = frame["message_id"] as! String
        let data = try RelayCrypto.decrypt(frame, key: session.keys.clientToAgent, sessionID: id, messageID: messageID, expectedSequence: session.incoming, direction: "client_to_agent")
        session.incoming += 1
        let body = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        var result: [String: Any], type: String
        if body["kind"] as? String == "context.request" {
            probes += 1; session.negotiated = mode != .legacy
            type = "session.control"; result = ["kind": "context"]
            if mode != .legacy { result["capabilities"] = ["stateless.v1"] }
            do {
                if [.deleted, .unsignedDeleted, .tamperedDeleted, .wrongContextDeleted, .legacyDeleted].contains(mode) { throw CommandsError("conversation_deleted") }
                if let store { _ = try await store.bind(id: session.conversation, requesterID: "alice", deviceID: "agent-1", cwd: "/private/tmp", provider: "claude", model: "fixture") }
            } catch { type = "session.error"; result = ["error": error.localizedDescription] }
        } else {
            promptAttempts += 1
            if mode == .rejectedFirstPrompt, promptAttempts == 1 { sessions[id] = session; return try response(["error": "rejected_before_admission"], status: 400) }
            let stateless = body["stateless"] as? Bool == true
            guard !stateless || session.negotiated else { throw CommandsError("Prompt preceded negotiation") }
            prompts.append(.init(text: body["prompt"] as! String, conversation: session.conversation, stateless: stateless))
            if mode == .manualStream {
                sessions[id] = session; streamingPrompt = (id, messageID)
                promptWaiters.forEach { $0.resume() }; promptWaiters.removeAll()
                return try response()
            }
            if mode == .ambiguousFirstPrompt, promptAttempts == 1 { sessions[id] = session; throw URLError(.networkConnectionLost) }
            if mode == .stall { sessions[id] = session; return try response() }
            type = "session.result"; result = ["result": answer]
            if mode == .deletedOnPrompt { type = "session.error"; result = ["error": "conversation_deleted"] }
        }
        result["type"] = type; result["session_id"] = id; result["message_id"] = messageID; result["conversation_id"] = session.conversation
        if mode == .wrongContextDeleted { result["conversation_id"] = "conv_wrong" }
        if mode == .legacyDeleted { result.removeValue(forKey: "type") }
        var outgoing = try RelayCrypto.encrypt(JSONSerialization.data(withJSONObject: result), key: session.keys.agentToClient, sessionID: id, messageID: messageID, sequence: session.outgoing, direction: "agent_to_client")
        session.outgoing += 1
        outgoing.merge(["type": type, "session_id": id, "message_id": messageID, "handshake_id": session.handshake, "encrypted": true]) { _, new in new }
        if mode == .tampered || mode == .tamperedDeleted { outgoing["tag"] = Data(repeating: 0, count: 16).base64EncodedString() }
        if mode == .unsignedDeleted {
            outgoing = ["type": "session.error", "session_id": id, "handshake_id": session.handshake, "message_id": messageID, "error": "conversation_deleted"]
        }
        let event = Data("data: ".utf8) + (try JSONSerialization.data(withJSONObject: outgoing)) + Data("\n\n".utf8)
        for byte in event { session.events?.yield(byte) }
        if type == "session.result" { session.events?.finish() }
        sessions[id] = session
        return try response()
    }
    func stream(_ request: URLRequest) throws -> (AsyncThrowingStream<UInt8, Error>, HTTPURLResponse) {
        let url = request.url!, id = String(url.path.split(separator: "/")[3])
        let (stream, continuation) = AsyncThrowingStream<UInt8, Error>.makeStream()
        sessions[id]?.events = continuation
        return (stream, HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: ["Content-Type": "text/event-stream"])!)
    }
}
