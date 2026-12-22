import CryptoKit
import Foundation
import XCTest
@testable import CommandsCore

final class CommandsRuntimeHostTests: XCTestCase {
    override func setUpWithError() throws {
        guard #available(macOS 26.0, *) else { throw XCTSkip("Native post-quantum relay requires macOS 26.") }
    }
    func testNonfiniteEncryptedPayloadRejectsSafelyAndConsumesItsSequence() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host(); try await host.start(agent: fixture.agent)
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: "conv_nonfinite")
        let raw = Data("{\"session_id\":\"\(client.id)\",\"message_id\":\"bad\",\"conversation_id\":\"\(client.conversation)\",\"prompt\":\"bad\",\"attachments\":[{\"n\":-1e999}]}".utf8)
        var frame = try RelayCrypto.encrypt(raw, key: client.keys.clientToAgent, sessionID: client.id, messageID: "bad", sequence: client.outgoing)
        client.outgoing += 1
        frame.merge(["type": "session.message", "session_id": client.id, "handshake_id": client.handshakeID,
            "message_id": "bad", "requester_uid": client.requester, "encrypted": true]) { _, new in new }
        await fixture.socket.push(frame)
        _ = try await fixture.socket.wait(type: "session.error", messageID: "bad")
        checkEqual(await fixture.provider.count, 0)
        try await client.send(prompt: "Still usable", message: "good", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "good")
        checkEqual(await fixture.provider.count, 1)
        await host.stopAll()
    }

    func testPlaintextIsRejectedBeforeProviderExecutionOrConversationAdmission() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host(); try await host.start(agent: fixture.agent)
        for index in 0..<3 {
            let client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: "conv_ignored_\(index)")
            await fixture.socket.push(["type": "session.message", "session_id": client.id, "handshake_id": client.handshakeID,
                "message_id": "plain-\(index)", "requester_uid": client.requester, "encrypted": false, "prompt": "Plain \(index)"])
            let error = try await fixture.socket.wait(type: "session.error", messageID: "plain-\(index)")
            checkEqual(error["error"] as? String, "post_quantum_encryption_required")
        }
        let requests = await fixture.provider.requests
        checkEqual(requests.count, 0)
        let root = host.runtimeAuditURL(agentID: fixture.agent.id).deletingLastPathComponent().appendingPathComponent(".commands-com/conversations")
        checkTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).filter(NativeFileIO.validID).isEmpty)
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: "conv_encrypted_after")
        try await client.send(prompt: "Encrypted still works", message: "encrypted", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "encrypted")
        checkEqual(await fixture.provider.count, 1)
        await host.stopAll()
    }

    func testLegacyAndUnknownHandshakeSuitesFailClosed() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host(); try await host.start(agent: fixture.agent)
        for version in [1, 2, 3] {
            let session = "downgrade-\(version)"
            await fixture.socket.push(["type": "session.handshake.request", "session_id": session,
                "handshake_id": "handshake", "protocol_version": version, "crypto_suite": "unknown",
                "client_ephemeral_public_key": Data(repeating: 1, count: 32).base64EncodedString(),
                "client_session_nonce": Data(repeating: 2, count: 16).base64EncodedString()])
            let ack = try await fixture.socket.wait(type: "session.handshake.ack", sessionID: session)
            checkEqual(ack["status"] as? String, "error")
            checkTrue((ack["error"] as? String)?.contains("post_quantum_upgrade_required") == true)
            checkTrue(ack["agent_kem_ciphertext"] == nil)
        }
        checkEqual(await fixture.provider.count, 0)
        await host.stopAll()
    }

    func testPostQuantumHandshakeRejectsNoncanonicalKeysAndNonces() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host(); try await host.start(agent: fixture.agent)
        let key = try RelayCrypto.PQPrivateKey().publicRaw.base64EncodedString()
        let nonce = Data(repeating: 0x52, count: 16).base64EncodedString()
        let inputs = [(" " + key, nonce), (key, nonce + " "), (key, ""),
            (key, Data(repeating: 1, count: 15).base64EncodedString())]
        for (index, input) in inputs.enumerated() {
            await fixture.socket.push(["type": "session.handshake.request", "session_id": "malformed-\(index)",
                "handshake_id": "handshake", "protocol_version": 2, "crypto_suite": RelayCrypto.pqSuite,
                "client_ephemeral_public_key": input.0, "client_session_nonce": input.1])
            try await fixture.socket.waitCount(type: "agent.error", count: index + 1)
        }
        checkFalse(await fixture.socket.sent.contains { $0["type"] as? String == "session.handshake.ack" })
        checkEqual(await fixture.provider.count, 0)
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: "conv_valid_after_malformed")
        try await client.send(prompt: "Valid after malformed", message: "valid", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "valid")
        checkEqual(await fixture.provider.count, 1)
        await host.stopAll()
    }

    func testConcurrentAdmissionsCannotExceedTheQueueReservationLimit() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host(); await fixture.provider.holdRuns()
        try await host.start(agent: fixture.agent)
        var clients: [NativeTestClient] = []
        for index in 0..<40 { clients.append(try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: "conv_queue_\(index)")) }
        try await withThrowingTaskGroup(of: Void.self) { group in
            for (index, original) in clients.enumerated() {
                group.addTask { var client = original; try await client.send(prompt: "Held \(index)", message: "queue-\(index)", socket: fixture.socket) }
            }
            try await group.waitForAll()
        }
        var count = 0
        for _ in 0..<500 {
            let sent = await fixture.socket.sent
            count = Set(sent.filter { ["session.progress", "session.error"].contains($0["type"] as? String ?? "") }.compactMap { $0["message_id"] as? String }).count
            if count == 40 { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        checkEqual(count, 40)
        var accepted = 0, rejected = 0
        for client in clients {
            let payloads = try await client.payloads(socket: fixture.socket)
            if payloads.contains(where: { $0["type"] as? String == "session.error" && $0["error"] as? String == "conversation_queue_full" }) { rejected += 1 }
            else if payloads.contains(where: { $0["type"] as? String == "session.progress" }) { accepted += 1 }
        }
        checkTrue(accepted <= 13); checkTrue(rejected >= 27)
        await fixture.provider.releaseRuns(); await host.stopAll()
    }

    func testTextDeltasAreAuditedBeforeDeliveryEvenWhenExecutionFails() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host(execute: { _, _, audit, progress in
            try await progress(["delta": "Partial evidence"])
            let url = await audit.url
            checkTrue(try String(contentsOf: url, encoding: .utf8).contains("Partial evidence"))
            throw CommandsError("fixture_failure")
        })
        try await host.start(agent: fixture.agent)
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: "conv_delta")
        try await client.send(prompt: "Fail after partial text", message: "turn", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.error", messageID: "turn")
        let payloads = try await client.payloads(socket: fixture.socket)
        checkTrue(payloads.contains { $0["delta"] as? String == "Partial evidence" })
        let rows = try String(contentsOf: host.runtimeAuditURL(agentID: fixture.agent.id), encoding: .utf8).split(separator: "\n").map { try NativeJSON.parse(Data($0.utf8)) as! [String: Any] }
        checkEqual(rows.filter { $0["event"] as? String == "provider_text_delta" }.count, 1)
        await host.stopAll()
    }

    func testReadmittedEvictedMessageGetsNewRequestAndResultAuditEvidence() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host(execute: { _, request, _, _ in
            if request.prompt == "Evict oldest" { throw CommandsError("fixture_failure") }
            return try await fixture.provider.run(request)
        })
        try await host.start(agent: fixture.agent)
        let conversation = "conv_eviction"
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
        for (message, prompt) in [("reused", "Original prompt"), ("newest", "Protect a newer committed result")] {
            try await client.send(prompt: prompt, message: message, socket: fixture.socket)
            _ = try await fixture.socket.wait(type: "session.result", messageID: message)
        }
        await host.stopAll()
        let recordURL = host.runtimeAuditURL(agentID: fixture.agent.id).deletingLastPathComponent().appendingPathComponent(".commands-com/conversations/\(conversation)/record.json")
        var record = try NativeFileIO.readObject(recordURL), turns = try unwrap(try NativeFileIO.readObject(recordURL)["prompt_turns"] as? [String: [String: Any]])
        for index in 0..<2046 {
            turns["failed-\(index)"] = ["state": "failed", "fingerprint": String(repeating: "a", count: 64), "updated_at": "9999-01-01", "failure": ["message": "fixture"]]
        }
        record["prompt_turns"] = turns; try NativeFileIO.writeObject(record, to: recordURL)
        let socket = NativeMockSocket(); await fixture.gateway.replaceSocket(with: socket)
        try await host.start(agent: fixture.agent)
        client = try await NativeTestClient.establish(socket: socket, identity: fixture.identity, conversation: conversation)
        try await client.send(prompt: "Evict oldest", message: "evict", socket: socket)
        _ = try await socket.wait(type: "session.error", messageID: "evict")
        try await client.send(prompt: "New prompt after eviction", message: "reused", socket: socket)
        _ = try await socket.wait(type: "session.result", messageID: "reused")
        let rows = try String(contentsOf: host.runtimeAuditURL(agentID: fixture.agent.id), encoding: .utf8).split(separator: "\n").map { try NativeJSON.parse(Data($0.utf8)) as! [String: Any] }
        let requests = rows.filter { $0["event"] as? String == "session.message.received" && $0["message_id"] as? String == "reused" }
        checkEqual(Set(requests.compactMap { $0["prompt"] as? String }), ["Original prompt", "New prompt after eviction"])
        checkEqual(Set(requests.compactMap { $0["event_id"] as? String }).count, 2)
        checkEqual(rows.filter { $0["event"] as? String == "conversation.turn_committed" && $0["message_id"] as? String == "reused" }.count, 2)
        await host.stopAll()
    }

    func testLargeWireResultsAndProgressRemainBoundedWithoutLosingDurableOutput() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        await fixture.socket.enforceGatewayFrameLimit()
        let full = String(repeating: "Large answer 😀\n", count: 150_000)
        let host = fixture.host(execute: { _, request, _, progress in
            _ = try await fixture.provider.run(request)
            // An unsupported oversized progress body must not consume a crypto
            // sequence and make the subsequent bounded delta undecipherable.
            try await progress(["custom": full])
            try await progress(["type": "delta", "delta": full])
            return NativeRunResult(text: full, model: "test-model")
        })
        try await host.start(agent: fixture.agent)
        let conversation = "conv_" + UUID().uuidString.lowercased()
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
        try await client.send(prompt: "Large answer", message: "large", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "large")
        try await client.send(prompt: "Large answer", message: "large", socket: fixture.socket)
        try await fixture.socket.waitMatchingCount(type: "session.result", messageID: "large", count: 2)
        let payloads = try await client.payloads(socket: fixture.socket)
        let results = payloads.filter { $0["type"] as? String == "session.result" }.compactMap { $0["result"] as? String }
        checkEqual(results.count, 2); checkEqual(results.first, results.last)
        checkTrue(try unwrap(results.first).hasSuffix("[provider output truncated]"))
        checkTrue(try unwrap(results.first).utf8.count <= 64 * 1024)
        checkFalse(try unwrap(results.first).contains("�"))
        checkTrue(payloads.contains { ($0["delta"] as? String)?.hasSuffix("[progress truncated]") == true })
        checkEqual(await fixture.provider.count, 1); checkFalse(await fixture.socket.isClosed)
        await host.stopAll()
        let directory = host.runtimeAuditURL(agentID: fixture.agent.id).deletingLastPathComponent()
            .appendingPathComponent(".commands-com/conversations/" + conversation)
        let record = try NativeFileIO.readObject(directory.appendingPathComponent("record.json"))
        let turn = try unwrap((record["prompt_turns"] as? [String: [String: Any]])?["large"])
        let envelope = try NativeFileIO.readObject(directory.appendingPathComponent(try unwrap(turn["outcome_ref"] as? String)))
        checkEqual((envelope["outcome"] as? [String: Any])?["result"] as? String, full)
        let audit = try String(contentsOf: host.runtimeAuditURL(agentID: fixture.agent.id)).split(separator: "\n").compactMap {
            (try? JSONSerialization.jsonObject(with: Data($0.utf8))) as? [String: Any]
        }
        checkTrue(audit.contains { $0["event"] as? String == "conversation.turn_committed" && $0["result"] as? String == full })
    }

    func testOversizedProviderResultCompletesAndReplaysWithoutRepeatingExecution() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let full = String(repeating: "😀", count: 9 * 1024 * 1024 / 4)
        let host = fixture.host(execute: { _, request, _, _ in
            let ordinary = try await fixture.provider.run(request)
            return request.prompt == "Large" ? NativeRunResult(text: full, sessionID: "large-session", model: "test-model") : ordinary
        })
        try await host.start(agent: fixture.agent)
        let conversation = "conv_" + UUID().uuidString.lowercased()
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
        try await client.send(prompt: "Large", message: "large", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "large")
        try await client.send(prompt: "Large", message: "large", socket: fixture.socket)
        try await fixture.socket.waitMatchingCount(type: "session.result", messageID: "large", count: 2)
        checkEqual(await fixture.provider.count, 1)
        let replies = try await client.payloads(socket: fixture.socket).filter { $0["message_id"] as? String == "large" && $0["type"] as? String == "session.result" }
        checkEqual(replies.first?["result"] as? String, replies.last?["result"] as? String)
        checkTrue((replies.first?["result"] as? String)?.hasSuffix("[provider output truncated]") == true)
        try await client.send(prompt: "Continue", message: "next", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "next")
        checkEqual(await fixture.provider.count, 2)
        await host.stopAll()
        let directory = host.runtimeAuditURL(agentID: fixture.agent.id).deletingLastPathComponent().appendingPathComponent(".commands-com/conversations/" + conversation)
        let record = try NativeFileIO.readObject(directory.appendingPathComponent("record.json"))
        let reference = try unwrap((record["prompt_turns"] as? [String: [String: Any]])?["large"]?["outcome_ref"] as? String)
        let outcome = try unwrap(try NativeFileIO.readObject(directory.appendingPathComponent(reference), maxBytes: 64 * 1024 * 1024)["outcome"] as? [String: Any])
        let retained = try unwrap(outcome["result"] as? String)
        checkTrue(retained.utf8.count <= 8 * 1024 * 1024); checkFalse(retained.contains("�"))
        checkTrue(retained.hasSuffix("[provider output truncated]"))
        checkEqual((outcome["output_truncation"] as? [String: Any])?["original_utf8_bytes"] as? Int, full.utf8.count)
    }

    func testOversizedFreshAndPreviouslyCommittedCompactionRemainUsable() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let summary = String(repeating: "Summary 😀\n", count: 30_000)
        checkTrue(summary.utf8.count > 300 * 1024)
        let host = fixture.host(execute: { _, request, _, _ in
            let ordinary = try await fixture.provider.run(request)
            return request.allowToolUse == false ? NativeRunResult(text: summary, sessionID: "summarizer-only-session", model: "test-model") : ordinary
        })
        let root = host.runtimeAuditURL(agentID: fixture.agent.id).deletingLastPathComponent().appendingPathComponent(".commands-com/conversations")
        let legacy = "conv_legacy_compact", fresh = "conv_fresh_compact"
        let store = NativeConversationStore(root: root)
        _ = try await store.bind(id: legacy, requesterID: "user-1", deviceID: fixture.agent.id,
            cwd: fixture.workspace.path, provider: fixture.agent.provider.runtimeID, model: fixture.agent.model)
        let fingerprint = AuditStore.digest(try JSONSerialization.data(withJSONObject: ["kind": "compact", "prompt": "", "requester": "user-1", "attachments": []], options: [.sortedKeys]))
        _ = try await store.begin(conversationID: legacy, messageID: "legacy-compact", fingerprint: fingerprint, prompt: "")
        try await store.commit(conversationID: legacy, messageID: "legacy-compact", result: .init(text: summary, model: "test-model"))
        try await store.close()
        try await host.start(agent: fixture.agent)
        var legacyClient = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: legacy)
        try await legacyClient.sendControl(kind: "compact", message: "legacy-compact", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.control", messageID: "legacy-compact")
        checkEqual(await fixture.provider.count, 0)
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: fresh)
        for number in 1...2 {
            try await client.send(prompt: "Prior \(number)", message: "prior-\(number)", socket: fixture.socket)
            _ = try await fixture.socket.wait(type: "session.result", messageID: "prior-\(number)")
        }
        try await client.sendControl(kind: "compact", message: "fresh-compact", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.control", messageID: "fresh-compact")
        try await client.sendControl(kind: "compact", message: "fresh-compact", socket: fixture.socket)
        try await fixture.socket.waitMatchingCount(type: "session.control", messageID: "fresh-compact", count: 2)
        checkEqual(await fixture.provider.count, 3)
        for conversation in [legacy, fresh] {
            let record = try NativeFileIO.readObject(root.appendingPathComponent(conversation + "/record.json"))
            let retained = try unwrap(record["pending_context_summary"] as? String)
            checkTrue(retained.utf8.count <= 256 * 1024); checkFalse(retained.contains("�"))
            checkTrue(retained.hasSuffix("[compaction summary truncated]")); checkEqual(record["compactions_count"] as? Int, 1)
            if conversation == fresh {
                let reference = try unwrap((record["prompt_turns"] as? [String: [String: Any]])?["fresh-compact"]?["outcome_ref"] as? String)
                let outcome = try unwrap(try NativeFileIO.readObject(root.appendingPathComponent(conversation + "/" + reference))["outcome"] as? [String: Any])
                checkTrue(outcome["session_id"] is NSNull)
            }
        }
        let controls = try await client.payloads(socket: fixture.socket).filter { $0["kind"] as? String == "compact.result" }
        checkTrue(controls.allSatisfy { ($0["post_tokens"] as? Int ?? Int.max) <= 256 * 1024 / 4 })
        try await client.send(prompt: "After compaction", message: "after", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "after")
        checkEqual(await fixture.provider.count, 4)
        await host.stopAll()
    }

    func testWireAndHistoryProjectionsAccountForJSONEscaping() throws {
        let text = String(repeating: "\u{1}😀", count: 100_000)
        let wire = try NativeRelayHost.wireProjection(["type": "session.result", "result": text])
        checkTrue(try JSONSerialization.data(withJSONObject: wire).count <= 256 * 1024)
        checkTrue((wire["result"] as? String)?.hasSuffix("[provider output truncated]") == true)
        checkFalse((wire["result"] as? String)?.contains("�") == true)
        let history = try NativeRelayHost.historyProjection(["seq": 17, "role": "assistant", "text": text])
        checkEqual(history["seq"] as? Int, 17)
        checkTrue(try JSONSerialization.data(withJSONObject: history).count <= 240 * 1024)
        checkTrue((history["text"] as? String)?.hasSuffix("[transcript entry truncated]") == true)
    }

    func testHistoryCursorAdvancesPastAnOversizedEntry() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        await fixture.socket.enforceGatewayFrameLimit()
        let full = String(repeating: "x", count: 300_000)
        let host = fixture.host(execute: { _, request, _, _ in
            NativeRunResult(text: request.prompt == "Large" ? full : "Small", sessionID: "history-session", model: "test-model")
        })
        try await host.start(agent: fixture.agent)
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity,
            conversation: "conv_" + UUID().uuidString.lowercased())
        for prompt in ["Large", "Small"] {
            try await client.send(prompt: prompt, message: prompt, socket: fixture.socket)
            _ = try await fixture.socket.wait(type: "session.result", messageID: prompt)
        }
        try await client.sendControl(kind: "history.request", message: "history", socket: fixture.socket, fields: ["after_seq": 1])
        _ = try await fixture.socket.wait(type: "session.control", messageID: "history")
        let history = try unwrap(try await client.payloads(socket: fixture.socket).last { $0["kind"] as? String == "history" })
        let entries = try unwrap(history["entries"] as? [[String: Any]])
        checkEqual(entries.compactMap { $0["seq"] as? Int }, [2, 3, 4])
        checkTrue((entries.first?["text"] as? String)?.hasSuffix("[transcript entry truncated]") == true)
        checkEqual(history["next_after_seq"] as? Int, 4); checkEqual(history["has_more"] as? Bool, false)
        await host.stopAll()
    }

    func testMissingSessionRecoveryPreservesAcceptedPromptWithinPolicyBudget() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        var agent = fixture.agent; agent.provider = .claude; agent.permissionProfileID = "dev-safe"
        let host = fixture.host(execute: { profile, request, _, _ in
            if let violation = profile.policy.promptViolation(request.prompt) { throw CommandsError(violation) }
            return try await fixture.provider.run(request)
        })
        try await host.start(agent: agent)
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity,
            conversation: "conv_" + UUID().uuidString.lowercased())
        try await client.send(prompt: String(repeating: "Prior context ", count: 2000), message: "prior", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "prior")
        await fixture.provider.invalidateResumeOnce()
        let current = String(repeating: "Current 😀 ", count: 8000).trimmingCharacters(in: .whitespacesAndNewlines)
        try await client.send(prompt: current, message: "current", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "current")
        let recovered = try unwrap(await fixture.provider.requests.last)
        checkEqual(recovered.resumeSessionID, nil); checkTrue(recovered.prompt.hasSuffix(current))
        checkTrue(recovered.prompt.contains("Prior context")); checkTrue(recovered.prompt.utf16.count <= 96_000)
        await host.stopAll()
    }

    func testCompactionRejectsAnEarlierRunningTurnWithoutDurableAdmission() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        await fixture.provider.holdRuns()
        let host = fixture.host(); try await host.start(agent: fixture.agent)
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity,
            conversation: "conv_" + UUID().uuidString.lowercased())
        try await client.send(prompt: "Running", message: "running", socket: fixture.socket)
        try await fixture.provider.waitForRun()
        try await client.sendControl(kind: "compact", message: "compact", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.error", messageID: "compact")
        let error = try await client.payloads(socket: fixture.socket).last { $0["message_id"] as? String == "compact" }
        checkEqual(error?["error"] as? String, "conversation_busy")
        await fixture.provider.releaseRuns()
        _ = try await fixture.socket.wait(type: "session.result", messageID: "running")
        try await client.send(prompt: "Second", message: "second", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "second")
        // Same compact ID is retryable after the earlier turn finishes.
        try await client.sendControl(kind: "compact", message: "compact", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.control", messageID: "compact")
        checkEqual(await fixture.provider.count, 3)
        await host.stopAll()
    }

    func testCompactionSnapshotExcludesLaterPromptsWhileWaitingForGlobalCapacity() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host(); try await host.start(agent: fixture.agent)
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity,
            conversation: "conv_" + UUID().uuidString.lowercased())
        for index in 0..<2 {
            try await client.send(prompt: "Prior \(index)", message: "prior-\(index)", socket: fixture.socket)
            _ = try await fixture.socket.wait(type: "session.result", messageID: "prior-\(index)")
        }
        await fixture.provider.holdRuns()
        for index in 0..<3 {
            var other = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity,
                conversation: "conv_" + UUID().uuidString.lowercased())
            try await other.send(prompt: "Held \(index)", message: "held-\(index)", socket: fixture.socket)
        }
        try await fixture.provider.waitForCount(5)
        try await client.sendControl(kind: "compact", message: "compact", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.progress", messageID: "compact")
        try await client.send(prompt: "FUTURE_REQUEST", message: "future", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.progress", messageID: "future")
        await fixture.provider.releaseRuns()
        _ = try await fixture.socket.wait(type: "session.result", messageID: "future")
        let requests = await fixture.provider.requests
        let compact = try unwrap(requests.first { $0.allowToolUse == false })
        checkTrue(compact.prompt.contains("Prior 0")); checkFalse(compact.prompt.contains("FUTURE_REQUEST"))
        let future = try unwrap(requests.last { $0.prompt.contains("FUTURE_REQUEST") })
        checkEqual(future.prompt.components(separatedBy: "FUTURE_REQUEST").count - 1, 1)
        await host.stopAll()
    }

    func testProviderTimeoutsPreserveExistingDefaultsAndCallerBudget() {
        let defaults: [(LocalProvider, Double)] = [(.claude, 3600), (.claudeCLI, 1800), (.codex, 1800), (.gemini, 1800), (.ollama, 120)]
        for (provider, seconds) in defaults {
            let budget = NativeRelayHost.timeouts(provider: provider, providerConfig: [:], payload: [:])
            checkEqual(budget.queue, 3600); checkEqual(budget.execution, seconds)
        }
        checkEqual(NativeRelayHost.timeouts(provider: .codex, providerConfig: ["timeoutMs": "2400000"], payload: [:]).execution, 2400)
        checkEqual(NativeRelayHost.timeouts(provider: .codex, providerConfig: ["timeoutMs": "9999999"], payload: [:]).execution, 3600)
        for key in ["timeout_ms", "timeoutMs"] {
            let budget = NativeRelayHost.timeouts(provider: .claude, providerConfig: [:], payload: [key: 6000])
            checkEqual(budget.queue, 6); checkEqual(budget.execution, 6)
        }
        checkEqual(NativeRelayHost.timeouts(provider: .claude, providerConfig: [:], payload: ["timeout_ms": false]).execution, 3600)
        checkEqual(NativeRelayHost.timeouts(provider: .claude, providerConfig: [:], payload: [:], kind: "compact").execution, 600)
    }
    func testNativeHostingRegistersIdentityAndUsesAuthenticatedWebSocket() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host()
        try await host.start(agent: fixture.agent)
        checkEqual((await host.runningAgentIDs()), [fixture.agent.id])
        let request = try unwrap(await fixture.gateway.socketRequests.first)
        checkEqual(request.url?.scheme, "wss")
        checkEqual(request.url?.path, "/gateway/v1/agent/connect")
        checkEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer native-test-token")
        checkEqual(request.value(forHTTPHeaderField: "X-Device-Id"), fixture.agent.id)
        let registration = try unwrap(await fixture.gateway.requests.first)
        checkEqual(registration.0, "/gateway/v1/devices/native-device/identity-key")
        checkEqual(registration.1, "PUT")
        checkEqual(registration.2?["public_key"] as? String, fixture.identity.publicRaw.base64EncodedString())
        let events = try await fixture.audit.recent()
        checkTrue(events.contains { $0.kind == "agent.started" })
        await host.stopAll()
        checkTrue((await host.runningAgentIDs()).isEmpty)
        let log = try String(contentsOf: fixture.audit.fileURL)
        checkFalse(log.contains("native-test-token"))
    }

    func testExistingDeviceIDReachesRawGatewayRouteUnchanged() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        var agent = fixture.agent
        agent.id = "dev_0123456789abcdef0123456789abcdef"
        let expectedID = agent.id
        let baseURL = URL(string: "https://gateway.example/proxy%20root/")!
        let host = CommandsRuntimeHost(gatewayURL: baseURL, audit: fixture.audit,
            rootDirectory: fixture.root.appendingPathComponent("runtime"), tokenProvider: { _ in "native-test-token" },
            http: { path, method, body in
                // Apply the real HTTP client's URL builder before emulating the
                // gateway's raw route-param validation. The old mock stopped
                // at the path string and missed the live registration failure.
                let url = try GatewayEndpoint.url(baseURL: baseURL, path: path)
                let rawPath = try unwrap(URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath)
                let device = rawPath.split(separator: "/").dropLast().last.map(String.init)
                guard device == expectedID else { throw CommandsError("Commands.com (400): invalid device_id") }
                return try await fixture.gateway.request(path, method, body)
            }, socketFactory: { await fixture.gateway.open($0, socket: fixture.socket) },
            execute: { _, request, _, _ in try await fixture.provider.run(request) }, identityProvider: { _, _ in fixture.identity })
        try await host.start(agent: agent)
        checkTrue(await host.runningAgentIDs().contains(expectedID))
        let request = try unwrap(await fixture.gateway.socketRequests.first)
        let components = try unwrap(URLComponents(url: try unwrap(request.url), resolvingAgainstBaseURL: false))
        checkEqual(components.percentEncodedPath, "/proxy%20root/gateway/v1/agent/connect")
        checkEqual(components.queryItems?.first { $0.name == "device_id" }?.value, expectedID)
        await host.stopAll()
    }

    func testEncryptedHandshakeDurableExecutionRetryAndConversationResume() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host(); try await host.start(agent: fixture.agent)
        let conversation = "conv_" + UUID().uuidString.lowercased()
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
        try await client.send(prompt: "First request", message: "message-1", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "message-1")
        let response = try await client.payloads(socket: fixture.socket).last { $0["type"] as? String == "session.result" }
        checkEqual(response?["result"] as? String, "Answer: First request")
        try await client.send(prompt: "First request", message: "message-1", socket: fixture.socket)
        try await fixture.socket.waitCount(type: "session.result", count: 2)
        checkEqual(await fixture.provider.count, 1)
        try await client.send(prompt: "Changed request", message: "message-1", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.error", messageID: "message-1")
        checkEqual(await fixture.provider.count, 1)
        // A new encrypted session resumes only the same requester-owned conversation.
        var second = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
        try await second.send(prompt: "Follow-up", message: "message-2", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "message-2")
        let runs = await fixture.provider.requests
        checkEqual(runs.count, 2)
        checkEqual(runs[1].resumeSessionID, "provider-session")
        checkEqual(runs[1].cwd, fixture.workspace.path)
        await host.stopAll()
        let runtimeLog = try String(contentsOf: host.runtimeAuditURL(agentID: fixture.agent.id))
        checkTrue(runtimeLog.contains("session.message.received"))
        checkTrue(runtimeLog.contains("conversation.turn_committed"))
        checkFalse(runtimeLog.contains("native-test-token"))
        let received = try unwrap(runtimeLog.split(separator: "\n").compactMap {
            (try? JSONSerialization.jsonObject(with: Data($0.utf8))) as? [String: Any]
        }.first { $0["event"] as? String == "session.message.received" })
        checkEqual(received["requester_email"] as? String, "user-1@example.test")
        checkEqual((received["requester"] as? [String: Any])?["display_name"] as? String, "Fixture User")
        checkEqual(received["received_at"] as? String, "2026-11-06T12:00:00Z")
    }

    func testAuthenticationContextAndRequesterBindingCannotBeChangedByFrames() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host(); try await host.start(agent: fixture.agent)
        let conversation = "conv_" + UUID().uuidString.lowercased()
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
        try await client.send(prompt: "Wrong context", message: "bad-context", socket: fixture.socket, innerSessionID: "another-session")
        _ = try await fixture.socket.wait(type: "session.error", messageID: "bad-context")
        checkEqual(await fixture.provider.count, 0)
        try await client.send(prompt: "Allowed", message: "good", socket: fixture.socket, cwd: "/")
        _ = try await fixture.socket.wait(type: "session.result", messageID: "good")
        checkEqual(await fixture.provider.requests.first?.cwd, fixture.workspace.path)
        var foreign = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation, requester: "other-user")
        try await foreign.send(prompt: "Steal context", message: "foreign", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.error", messageID: "foreign")
        checkEqual(await fixture.provider.count, 1)
        await host.stopAll()
    }

    func testCancellationReachesProviderAndDurableRetryDoesNotExecuteAgain() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        await fixture.provider.setSlow()
        let host = fixture.host(); try await host.start(agent: fixture.agent)
        let conversation = "conv_" + UUID().uuidString.lowercased()
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
        try await client.send(prompt: "Long request", message: "cancelled-turn", socket: fixture.socket)
        try await fixture.provider.waitForRun()
        await fixture.socket.push(["type": "session.cancel", "session_id": client.id, "handshake_id": client.handshakeID])
        _ = try await fixture.socket.wait(type: "session.cancelled")
        try await fixture.provider.waitForCancellation()
        var retry = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
        try await retry.send(prompt: "Long request", message: "cancelled-turn", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.error", messageID: "cancelled-turn")
        checkEqual(await fixture.provider.count, 1)
        await host.stopAll()
    }

    func testFailedProgressRetiresSocketWithoutCancellingDurableProviderOutcome() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let replacement = NativeMockSocket()
        await fixture.gateway.replaceSocket(with: replacement)
        let host = fixture.host(execute: { _, request, _, progress in
            let result = try await fixture.provider.run(request)
            // Fail only the provider delta, after the queued/running frames.
            // receive() stays blocked until the host actively closes this socket.
            await fixture.socket.failNextSend(type: "session.progress")
            try await progress(["delta": "Provider completed its side effect"])
            try Task.checkCancellation()
            return result
        })
        try await host.start(agent: fixture.agent)
        let conversation = "conv_" + UUID().uuidString.lowercased()
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
        try await client.send(prompt: "Complete exactly once", message: "turn", socket: fixture.socket)
        _ = try await replacement.wait(type: "agent.hello")
        checkTrue(await fixture.socket.isClosed)
        checkEqual(await fixture.gateway.socketRequests.count, 2)
        var retry = try await NativeTestClient.establish(socket: replacement, identity: fixture.identity, conversation: conversation)
        try await retry.send(prompt: "Complete exactly once", message: "turn", socket: replacement)
        _ = try await replacement.wait(type: "session.result", messageID: "turn")
        checkEqual(await fixture.provider.count, 1)
        let result = try await retry.payloads(socket: replacement).last { $0["type"] as? String == "session.result" }
        checkEqual(result?["result"] as? String, "Answer: Complete exactly once")
        await host.stopAll()
        let events = try String(contentsOf: host.runtimeAuditURL(agentID: fixture.agent.id)).split(separator: "\n").compactMap {
            (try? JSONSerialization.jsonObject(with: Data($0.utf8))) as? [String: Any]
        }
        checkEqual(events.filter { $0["event"] as? String == "conversation.turn_committed" }.count, 1)
        checkEqual(events.filter { $0["event"] as? String == "runtime.disconnected" }.count, 1)
    }

    func testStalledHandshakeDoesNotBlockOtherSessionCancellationOrHeartbeat() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        await fixture.provider.setSlow()
        let host = fixture.host(); try await host.start(agent: fixture.agent)
        var active = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity,
            conversation: "conv_" + UUID().uuidString.lowercased())
        try await active.send(prompt: "Running work", message: "active-turn", socket: fixture.socket)
        try await fixture.provider.waitForRun()
        await fixture.gateway.holdAcknowledgements()
        let pendingID = UUID().uuidString.lowercased(), handshakeID = UUID().uuidString.lowercased()
        let key = try RelayCrypto.PQPrivateKey()
        await fixture.socket.push(["type": "session.handshake.request", "session_id": pendingID, "handshake_id": handshakeID,
            "protocol_version": 2, "crypto_suite": RelayCrypto.pqSuite,
            "client_ephemeral_public_key": key.publicRaw.base64EncodedString(),
            "client_session_nonce": Data(repeating: 0x52, count: 16).base64EncodedString(), "requester_uid": "user-1"])
        try await fixture.gateway.waitForBlockedAcknowledgement()
        await fixture.socket.push(["type": "session.message", "session_id": pendingID, "handshake_id": handshakeID,
            "message_id": "pending-turn", "prompt": "Must wait for its handshake", "requester_uid": "user-1", "encrypted": false])
        await fixture.socket.push(["type": "ping"])
        await fixture.socket.push(["type": "session.cancel", "session_id": active.id, "handshake_id": active.handshakeID])
        _ = try await fixture.socket.wait(type: "heartbeat")
        try await fixture.provider.waitForCancellation()
        _ = try await fixture.socket.wait(type: "session.cancelled", sessionID: active.id)
        checkEqual(await fixture.provider.count, 1, file: #filePath, line: #line)
        await fixture.gateway.releaseAcknowledgements()
        _ = try await fixture.socket.wait(type: "session.handshake.ack", sessionID: pendingID)
        _ = try await fixture.socket.wait(type: "session.error", messageID: "pending-turn")
        checkEqual(await fixture.provider.count, 1)
        await host.stopAll()
    }

    func testToolActivityAuditFailureRemainsFatalBeforeProgressDelivery() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let command = fixture.root.appendingPathComponent("fixture-provider")
        try #"""
        #!/usr/bin/python3
        import json,sys,time
        sys.stdin.read()
        print(json.dumps({'type':'assistant','message':{'content':[{'type':'tool_use','name':'Read','input':{'path':'x'*16000}}]}}),flush=True)
        time.sleep(10)
        print(json.dumps({'type':'result','result':'Must not complete'}),flush=True)
        """#.write(to: command, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: command.path)
        let boundedAudit = NativeRuntimeAudit(url: fixture.root.appendingPathComponent("provider-audit.log"), maxBytes: 4096)
        let host = fixture.host(execute: { profile, request, _, progress in
            _ = try await fixture.provider.run(request)
            return try await NativeProviderRunner().run(profile: profile, request: request, audit: boundedAudit, onProgress: progress)
        })
        var agent = fixture.agent; agent.provider = .claudeCLI; agent.executable = command.path
        try await host.start(agent: agent)
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity,
            conversation: "conv_" + UUID().uuidString.lowercased())
        try await client.send(prompt: "Audit must precede delivery", message: "turn", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.error", messageID: "turn")
        let payloads = try await client.payloads(socket: fixture.socket)
        checkFalse(payloads.contains { $0["type"] as? String == "session.result" || $0["activity"] != nil })
        let providerLog = try String(contentsOf: fixture.root.appendingPathComponent("provider-audit.log"))
        checkTrue(providerLog.contains("provider_start"))
        checkFalse(providerLog.contains("tool_activity_observed"))
        try await client.send(prompt: "Audit must precede delivery", message: "turn", socket: fixture.socket)
        try await fixture.socket.waitMatchingCount(type: "session.error", messageID: "turn", count: 2)
        checkEqual(await fixture.provider.count, 1)
        await host.stopAll()
    }

    func testManagedReconnectCannotBeReplacedByStart() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let replacement = NativeMockSocket()
        await fixture.gateway.replaceSocket(with: replacement)
        await fixture.provider.holdRuns()
        let host = fixture.host(); try await host.start(agent: fixture.agent)
        let conversation = "conv_" + UUID().uuidString.lowercased()
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
        try await client.send(prompt: "Keep admitted work", message: "turn", socket: fixture.socket)
        try await fixture.provider.waitForRun()
        await fixture.socket.close()
        for _ in 0..<50 {
            if await host.runningAgentIDs().isEmpty { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        let state = await host.hostingState()
        checkEqual(state.managedIDs, [fixture.agent.id]); checkTrue(state.connectedIDs.isEmpty)
        try await host.start(agent: fixture.agent)
        checkEqual(await fixture.gateway.socketRequests.count, 1)
        checkEqual(await host.managedAgentIDs(), [fixture.agent.id])
        await fixture.provider.releaseRuns()
        _ = try await replacement.wait(type: "agent.hello")
        var retry = try await NativeTestClient.establish(socket: replacement, identity: fixture.identity, conversation: conversation)
        try await retry.send(prompt: "Keep admitted work", message: "turn", socket: replacement)
        _ = try await replacement.wait(type: "session.result", messageID: "turn")
        checkEqual(await fixture.provider.count, 1)
        await host.stopAll()
    }

    func testStopIsIdempotentAndDoesNotAuditPhantomRuntimes() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host()
        await host.stop(id: fixture.agent.id)
        checkTrue(try await fixture.audit.recent().isEmpty)
        try await host.start(agent: fixture.agent)
        await host.stop(id: fixture.agent.id)
        await host.stop(id: fixture.agent.id)
        await host.stopAll()
        checkEqual(try await fixture.audit.recent().filter { $0.kind == "agent.stopped" }.count, 1)
    }

    func testMenuAuditFailurePreventsRegistrationAndRuntimeAuditFailurePreventsHandshake() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let unavailable = AuditStore(fileURL: fixture.root.appendingPathComponent("blocked.jsonl"), maxBytes: 1)
        let host = fixture.host(audit: unavailable)
        do { try await host.start(agent: fixture.agent); XCTFail("Hosting must require durable audit") } catch {}
        checkTrue(await fixture.gateway.requests.isEmpty)
        let profile = try NativeAgentProfile.load(agent: fixture.agent, profileRoot: fixture.root.appendingPathComponent("direct"))
        let badAudit = NativeRuntimeAudit(url: fixture.root.appendingPathComponent("blocked.log"), maxBytes: 1)
        let relay = NativeRelayHost(profile: profile, gatewayURL: URL(string: "https://gateway.example")!, identity: fixture.identity,
            audit: badAudit, conversations: NativeConversationStore(root: fixture.root.appendingPathComponent("conversations"), audit: badAudit),
            tokenProvider: { _ in "test" }, http: { _,_,_ in Data() }, socketFactory: { _ in fixture.socket },
            execute: { _,_,_,_ in XCTFail("Must not run a provider"); throw CancellationError() })
        do { try await relay.start(); XCTFail("Runtime audit failure must stop hosting") } catch {}
        checkFalse(await relay.isConnected)
        await relay.stop()
    }

    func testNativeUploadsValidateHashesOwnershipAndInlineContent() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        var agent = fixture.agent; agent.provider = .ollama
        let profile = try NativeAgentProfile.load(agent: agent, profileRoot: fixture.root.appendingPathComponent("upload-profile"))
        let uploads = NativeRelayUploads(profile: profile, audit: NativeRuntimeAudit(url: fixture.root.appendingPathComponent("uploads.log")))
        let conversation = "conv_" + UUID().uuidString.lowercased(), upload = "up_" + UUID().uuidString.lowercased()
        let data = Data("A useful project note.".utf8)
        let metadata: [String: Any] = ["upload_id": upload, "name": "notes.txt", "mime": "text/plain", "size": data.count,
            "sha256": AuditStore.digest(data), "total_chunks": 1, "chunk_size": 1024]
        let begin = try await uploads.handle(kind: "attachment.begin", conversationID: conversation, requesterID: "user-1", payload: metadata, messageID: "begin")
        checkEqual(begin["status"] as? String, "receiving")
        do {
            _ = try await uploads.handle(kind: "attachment.chunk", conversationID: conversation, requesterID: "other", payload: ["upload_id": upload,"index": 0,"data_b64": data.base64EncodedString()], messageID: "bad")
            XCTFail("Upload ownership must be bound")
        } catch {}
        let complete = try await uploads.handle(kind: "attachment.chunk", conversationID: conversation, requesterID: "user-1",
            payload: ["upload_id": upload,"index": 0,"data_b64": data.base64EncodedString()], messageID: "complete")
        checkEqual(complete["status"] as? String, "complete")
        let attached = try await uploads.resolve(conversationID: conversation, references: [["upload_id": upload]])
        checkTrue(attached.prompt.contains("A useful project note.")); checkTrue(attached.directories.isEmpty)
        do {
            _ = try await uploads.handle(kind: "attachment.begin", conversationID: "../escape", requesterID: "user-1", payload: metadata, messageID: "escape")
            XCTFail("Remote identifiers must not traverse paths")
        } catch {}
    }

    func testConversationControlsCompactionAndMissingProviderSessionRecovery() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host(); try await host.start(agent: fixture.agent)
        let conversation = "conv_" + UUID().uuidString.lowercased()
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
        for index in 1...2 {
            try await client.send(prompt: "Turn \(index)", message: "turn-\(index)", socket: fixture.socket)
            _ = try await fixture.socket.wait(type: "session.result", messageID: "turn-\(index)")
        }
        await fixture.provider.invalidateResumeOnce()
        try await client.send(prompt: "Recover context", message: "recovery", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "recovery")
        let recovered = try unwrap(await fixture.provider.requests.last)
        checkEqual(recovered.resumeSessionID, nil)
        checkTrue(recovered.prompt.contains("Turn 1")); checkTrue(recovered.prompt.contains("Recover context"))
        try await client.sendControl(kind: "history.request", message: "history", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.control", messageID: "history")
        let history = try await client.payloads(socket: fixture.socket).last { $0["kind"] as? String == "history" }
        checkEqual((history?["entries"] as? [[String: Any]])?.count, 6)
        checkEqual((history?["record"] as? [String: Any])?["message_count"] as? Int, 3)
        try await client.sendControl(kind: "compact", message: "compact", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.control", messageID: "compact")
        let compactRequest = try unwrap(await fixture.provider.requests.last)
        checkEqual(compactRequest.allowToolUse, false)
        checkEqual(compactRequest.resumeSessionID, nil)
        let runs = await fixture.provider.count
        try await client.sendControl(kind: "compact", message: "compact", socket: fixture.socket)
        try await fixture.socket.waitMatchingCount(type: "session.control", messageID: "compact", count: 2)
        checkEqual(await fixture.provider.count, runs)
        try await client.send(prompt: "After compaction", message: "after", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "after")
        let after = try unwrap(await fixture.provider.requests.last)
        checkEqual(after.resumeSessionID, nil)
        checkTrue(after.prompt.contains("Prior conversation context:"))
        await host.stopAll()
    }

    func testCrashPendingOutcomeIsExplicitAndNeverRunsAgain() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host()
        let conversation = "conv_" + UUID().uuidString.lowercased()
        let root = host.runtimeAuditURL(agentID: fixture.agent.id).deletingLastPathComponent().appendingPathComponent(".commands-com/conversations")
        let store = NativeConversationStore(root: root)
        _ = try await store.bind(id: conversation, requesterID: "user-1", deviceID: fixture.agent.id,
            cwd: fixture.workspace.path, provider: fixture.agent.provider.runtimeID, model: fixture.agent.model)
        let fingerprint = AuditStore.digest(try JSONSerialization.data(withJSONObject: ["kind": "prompt", "prompt": "Uncertain side effect", "requester": "user-1", "attachments": []], options: [.sortedKeys]))
        _ = try await store.begin(conversationID: conversation, messageID: "ambiguous", fingerprint: fingerprint, prompt: "Uncertain side effect")
        try await store.close()
        try await host.start(agent: fixture.agent)
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
        try await client.send(prompt: "Uncertain side effect", message: "ambiguous", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.error", messageID: "ambiguous")
        let error = try await client.payloads(socket: fixture.socket).last { $0["type"] as? String == "session.error" }
        checkEqual(error?["error"] as? String, "conversation_outcome_unknown")
        checkEqual(await fixture.provider.count, 0)
        await host.stopAll()
    }

    func testModelAndProviderChangesHandOffPriorConversationExactlyOnce() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host(); var agent = fixture.agent
        try await host.start(agent: agent)
        let conversation = "conv_" + UUID().uuidString.lowercased()
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
        try await client.send(prompt: "Remember the project codename Orion", message: "first", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "first")
        checkEqual(await fixture.provider.requests.first?.prompt, "Remember the project codename Orion")
        for (index, provider) in [LocalProvider.codex, .gemini].enumerated() {
            await host.stopAll()
            if index == 0 { agent.model = "changed-model" }
            agent.provider = provider
            let socket = NativeMockSocket(); await fixture.gateway.replaceSocket(with: socket)
            try await host.start(agent: agent)
            var followup = try await NativeTestClient.establish(socket: socket, identity: fixture.identity, conversation: conversation)
            let prompt = "Continue after change \(index)"
            try await followup.send(prompt: prompt, message: "changed-\(index)", socket: socket)
            _ = try await socket.wait(type: "session.result", messageID: "changed-\(index)")
            let request = try unwrap(await fixture.provider.requests.last)
            checkEqual(request.resumeSessionID, nil)
            checkTrue(request.prompt.contains("Prior conversation context:"))
            checkTrue(request.prompt.contains("project codename Orion"))
            checkEqual(request.prompt.components(separatedBy: prompt).count - 1, 1)
            checkEqual(request.cwd, fixture.workspace.path)
        }
        await host.stopAll()
    }

    func testHistoryHandoffPreservesCurrentPromptWithinUTF16PolicyBudget() {
        let prompt = String(repeating: "Current request. ", count: 5000)
        let context = String(repeating: "Prior context 😀 ", count: 6000)
        let handoff = NativeRelayHost.contextHandoff(context, prompt: prompt, maximumUTF16: 96_000)
        checkTrue(handoff.hasSuffix(prompt)); checkTrue(handoff.contains("Prior context"))
        checkTrue(handoff.utf16.count <= 96_000); checkFalse(handoff.contains("�"))
        checkEqual(NativeRelayHost.contextHandoff(context, prompt: prompt, maximumUTF16: prompt.utf16.count), prompt)
    }

    func testLargeRecentAnswersPreserveBoundedHistoryAfterModelChangeAndInvalidResume() async throws {
        for changeModel in [true, false] {
            let fixture = try NativeHostFixture(); defer { fixture.remove() }
            var agent = fixture.agent; agent.provider = .claude; agent.permissionProfileID = "dev-safe"
            let host = fixture.host(execute: { profile, request, _, _ in
                if let violation = profile.policy.promptViolation(request.prompt) { throw CommandsError(violation) }
                let result = try await fixture.provider.run(request)
                guard request.prompt.hasPrefix("USER_MARKER") else { return result }
                return NativeRunResult(text: "ASSISTANT_MARKER " + String(repeating: "😀", count: 17_500),
                    sessionID: result.sessionID, model: result.model)
            })
            try await host.start(agent: agent)
            let conversation = "conv_" + UUID().uuidString.lowercased()
            var socket = fixture.socket
            var client = try await NativeTestClient.establish(socket: socket, identity: fixture.identity, conversation: conversation)
            for index in 0..<4 {
                try await client.send(prompt: "USER_MARKER \(index): remember this", message: "prior-\(index)", socket: socket)
                _ = try await socket.wait(type: "session.result", messageID: "prior-\(index)")
            }
            if changeModel {
                await host.stopAll()
                socket = NativeMockSocket(); await fixture.gateway.replaceSocket(with: socket)
                agent.model = "changed-model"
                try await host.start(agent: agent)
                client = try await NativeTestClient.establish(socket: socket, identity: fixture.identity, conversation: conversation)
            } else { await fixture.provider.invalidateResumeOnce() }
            let current = ("Current request: " + String(repeating: "Current 😀 ", count: 4000)).trimmingCharacters(in: .whitespacesAndNewlines)
            try await client.send(prompt: current, message: "followup", socket: socket)
            _ = try await socket.wait(type: "session.result", messageID: "followup")
            let recovered = try unwrap(await fixture.provider.requests.last)
            checkEqual(recovered.resumeSessionID, nil)
            checkTrue(recovered.prompt.contains("USER_MARKER 3")); checkTrue(recovered.prompt.contains("ASSISTANT_MARKER"))
            checkTrue(recovered.prompt.contains("[earlier message truncated]")); checkFalse(recovered.prompt.contains("�"))
            checkTrue(recovered.prompt.utf16.count <= 96_000)
            checkTrue(recovered.prompt.hasSuffix(current))
            checkEqual(recovered.prompt.components(separatedBy: current).count - 1, 1)
            let context = try unwrap(recovered.prompt.components(separatedBy: "\n\nCurrent request:\n").first)
            checkTrue(context.utf8.count <= 64 * 1024 + "Prior conversation context:\n".utf8.count)
            await host.stopAll()
        }
    }

    func testPrunedCurrentPromptCannotHandOffFutureQueuedRequests() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let root = fixture.root.appendingPathComponent("handoff-conversations")
        let store = NativeConversationStore(root: root)
        let conversation = "conv_" + UUID().uuidString.lowercased()
        _ = try await store.bind(id: conversation, requesterID: "user-1", deviceID: fixture.agent.id,
            cwd: fixture.workspace.path, provider: "codex_cli", model: "test-model")
        let fingerprint = String(repeating: "a", count: 64)
        _ = try await store.begin(conversationID: conversation, messageID: "earlier", fingerprint: fingerprint, prompt: "Earlier context")
        try await store.commit(conversationID: conversation, messageID: "earlier", result: NativeRunResult(text: "Earlier answer", model: "test-model"))
        _ = try await store.begin(conversationID: conversation, messageID: "current", fingerprint: fingerprint, prompt: "Current request")
        let before = try await store.handoffHistory(conversationID: conversation, messageID: "current")
        checkEqual(before.compactMap { $0["message_id"] as? String }, ["earlier", "earlier"])
        for index in 0..<3 {
            _ = try await store.begin(conversationID: conversation, messageID: "future-\(index)", fingerprint: fingerprint,
                prompt: "Future queued request \(index): " + String(repeating: "x", count: 800_000))
        }
        let retained = try await store.history(conversationID: conversation)
        checkFalse(retained.contains { $0["message_id"] as? String == "current" })
        checkTrue(retained.contains { ($0["message_id"] as? String ?? "").hasPrefix("future-") })
        checkTrue(try await store.handoffHistory(conversationID: conversation, messageID: "current").isEmpty)
        let recordURL = root.appendingPathComponent(conversation + "/record.json")
        var record = try NativeFileIO.readObject(recordURL)
        var turns = try unwrap(record["prompt_turns"] as? [String: [String: Any]])
        turns["current"]?.removeValue(forKey: "handoff_before_seq"); record["prompt_turns"] = turns
        try NativeFileIO.writeObject(record, to: recordURL)
        do { _ = try await store.handoffHistory(conversationID: conversation, messageID: "current"); XCTFail("Missing cutoff must fail closed") }
        catch { checkEqual(error.localizedDescription, "conversation_corrupt") }
        try await store.close()
    }

    func testClaudeRetainsEarlierAttachmentRootsWithoutBroadeningCodex() async throws {
        for provider in [LocalProvider.claude, .codex] {
            let fixture = try NativeHostFixture(); defer { fixture.remove() }
            var agent = fixture.agent; agent.provider = provider; agent.permissionProfileID = "read-only"
            let host = fixture.host(); try await host.start(agent: agent)
            let conversation = "conv_" + UUID().uuidString.lowercased(), upload = "up_" + UUID().uuidString.lowercased()
            var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
            let bytes = Data("A retained project attachment".utf8)
            try await client.sendControl(kind: "attachment.begin", message: "upload-begin", socket: fixture.socket,
                fields: ["upload_id": upload, "name": "note.txt", "mime": "text/plain", "size": bytes.count,
                    "sha256": AuditStore.digest(bytes), "total_chunks": 1, "chunk_size": 1024])
            _ = try await fixture.socket.wait(type: "session.control", messageID: "upload-begin")
            try await client.sendControl(kind: "attachment.chunk", message: "upload-complete", socket: fixture.socket,
                fields: ["upload_id": upload, "index": 0, "data_b64": bytes.base64EncodedString()])
            _ = try await fixture.socket.wait(type: "session.control", messageID: "upload-complete")
            try await client.send(prompt: "Read this attachment", message: "first", socket: fixture.socket, attachments: [["upload_id": upload]])
            _ = try await fixture.socket.wait(type: "session.result", messageID: "first")
            let first = try unwrap(await fixture.provider.requests.last)
            checkEqual(first.additionalDirectories.count, 1)
            let attachedFile = try unwrap(first.additionalDirectories.first) + "/note.txt"
            let policy = try NativePermissionPolicy.load(id: "read-only", workspace: fixture.workspace.path, provider: provider)
            checkTrue(policy.toolViolation(name: "Read", input: ["file_path": attachedFile], cwd: fixture.workspace.path) != nil)
            try await client.send(prompt: "Read the previous attachment again", message: "second", socket: fixture.socket)
            _ = try await fixture.socket.wait(type: "session.result", messageID: "second")
            let second = try unwrap(await fixture.provider.requests.last)
            checkEqual(second.resumeSessionID, "provider-session")
            if provider == .claude {
                checkEqual(second.additionalDirectories, first.additionalDirectories)
                checkEqual(policy.toolViolation(name: "Read", input: ["file_path": attachedFile], cwd: fixture.workspace.path,
                    additionalDirectories: second.additionalDirectories), nil)
                checkTrue(policy.toolViolation(name: "Write", input: ["file_path": attachedFile], cwd: fixture.workspace.path,
                    additionalDirectories: second.additionalDirectories) != nil)
            } else { checkTrue(second.additionalDirectories.isEmpty) }
            checkFalse(second.prompt.contains("[Attached files]"))
            await host.stopAll()
        }
    }

    func testEarlierAttachmentRootsExcludePendingOtherConversationsAndChangedContent() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        var agent = fixture.agent; agent.provider = .claude; agent.permissionProfileID = "read-only"
        let profile = try NativeAgentProfile.load(agent: agent, profileRoot: fixture.root.appendingPathComponent("prior-upload-profile"))
        let uploads = NativeRelayUploads(profile: profile, audit: NativeRuntimeAudit(url: fixture.root.appendingPathComponent("prior-uploads.log")))
        let conversation = "conv_" + UUID().uuidString.lowercased(), foreign = "conv_" + UUID().uuidString.lowercased()
        let bytes = Data("Completed attachment".utf8)
        var completedID = ""
        for (index, owner) in [conversation, conversation, foreign].enumerated() {
            let upload = "up_" + UUID().uuidString.lowercased()
            _ = try await uploads.handle(kind: "attachment.begin", conversationID: owner, requesterID: "user-1",
                payload: ["upload_id": upload, "name": "note.txt", "mime": "text/plain", "size": bytes.count,
                    "sha256": AuditStore.digest(bytes), "total_chunks": 1, "chunk_size": 1024], messageID: "begin-\(index)")
            if index == 1 { continue }
            _ = try await uploads.handle(kind: "attachment.chunk", conversationID: owner, requesterID: "user-1",
                payload: ["upload_id": upload, "index": 0, "data_b64": bytes.base64EncodedString()], messageID: "complete-\(index)")
            if index == 0 { completedID = upload }
        }
        let roots = try await uploads.completedDirectories(conversationID: conversation)
        checkEqual(roots.count, 1)
        checkTrue(try unwrap(roots.first).contains("/\(conversation)/\(completedID)/content"))
        try Data("tampered".utf8).write(to: URL(fileURLWithPath: try unwrap(roots.first)).appendingPathComponent("note.txt"))
        checkTrue(try await uploads.completedDirectories(conversationID: conversation).isEmpty)
        do { _ = try await uploads.resolve(conversationID: conversation, references: [["upload_id": completedID]]); XCTFail("Explicit changed attachments must still be rejected") }
        catch { checkEqual(error.localizedDescription, "checksum_mismatch") }
        let log = try String(contentsOf: fixture.root.appendingPathComponent("prior-uploads.log"))
        checkTrue(log.contains("conversation.upload.access_revoked"))
        // Revocation cannot silently succeed if its audit sink is unavailable.
        let unavailable = NativeRelayUploads(profile: profile,
            audit: NativeRuntimeAudit(url: fixture.root.appendingPathComponent("full-revocation.log"), maxBytes: 1))
        do { _ = try await unavailable.completedDirectories(conversationID: conversation); XCTFail("Revocation must require a durable audit") }
        catch { checkTrue(error is NativeAuditFailure) }
    }

    func testAuthorizedAttachmentEditDoesNotBlockUnrelatedFollowups() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        var agent = fixture.agent; agent.provider = .claude; agent.permissionProfileID = "dev-safe"
        let host = fixture.host(execute: { profile, request, _, _ in
            if let root = request.additionalDirectories.first {
                let file = URL(fileURLWithPath: root).appendingPathComponent("note.txt")
                checkEqual(profile.policy.toolViolation(name: "Write", input: ["file_path": file.path], cwd: request.cwd,
                    additionalDirectories: request.additionalDirectories), nil)
                try Data("Authorized edited attachment".utf8).write(to: file)
            }
            return try await fixture.provider.run(request)
        })
        try await host.start(agent: agent)
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity,
            conversation: "conv_" + UUID().uuidString.lowercased())
        let bytes = Data("Original attachment".utf8), upload = "up_" + UUID().uuidString.lowercased()
        try await client.sendControl(kind: "attachment.begin", message: "begin", socket: fixture.socket,
            fields: ["upload_id": upload, "name": "note.txt", "mime": "text/plain", "size": bytes.count,
                "sha256": AuditStore.digest(bytes), "total_chunks": 1, "chunk_size": 1024])
        _ = try await fixture.socket.wait(type: "session.control", messageID: "begin")
        try await client.sendControl(kind: "attachment.chunk", message: "chunk", socket: fixture.socket,
            fields: ["upload_id": upload, "index": 0, "data_b64": bytes.base64EncodedString()])
        _ = try await fixture.socket.wait(type: "session.control", messageID: "chunk")
        try await client.send(prompt: "Edit the note", message: "edit", socket: fixture.socket, attachments: [["upload_id": upload]])
        _ = try await fixture.socket.wait(type: "session.result", messageID: "edit")
        for index in 0..<2 {
            try await client.send(prompt: "Unrelated follow-up \(index)", message: "followup-\(index)", socket: fixture.socket)
            _ = try await fixture.socket.wait(type: "session.result", messageID: "followup-\(index)")
            checkTrue(try unwrap(await fixture.provider.requests.last).additionalDirectories.isEmpty)
        }
        checkEqual(await fixture.provider.count, 3)
        await host.stopAll()
        let log = try String(contentsOf: host.runtimeAuditURL(agentID: fixture.agent.id))
        checkEqual(log.components(separatedBy: "conversation.upload.access_revoked").count - 1, 1)
    }

    func testStatelessRequestsRequireNegotiationAndDoNotReuseOrPersistProviderContext() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let host = fixture.host(); try await host.start(agent: fixture.agent)
        let conversation = "conv_" + UUID().uuidString.lowercased()
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: conversation)
        try await client.send(prompt: "Unnegotiated", message: "unnegotiated", socket: fixture.socket, stateless: true)
        _ = try await fixture.socket.wait(type: "session.error", messageID: "unnegotiated")
        checkEqual(await fixture.provider.count, 0)
        try await client.send(prompt: "Prior stateful secret", message: "stateful", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "stateful")
        try await client.sendControl(kind: "context.request", message: "probe", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.control", messageID: "probe")
        let capability = try await client.payloads(socket: fixture.socket).last { $0["kind"] as? String == "context" }
        checkTrue((capability?["capabilities"] as? [String] ?? []).contains("stateless.v1"))
        try await client.sendControl(kind: "prompt", message: "invalid-flag", socket: fixture.socket,
            fields: ["prompt": "Must not execute", "stateless": "true"])
        _ = try await fixture.socket.wait(type: "session.error", messageID: "invalid-flag")
        checkEqual(await fixture.provider.count, 1)
        for index in 0..<2 {
            let prompt = "Independent request \(index)"
            try await client.send(prompt: prompt, message: "stateless-\(index)", socket: fixture.socket, stateless: true)
            _ = try await fixture.socket.wait(type: "session.result", messageID: "stateless-\(index)")
            let request = try unwrap(await fixture.provider.requests.last)
            checkEqual(request.prompt, prompt); checkEqual(request.resumeSessionID, nil)
            try await client.sendControl(kind: "history.request", message: "history-\(index)", socket: fixture.socket)
            _ = try await fixture.socket.wait(type: "session.control", messageID: "history-\(index)")
            let history = try await client.payloads(socket: fixture.socket).last { $0["kind"] as? String == "history" }
            checkEqual(history?["resumable"] as? Bool, false)
        }
        let count = await fixture.provider.count
        try await client.send(prompt: "Independent request 1", message: "stateless-1", socket: fixture.socket, stateless: true)
        try await fixture.socket.waitMatchingCount(type: "session.result", messageID: "stateless-1", count: 2)
        checkEqual(await fixture.provider.count, count)
        // The mode is part of durable idempotency, not a mutable replay option.
        try await client.send(prompt: "Independent request 1", message: "stateless-1", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.error", messageID: "stateless-1")
        checkEqual(await fixture.provider.count, count)
        await host.stopAll()
    }

    func testQueueSerializesAConversationAndLimitsConcurrentProviders() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        await fixture.provider.holdRuns()
        let host = fixture.host(); try await host.start(agent: fixture.agent)
        var first = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: "conv_" + UUID().uuidString.lowercased())
        try await first.send(prompt: "First", message: "first", socket: fixture.socket)
        try await fixture.provider.waitForRun()
        try await first.send(prompt: "Second", message: "second", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.progress", messageID: "second")
        checkEqual(await fixture.provider.count, 1)
        for index in 0..<3 {
            var peer = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: "conv_" + UUID().uuidString.lowercased())
            try await peer.send(prompt: "Other \(index)", message: "other-\(index)", socket: fixture.socket)
        }
        try await fixture.provider.waitForCount(3)
        checkEqual(await fixture.provider.count, 3)
        await fixture.provider.releaseRuns()
        try await fixture.socket.waitCount(type: "session.result", count: 5)
        let requests = await fixture.provider.requests
        let followup = try unwrap(requests.first { $0.prompt == "Second" })
        checkEqual(followup.resumeSessionID, "provider-session")
        await host.stopAll()
    }

    func testUploadFinalizationQuotaExposureAndCleanupPreserveForeignFiles() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let source = fixture.root.appendingPathComponent("source-profile.json")
        try NativeFileIO.writeObject(["provider": "codex_cli", "workspace": fixture.workspace.path, "permissionProfileId": "full",
            "conversationSettings": ["uploads": ["expose_in_workspace": true, "max_completed_uploads_per_conversation": 1, "allowed_declared_mime": ["text/"]]]], to: source)
        var agent = fixture.agent; agent.sourceProfilePath = source.path
        let profile = try NativeAgentProfile.load(agent: agent, profileRoot: fixture.root.appendingPathComponent("upload-exposure-profile"))
        let uploads = NativeRelayUploads(profile: profile, audit: NativeRuntimeAudit(url: fixture.root.appendingPathComponent("exposure.log")))
        let conversation = "conv_" + UUID().uuidString.lowercased(), upload = "up_" + UUID().uuidString.lowercased()
        let bytes = Data("Safe attached content".utf8)
        let metadata: [String: Any] = ["upload_id": upload, "name": "note.txt", "mime": "text/plain", "size": bytes.count,
            "sha256": AuditStore.digest(bytes), "total_chunks": 1, "chunk_size": 1024]
        _ = try await uploads.handle(kind: "attachment.begin", conversationID: conversation, requesterID: "user-1", payload: metadata, messageID: "begin")
        var second = metadata; second["upload_id"] = "up_" + UUID().uuidString.lowercased()
        do {
            _ = try await uploads.handle(kind: "attachment.begin", conversationID: conversation, requesterID: "user-1", payload: second, messageID: "second")
            XCTFail("Pending files must reserve a completed-file slot")
        } catch {}
        _ = try await uploads.handle(kind: "attachment.chunk", conversationID: conversation, requesterID: "user-1",
            payload: ["upload_id": upload, "index": 0, "data_b64": bytes.base64EncodedString()], messageID: "chunk")
        let attached = try await uploads.resolve(conversationID: conversation, references: [["upload_id": upload]])
        let directory = URL(fileURLWithPath: try unwrap(attached.directories.first))
        checkTrue(directory.path.contains("/.commands-com/uploads/"))
        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        let exposed = try unwrap(files.first)
        checkTrue(exposed.lastPathComponent.hasPrefix("note.")); checkTrue(exposed.lastPathComponent.hasSuffix(".txt"))
        let manifest = try NativeFileIO.readObject(profile.profileRoot.appendingPathComponent(".commands-com/native-uploads/\(conversation)/\(upload)/metadata.json"))
        checkEqual(manifest["reserved_bytes"] as? Int, bytes.count * 2)
        let foreign = Data("Owner replaced this exposed file".utf8)
        try foreign.write(to: exposed)
        try await uploads.purge(conversationIDs: [conversation])
        checkEqual(try Data(contentsOf: exposed), foreign)
        checkFalse(FileManager.default.fileExists(atPath: profile.profileRoot.appendingPathComponent(".commands-com/native-uploads/\(conversation)/\(upload)").path))
        checkTrue(try String(contentsOf: fixture.root.appendingPathComponent("exposure.log")).contains("conversation.upload.workspace_preserved"))
        // Unchanged runtime-owned copies still retire normally.
        var unchanged = metadata; unchanged["upload_id"] = "up_unchanged"
        _ = try await uploads.handle(kind: "attachment.begin", conversationID: conversation, requesterID: "user-1", payload: unchanged, messageID: "unchanged-begin")
        _ = try await uploads.handle(kind: "attachment.chunk", conversationID: conversation, requesterID: "user-1",
            payload: ["upload_id": "up_unchanged", "index": 0, "data_b64": bytes.base64EncodedString()], messageID: "unchanged-chunk")
        let other = try await uploads.resolve(conversationID: conversation, references: [["upload_id": "up_unchanged"]])
        let otherDirectory = URL(fileURLWithPath: try unwrap(other.directories.first))
        let otherFile = try unwrap(FileManager.default.contentsOfDirectory(at: otherDirectory, includingPropertiesForKeys: nil).first)
        try await uploads.purge(conversationIDs: [conversation])
        checkFalse(FileManager.default.fileExists(atPath: otherFile.path))
        checkEqual(try Data(contentsOf: exposed), foreign)
    }

    func testRetentionOfEditedWorkspaceUploadDoesNotBlockColdStartup() async throws {
        let fixture = try NativeHostFixture(); defer { fixture.remove() }
        let source = fixture.root.appendingPathComponent("source-profile.json")
        try NativeFileIO.writeObject(["provider": "codex_cli", "workspace": fixture.workspace.path, "permissionProfileId": "full",
            "conversationSettings": ["uploads": ["expose_in_workspace": true]]], to: source)
        var agent = fixture.agent; agent.sourceProfilePath = source.path
        let host = fixture.host(), journalURL = host.runtimeAuditURL(agentID: agent.id)
        let profile = try NativeAgentProfile.load(agent: agent, profileRoot: journalURL.deletingLastPathComponent())
        let journal = NativeRuntimeAudit(url: journalURL)
        let uploads = NativeRelayUploads(profile: profile, audit: journal)
        let conversation = "conv_retired", upload = "up_edited", bytes = Data("Original uploaded text".utf8)
        _ = try await uploads.handle(kind: "attachment.begin", conversationID: conversation, requesterID: "user-1",
            payload: ["upload_id": upload, "name": "note.txt", "mime": "text/plain", "size": bytes.count,
                "sha256": AuditStore.digest(bytes), "total_chunks": 1], messageID: "begin")
        _ = try await uploads.handle(kind: "attachment.chunk", conversationID: conversation, requesterID: "user-1",
            payload: ["upload_id": upload, "index": 0, "data_b64": bytes.base64EncodedString()], messageID: "chunk")
        let attachment = try await uploads.resolve(conversationID: conversation, references: [["upload_id": upload]])
        let directory = URL(fileURLWithPath: try unwrap(attachment.directories.first))
        let exposed = try unwrap(FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil).first)
        let edited = Data("Owner edited this attachment".utf8); try edited.write(to: exposed)

        let conversationRoot = profile.profileRoot.appendingPathComponent(".commands-com/conversations")
        let store = NativeConversationStore(root: conversationRoot, audit: journal)
        _ = try await store.bind(id: conversation, requesterID: "user-1", deviceID: agent.id, cwd: fixture.workspace.path,
            provider: profile.provider.runtimeID, model: profile.model)
        try await store.close()
        let recordURL = conversationRoot.appendingPathComponent(conversation + "/record.json")
        var record = try NativeFileIO.readObject(recordURL)
        let old = ISO8601DateFormatter().string(from: Date().addingTimeInterval(-100 * 86400))
        record["status"] = "archived"; record["created_at"] = old; record["last_used_at"] = old; record["archived_at"] = old
        try NativeFileIO.writeObject(record, to: recordURL)

        try await host.start(agent: agent)
        checkTrue(await host.runningAgentIDs().contains(agent.id))
        var client = try await NativeTestClient.establish(socket: fixture.socket, identity: fixture.identity, conversation: "conv_new")
        try await client.send(prompt: "Unrelated new request", message: "new", socket: fixture.socket)
        _ = try await fixture.socket.wait(type: "session.result", messageID: "new")
        checkEqual(await fixture.provider.count, 1)
        checkEqual(try Data(contentsOf: exposed), edited)
        let retired = try NativeFileIO.readObject(recordURL)
        checkEqual(retired["status"] as? String, "deleted")
        checkEqual(retired["native_upload_cleanup_confirmed"] as? Bool, true)
        checkFalse(FileManager.default.fileExists(atPath: profile.profileRoot.appendingPathComponent(".commands-com/native-uploads/\(conversation)/\(upload)").path))
        await host.stopAll()
        checkTrue(try String(contentsOf: journalURL).contains("conversation.upload.workspace_preserved"))
    }
}

// XCTest autoclosures are not async; capture actor values before assertions.
private func checkEqual<T: Equatable>(_ actual: T, _ expected: T, file: StaticString = #filePath, line: UInt = #line) { XCTAssertEqual(actual, expected, file: file, line: line) }
private func checkTrue(_ value: Bool, file: StaticString = #filePath, line: UInt = #line) { XCTAssertTrue(value, file: file, line: line) }
private func checkFalse(_ value: Bool, file: StaticString = #filePath, line: UInt = #line) { XCTAssertFalse(value, file: file, line: line) }
private func unwrap<T>(_ value: T?, file: StaticString = #filePath, line: UInt = #line) throws -> T { try XCTUnwrap(value, file: file, line: line) }

private actor NativeMockSocket: NativeRelaySocket {
    var sent: [[String: Any]] = []
    private var buffered: [Data] = []
    private var waiting: CheckedContinuation<Data, Error>?
    private var closed = false
    private var failingType: String?
    private var gatewayFrameLimit = false
    func enforceGatewayFrameLimit() { gatewayFrameLimit = true }
    func failNextSend(type: String) { failingType = type }
    var isClosed: Bool { closed }
    func send(_ data: Data) throws {
        guard !closed else { throw CancellationError() }
        guard !gatewayFrameLimit || data.count <= 512 * 1024 else { throw URLError(.dataLengthExceedsMaximum) }
        guard let frame = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw CommandsError("Invalid test frame") }
        if frame["type"] as? String == failingType {
            failingType = nil
            throw URLError(.networkConnectionLost)
        }
        sent.append(frame)
    }
    func receive() async throws -> Data {
        if !buffered.isEmpty { return buffered.removeFirst() }
        guard !closed else { throw CancellationError() }
        return try await withCheckedThrowingContinuation { waiting = $0 }
    }
    func push(_ frame: [String: Any]) {
        let data = try! JSONSerialization.data(withJSONObject: frame)
        if let continuation = waiting { waiting = nil; continuation.resume(returning: data) }
        else { buffered.append(data) }
    }
    func close() { closed = true; waiting?.resume(throwing: CancellationError()); waiting = nil }
    func wait(type: String, messageID: String? = nil, sessionID: String? = nil) async throws -> [String: Any] {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while ContinuousClock.now < deadline {
            if let frame = sent.last(where: { $0["type"] as? String == type && (messageID == nil || $0["message_id"] as? String == messageID) && (sessionID == nil || $0["session_id"] as? String == sessionID) }) { return frame }
            try await Task.sleep(for: .milliseconds(10))
        }
        throw CommandsError("Timed out awaiting \(type). Frames: \(sent.map { $0["type"] ?? "?" })")
    }
    func waitCount(type: String, count: Int) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while ContinuousClock.now < deadline {
            if sent.filter({ $0["type"] as? String == type }).count >= count { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        throw CommandsError("Timed out waiting for replay")
    }
    func waitMatchingCount(type: String, messageID: String, count: Int) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while ContinuousClock.now < deadline {
            if sent.filter({ $0["type"] as? String == type && $0["message_id"] as? String == messageID }).count >= count { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        throw CommandsError("Timed out waiting for control replay")
    }
}

private actor NativeMockGateway {
    var requests: [(String, String, [String: Any]?)] = []
    var socketRequests: [URLRequest] = []
    private var replacement: NativeMockSocket?
    private var holdACK = false
    private var blockedACKs = 0
    func replaceSocket(with socket: NativeMockSocket) { replacement = socket }
    func holdAcknowledgements() { holdACK = true }
    func releaseAcknowledgements() { holdACK = false }
    func request(_ path: String, _ method: String, _ body: [String: Any]?) async throws -> Data {
        requests.append((path, method, body))
        if path.hasSuffix("/handshake/agent-ack"), holdACK {
            blockedACKs += 1
            defer { blockedACKs -= 1 }
            while holdACK { try await Task.sleep(for: .milliseconds(10)) }
        }
        return Data("{}".utf8)
    }
    func waitForBlockedAcknowledgement() async throws {
        for _ in 0..<500 { if blockedACKs > 0 { return }; try await Task.sleep(for: .milliseconds(10)) }
        throw CommandsError("Handshake acknowledgement did not block")
    }
    func open(_ request: URLRequest, socket: NativeMockSocket) -> NativeMockSocket {
        socketRequests.append(request)
        return socketRequests.count > 1 ? replacement ?? socket : socket
    }
}

private actor NativeMockProvider {
    var requests: [NativeRunRequest] = []
    var count: Int { requests.count }
    private var slow = false
    private var cancelled = false
    private var invalidateResume = false
    private var held = false
    func setSlow() { slow = true }
    func invalidateResumeOnce() { invalidateResume = true }
    func holdRuns() { held = true }
    func releaseRuns() { held = false }
    func run(_ request: NativeRunRequest) async throws -> NativeRunResult {
        requests.append(request)
        if invalidateResume, request.resumeSessionID != nil {
            invalidateResume = false
            throw NativeProviderError(code: "provider_session_invalid", message: "Fixture lost its provider session")
        }
        while held { try await Task.sleep(for: .milliseconds(10)) }
        if slow {
            do { try await Task.sleep(for: .seconds(20)) }
            catch { cancelled = true; throw error }
        }
        return NativeRunResult(text: "Answer: " + request.prompt, sessionID: "provider-session", model: "test-model", usage: ["input_tokens": 10])
    }
    func waitForRun() async throws {
        for _ in 0..<500 { if !requests.isEmpty { return }; try await Task.sleep(for: .milliseconds(10)) }
        throw CommandsError("Provider never ran")
    }
    func waitForCancellation() async throws {
        for _ in 0..<500 { if cancelled { return }; try await Task.sleep(for: .milliseconds(10)) }
        throw CommandsError("Provider was not cancelled")
    }
    func waitForCount(_ count: Int) async throws {
        for _ in 0..<500 { if requests.count >= count { return }; try await Task.sleep(for: .milliseconds(10)) }
        throw CommandsError("Providers did not reach expected concurrency")
    }
}

private struct NativeHostFixture {
    let root: URL, workspace: URL
    let socket = NativeMockSocket(), gateway = NativeMockGateway(), provider = NativeMockProvider()
    let identity: RuntimeIdentity
    let audit: AuditStore
    var agent: LocalAgent { LocalAgent(id: "native-device", name: "Native test", provider: .codex, model: "test-model", workingDirectory: workspace.path, permissionProfileID: "full") }
    init() throws {
        identity = try RuntimeIdentity(key: Curve25519.Signing.PrivateKey()).withEphemeralPQ()
        root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("commands-native-host-" + UUID().uuidString)
        workspace = root.appendingPathComponent("workspace")
        try FileManager.default.createDirectory(at: workspace, withIntermediateDirectories: true)
        audit = AuditStore(fileURL: root.appendingPathComponent("menu-audit.jsonl"))
    }
    func host(audit replacement: AuditStore? = nil, execute: NativeExecute? = nil) -> CommandsRuntimeHost {
        CommandsRuntimeHost(gatewayURL: URL(string: "https://gateway.example")!, audit: replacement ?? audit,
            rootDirectory: root.appendingPathComponent("runtime"), tokenProvider: { _ in "native-test-token" },
            http: { try await gateway.request($0, $1, $2) }, socketFactory: { await gateway.open($0, socket: socket) },
            execute: execute ?? { _, request, _, _ in try await provider.run(request) }, identityProvider: { _, _ in identity })
    }
    func remove() { try? FileManager.default.removeItem(at: root) }
}

private struct NativeTestClient {
    let id: String, handshakeID: String, conversation: String, requester: String, keys: RelayCrypto.Keys
    var outgoing: UInt64 = 1
    static func establish(socket: NativeMockSocket, identity: RuntimeIdentity, conversation: String, requester: String = "user-1") async throws -> NativeTestClient {
        let id = UUID().uuidString.lowercased(), handshakeID = UUID().uuidString.lowercased()
        let ephemeral = try RelayCrypto.PQPrivateKey()
        let publicKey = ephemeral.publicRaw.base64EncodedString(), nonce = Data(repeating: 0x52, count: 16).base64EncodedString()
        await socket.push(["type": "session.handshake.request", "session_id": id, "handshake_id": handshakeID,
            "protocol_version": 2, "crypto_suite": RelayCrypto.pqSuite,
            "conversation_id": conversation, "client_ephemeral_public_key": publicKey, "client_session_nonce": nonce, "requester_uid": requester])
        let ack = try await socket.wait(type: "session.handshake.ack", sessionID: id)
        let ciphertext = try unwrap(ack["agent_kem_ciphertext"] as? String)
        let transcript = try RelayCrypto.transcriptV2(sessionID: id, handshakeID: handshakeID, deviceID: "native-device",
            conversationID: conversation, clientKey: publicKey, nonce: nonce, kemCiphertext: ciphertext,
            edIdentity: identity.publicRaw.base64EncodedString(), pqIdentity: try unwrap(identity.pqPublicRaw).base64EncodedString())
        try RelayCrypto.verify(identity: identity.publicRaw.base64EncodedString(), signature: try unwrap(ack["agent_identity_signature"] as? String), transcript: transcript)
        try RelayCrypto.verifyPQ(identity: try unwrap(identity.pqPublicRaw).base64EncodedString(),
            signature: try unwrap(ack["agent_pq_identity_signature"] as? String), transcript: transcript)
        let keys = try RelayCrypto.keysV2(sharedSecret: ephemeral.decapsulate(ciphertext: ciphertext), transcript: transcript)
        return NativeTestClient(id: id, handshakeID: handshakeID, conversation: conversation, requester: requester, keys: keys)
    }
    mutating func send(prompt: String, message: String, socket: NativeMockSocket, innerSessionID: String? = nil, cwd: String? = nil,
                       attachments: [[String: Any]] = [], stateless: Bool? = nil) async throws {
        var payload: [String: Any] = ["session_id": innerSessionID ?? id, "message_id": message, "conversation_id": conversation, "prompt": prompt]
        if let cwd { payload["cwd"] = cwd }
        if !attachments.isEmpty { payload["attachments"] = attachments }
        if let stateless { payload["stateless"] = stateless }
        var frame = try RelayCrypto.encrypt(JSONSerialization.data(withJSONObject: payload), key: keys.clientToAgent, sessionID: id, messageID: message, sequence: outgoing)
        outgoing += 1
        frame.merge(["type": "session.message", "session_id": id, "handshake_id": handshakeID, "message_id": message,
            "conversation_id": conversation, "requester_uid": requester, "encrypted": true,
            "requester": ["uid": requester, "email": requester + "@example.test", "display_name": "Fixture User"],
            "received_at": "2026-11-06T12:00:00Z"]) { _, new in new }
        await socket.push(frame)
    }
    mutating func sendControl(kind: String, message: String, socket: NativeMockSocket, fields: [String: Any] = [:]) async throws {
        var payload = fields
        payload.merge(["session_id": id, "message_id": message, "conversation_id": conversation, "kind": kind]) { _, fixed in fixed }
        var frame = try RelayCrypto.encrypt(JSONSerialization.data(withJSONObject: payload), key: keys.clientToAgent, sessionID: id, messageID: message, sequence: outgoing)
        outgoing += 1
        frame.merge(["type": "session.message", "session_id": id, "handshake_id": handshakeID, "message_id": message,
            "conversation_id": conversation, "requester_uid": requester, "encrypted": true]) { _, new in new }
        await socket.push(frame)
    }
    func payloads(socket: NativeMockSocket) async throws -> [[String: Any]] {
        var sequence: UInt64 = 1, result: [[String: Any]] = []
        for frame in await socket.sent where frame["session_id"] as? String == id && frame["encrypted"] as? Bool == true {
            let data = try RelayCrypto.decrypt(frame, key: keys.agentToClient, sessionID: id,
                messageID: try unwrap(frame["message_id"] as? String), expectedSequence: sequence)
            sequence += 1
            result.append(try unwrap(JSONSerialization.jsonObject(with: data) as? [String: Any]))
        }
        return result
    }
}
