import Darwin
import Foundation
import XCTest
@testable import CommandsCore

final class NativeRelayUploadValidationTests: XCTestCase {
    private func fixture(exposed: Bool = false, provider: LocalProvider = .codex, uploadSettings: [String: Any] = [:]) throws -> (NativeRelayUploads, URL, NativeAgentProfile) {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("commands-upload-validation-" + UUID().uuidString)
        let workspace = root.appendingPathComponent("workspace"), profileRoot = root.appendingPathComponent("profile")
        try FileManager.default.createDirectory(at: workspace, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        var agent = LocalAgent(id: "fixture", name: "Fixture", provider: provider, model: "fixture", workingDirectory: workspace.path, permissionProfileID: "full")
        if exposed || !uploadSettings.isEmpty {
            let source = root.appendingPathComponent("source.json")
            var settings = uploadSettings
            settings["expose_in_workspace"] = exposed
            try NativeFileIO.writeObject(["provider": provider.runtimeID, "workspace": workspace.path, "permissionProfileId": "full",
                "conversationSettings": ["uploads": settings]], to: source)
            agent.sourceProfilePath = source.path
        }
        let profile = try NativeAgentProfile.load(agent: agent, profileRoot: profileRoot)
        return (NativeRelayUploads(profile: profile, audit: NativeRuntimeAudit(url: root.appendingPathComponent("audit.jsonl"))), profileRoot, profile)
    }

    func testRejectedUploadsAndMissingLookupsNeverCreateDirectories() async throws {
        let (uploads, profileRoot, _) = try fixture(provider: .claude)
        let root = profileRoot.appendingPathComponent(".commands-com/native-uploads")
        for kind in ["attachment.begin", "attachment.chunk", "attachment.unknown"] {
            do {
                _ = try await uploads.handle(kind: kind, conversationID: "conv_fixture", requesterID: "recipient",
                    payload: ["upload_id": "up_" + kind.replacingOccurrences(of: ".", with: "_")], messageID: kind)
                XCTFail("Malformed or nonexistent upload must be rejected")
            } catch { }
            XCTAssertFalse(FileManager.default.fileExists(atPath: root.path))
        }
        let missingAbort = try await uploads.handle(kind: "attachment.abort", conversationID: "conv_missing", requesterID: "recipient", payload: ["upload_id": "up_missing"], messageID: "abort-missing")
        XCTAssertEqual(missingAbort["status"] as? String, "aborted")
        do {
            _ = try await uploads.resolve(conversationID: "conv_missing", references: [["upload_id": "up_missing"]])
            XCTFail("A missing attachment must be rejected")
        } catch { }
        let directories = try await uploads.completedDirectories(conversationID: "conv_missing")
        XCTAssertTrue(directories.isEmpty)
        _ = await uploads.info(conversationID: "conv_missing")
        try await uploads.expirePending()
        try await uploads.purge(conversationIDs: ["conv_missing"])
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.path))

        let (disabled, disabledRoot, _) = try fixture(uploadSettings: ["enabled": false])
        do {
            _ = try await disabled.handle(kind: "attachment.begin", conversationID: "conv_disabled", requesterID: "recipient",
                payload: ["upload_id": "up_disabled"], messageID: "disabled")
            XCTFail("Disabled uploads must be rejected")
        } catch { XCTAssertEqual(error.localizedDescription, "uploads_disabled") }
        XCTAssertFalse(FileManager.default.fileExists(atPath: disabledRoot.appendingPathComponent(".commands-com/native-uploads").path))
    }

    func testQuotaRejectionDoesNotCreateAnUploadDirectory() async throws {
        let (uploads, profileRoot, _) = try fixture(uploadSettings: ["max_pending_uploads_per_conversation": 1])
        let bytes = Data("Fixture".utf8)
        var metadata = uploadMetadata(bytes, upload: "up_first")
        _ = try await uploads.handle(kind: "attachment.begin", conversationID: "conv_fixture", requesterID: "recipient", payload: metadata, messageID: "first")
        metadata["upload_id"] = "up_rejected"
        do {
            _ = try await uploads.handle(kind: "attachment.begin", conversationID: "conv_fixture", requesterID: "recipient", payload: metadata, messageID: "second")
            XCTFail("Pending upload quota must reject the second upload")
        } catch { XCTAssertEqual(error.localizedDescription, "over_quota") }
        let directory = profileRoot.appendingPathComponent(".commands-com/native-uploads/conv_fixture")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path), ["up_first"])
    }

    func testHistoricalAttachmentRevocationRemainsUsableWhenFailureCauseChangesAfterRestart() async throws {
        let (uploads, profileRoot, profile) = try fixture(provider: .claude)
        let bytes = Data("Original attachment".utf8), conversation = "conv_fixture", upload = "up_revoked"
        _ = try await uploads.handle(kind: "attachment.begin", conversationID: conversation, requesterID: "fixture",
            payload: uploadMetadata(bytes, upload: upload), messageID: "begin")
        _ = try await uploads.handle(kind: "attachment.chunk", conversationID: conversation, requesterID: "fixture",
            payload: ["upload_id": upload, "index": 0, "data_b64": bytes.base64EncodedString()], messageID: "chunk")
        let directories = try await uploads.completedDirectories(conversationID: conversation)
        let file = URL(fileURLWithPath: try XCTUnwrap(directories.first)).appendingPathComponent("note.txt")
        try Data("Changed attachment".utf8).write(to: file)
        let edited = try await uploads.completedDirectories(conversationID: conversation)
        XCTAssertTrue(edited.isEmpty)
        try FileManager.default.removeItem(at: file)
        let auditURL = profileRoot.deletingLastPathComponent().appendingPathComponent("audit.jsonl")
        let restarted = NativeRelayUploads(profile: profile, audit: NativeRuntimeAudit(url: auditURL))
        for _ in 0..<2 {
            let deleted = try await restarted.completedDirectories(conversationID: conversation)
            XCTAssertTrue(deleted.isEmpty)
        }
        let rows = try String(contentsOf: auditURL, encoding: .utf8).split(separator: "\n").filter { $0.contains("conversation.upload.access_revoked") }
        XCTAssertEqual(rows.count, 2, "Each changed cause is audited once without blocking later turns")
    }

    func testOldEmptyOrphansAreRecoveredWithoutDeletingUnknownContentOrSymlinks() async throws {
        let (uploads, profileRoot, _) = try fixture(provider: .claude)
        let root = profileRoot.appendingPathComponent(".commands-com/native-uploads")
        let conversation = root.appendingPathComponent("conv_fixture")
        try FileManager.default.createDirectory(at: conversation, withIntermediateDirectories: true)
        // Exceeds the old historical-root guard using only rejected-request
        // leftovers. No provider, network, or real user state is involved.
        for index in 0..<10_001 {
            try FileManager.default.createDirectory(at: conversation.appendingPathComponent("up_orphan_\(index)"), withIntermediateDirectories: false)
        }
        let unknown = conversation.appendingPathComponent("up_unknown")
        try FileManager.default.createDirectory(at: unknown, withIntermediateDirectories: false)
        let ownerBytes = Data("Unknown content must survive".utf8)
        try ownerBytes.write(to: unknown.appendingPathComponent("owner.txt"))
        let unrelated = conversation.appendingPathComponent("unrelated")
        try FileManager.default.createDirectory(at: unrelated, withIntermediateDirectories: false)
        let destination = profileRoot.appendingPathComponent("owner-directory")
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: false)
        let alias = conversation.appendingPathComponent("up_alias")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: destination)
        let directories = try await uploads.completedDirectories(conversationID: "conv_fixture")
        XCTAssertTrue(directories.isEmpty)
        XCTAssertEqual(Set(try FileManager.default.contentsOfDirectory(atPath: conversation.path)), ["up_unknown", "unrelated", "up_alias"])
        XCTAssertEqual(try Data(contentsOf: unknown.appendingPathComponent("owner.txt")), ownerBytes)
        var info = stat()
        XCTAssertEqual(lstat(alias.path, &info), 0); XCTAssertEqual(info.st_mode & S_IFMT, S_IFLNK)
        XCTAssertTrue(FileManager.default.fileExists(atPath: destination.path))

        for id in ["conv_maintenance", "conv_deleted"] {
            try FileManager.default.createDirectory(at: root.appendingPathComponent(id + "/up_orphan"), withIntermediateDirectories: true)
        }
        try await uploads.expirePending()
        try await uploads.purge(conversationIDs: ["conv_deleted"])
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("conv_maintenance/up_orphan").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("conv_deleted/up_orphan").path))
        XCTAssertEqual(try Data(contentsOf: unknown.appendingPathComponent("owner.txt")), ownerBytes)
    }

    func testCompletedFinalizationRecoversOnBeginChunkLookupAndMaintenance() async throws {
        for trigger in ["begin", "chunk", "resolve", "maintenance"] {
            let exposed = trigger == "maintenance"
            let (uploads, profileRoot, profile) = try fixture(exposed: exposed)
            let bytes = Data("Completed fixture".utf8), metadata = uploadMetadata(bytes, upload: "up_complete")
            let directory = try await completedCrashBoundary(uploads, profileRoot: profileRoot, bytes: bytes, metadata: metadata, exposed: exposed)
            let content = directory.appendingPathComponent("content/note.txt")
            let auditURL = profileRoot.deletingLastPathComponent().appendingPathComponent("audit.jsonl")
            let restarted = NativeRelayUploads(profile: profile, audit: NativeRuntimeAudit(url: auditURL))
            switch trigger {
            case "begin":
                let ack = try await restarted.handle(kind: "attachment.begin", conversationID: "conv_fixture", requesterID: "recipient", payload: metadata, messageID: "retry")
                XCTAssertEqual(ack["status"] as? String, "complete")
            case "chunk":
                let ack = try await restarted.handle(kind: "attachment.chunk", conversationID: "conv_fixture", requesterID: "recipient", payload: ["upload_id": "up_complete"], messageID: "retry")
                XCTAssertEqual(ack["status"] as? String, "complete")
            case "resolve":
                _ = try await restarted.resolve(conversationID: "conv_fixture", references: [["upload_id": "up_complete"]])
            default: try await restarted.expirePending()
            }
            try await restarted.expirePending() // Repeated recovery is harmless.
            let record = try NativeFileIO.readObject(directory.appendingPathComponent("metadata.json"))
            XCTAssertEqual(record["finalizing"] as? Bool, false, trigger)
            XCTAssertEqual(record["reserved_bytes"] as? Int, bytes.count * (exposed ? 2 : 1), trigger)
            XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("chunk-0").path), trigger)
            XCTAssertEqual(try Data(contentsOf: content), bytes)
            let events = try String(contentsOf: auditURL, encoding: .utf8).split(separator: "\n")
            XCTAssertEqual(events.filter { $0.contains("conversation.upload.complete") }.count, 1)
        }
    }

    func testCompletedFinalizationRetainsScratchUntilPendingAuditSucceeds() async throws {
        let (uploads, profileRoot, profile) = try fixture()
        let bytes = Data("Audit-gated fixture".utf8), metadata = uploadMetadata(bytes, upload: "up_complete")
        let directory = try await completedCrashBoundary(uploads, profileRoot: profileRoot, bytes: bytes, metadata: metadata)
        let metadataURL = directory.appendingPathComponent("metadata.json"), chunk = directory.appendingPathComponent("chunk-0")
        var record = try NativeFileIO.readObject(metadataURL)
        record["audit_event"] = ["event": "conversation.upload.complete", "event_id": "upload:conv_fixture:up_complete:complete"]
        try NativeFileIO.writeObject(record, to: metadataURL)
        let before = try Data(contentsOf: metadataURL)
        let recoveryAudit = profileRoot.deletingLastPathComponent().appendingPathComponent("recovery-audit.jsonl")
        let blocked = NativeRelayUploads(profile: profile, audit: NativeRuntimeAudit(url: recoveryAudit, maxBytes: 1))
        do { try await blocked.expirePending(); XCTFail("A failed audit must prevent cleanup") }
        catch { XCTAssertTrue(error is NativeAuditFailure) }
        XCTAssertEqual(try Data(contentsOf: metadataURL), before)
        XCTAssertEqual(try Data(contentsOf: chunk), bytes)
        let recovered = NativeRelayUploads(profile: profile, audit: NativeRuntimeAudit(url: recoveryAudit))
        try await recovered.expirePending()
        try await recovered.expirePending()
        record = try NativeFileIO.readObject(metadataURL)
        XCTAssertNil(record["audit_event"])
        XCTAssertEqual(record["reserved_bytes"] as? Int, bytes.count)
        XCTAssertFalse(FileManager.default.fileExists(atPath: chunk.path))
        XCTAssertEqual(try String(contentsOf: recoveryAudit, encoding: .utf8).split(separator: "\n").count, 1)
    }

    private func uploadMetadata(_ bytes: Data, upload: String) -> [String: Any] {
        ["upload_id": upload, "name": "note.txt", "mime": "text/plain", "size": bytes.count,
         "total_chunks": 1, "sha256": AuditStore.digest(bytes)]
    }

    private func completedCrashBoundary(_ uploads: NativeRelayUploads, profileRoot: URL, bytes: Data,
                                        metadata: [String: Any], exposed: Bool = false) async throws -> URL {
        _ = try await uploads.handle(kind: "attachment.begin", conversationID: "conv_fixture", requesterID: "recipient", payload: metadata, messageID: "begin")
        _ = try await uploads.handle(kind: "attachment.chunk", conversationID: "conv_fixture", requesterID: "recipient",
            payload: ["upload_id": "up_complete", "index": 0, "data_b64": bytes.base64EncodedString()], messageID: "chunk")
        let directory = profileRoot.appendingPathComponent(".commands-com/native-uploads/conv_fixture/up_complete")
        let metadataURL = directory.appendingPathComponent("metadata.json")
        var record = try NativeFileIO.readObject(metadataURL)
        // Exact durable boundary: completion saved, scratch not yet released.
        record["finalizing"] = true; record["reserved_bytes"] = bytes.count * (exposed ? 3 : 2)
        try NativeFileIO.writeObject(record, to: metadataURL)
        try NativeFileIO.write(bytes, to: directory.appendingPathComponent("chunk-0"))
        return directory
    }

    func testHugeJSONIntegersRejectBeforeChunkArithmeticWithoutCrashing() async throws {
        let (uploads, _, _) = try fixture()
        for raw in ["9223372036854774784", "9223372036854775807", "18446744073709551615"] {
            let parsed = try JSONSerialization.jsonObject(with: Data("{\"size\":\(raw)}".utf8)) as! [String: Any]
            let metadata: [String: Any] = ["upload_id": "up_" + UUID().uuidString, "name": "large.txt", "mime": "text/plain", "size": parsed["size"]!, "sha256": String(repeating: "0", count: 64), "total_chunks": 1]
            do {
                _ = try await uploads.handle(kind: "attachment.begin", conversationID: "conv_fixture", requesterID: "fixture", payload: metadata, messageID: "oversized-" + raw)
                XCTFail("Oversized metadata must be rejected")
            } catch { XCTAssertTrue(["file_too_large", "invalid_metadata"].contains(error.localizedDescription)) }
        }
        let valid: [String: Any] = ["upload_id": "up_valid", "name": "small.txt", "mime": "text/plain", "size": 1025, "chunk_size": 1024, "total_chunks": 2, "sha256": String(repeating: "0", count: 64)]
        let response = try await uploads.handle(kind: "attachment.begin", conversationID: "conv_fixture", requesterID: "fixture", payload: valid, messageID: "valid")
        XCTAssertEqual(response["status"] as? String, "receiving", "Safe ceiling division must still accept a partial final chunk")
    }

    func testFIFOAttachmentRejectsPromptlyInsteadOfBlocking() async throws {
        let (uploads, profileRoot, _) = try fixture()
        let bytes = Data("Fixture attachment".utf8), conversation = "conv_fixture", upload = "up_fifo"
        let metadata: [String: Any] = ["upload_id": upload, "name": "note.txt", "mime": "text/plain", "size": bytes.count, "chunk_size": 1024, "total_chunks": 1, "sha256": AuditStore.digest(bytes)]
        _ = try await uploads.handle(kind: "attachment.begin", conversationID: conversation, requesterID: "fixture", payload: metadata, messageID: "begin")
        _ = try await uploads.handle(kind: "attachment.chunk", conversationID: conversation, requesterID: "fixture", payload: ["upload_id": upload, "index": 0, "data_b64": bytes.base64EncodedString()], messageID: "chunk")
        let path = profileRoot.appendingPathComponent(".commands-com/native-uploads/\(conversation)/\(upload)/content/note.txt").path
        XCTAssertEqual(unlink(path), 0); XCTAssertEqual(mkfifo(path, 0o600), 0)
        // Rescue a regressed blocking open so the test fails rather than hangs.
        let rescue = Task.detached {
            do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
            let fd = open(path, O_WRONLY | O_NONBLOCK | O_CLOEXEC)
            if fd >= 0 { close(fd) }
        }
        defer { rescue.cancel() }
        let started = ContinuousClock.now
        do {
            _ = try await uploads.resolve(conversationID: conversation, references: [["upload_id": upload]])
            XCTFail("A FIFO must never be accepted as attachment content")
        } catch { }
        XCTAssertLessThan(started.duration(to: .now), .milliseconds(400))
    }

    func testEditedWorkspaceCleanupRequiresAuditAndPreservesOwnershipAcrossRetry() async throws {
        let (uploads, profileRoot, profile) = try fixture(exposed: true)
        let bytes = Data("Fixture attachment".utf8), conversation = "conv_fixture", upload = "up_preserved"
        _ = try await uploads.handle(kind: "attachment.begin", conversationID: conversation, requesterID: "fixture",
            payload: ["upload_id": upload, "name": "note.txt", "mime": "text/plain", "size": bytes.count,
                "total_chunks": 1, "sha256": AuditStore.digest(bytes)], messageID: "begin")
        _ = try await uploads.handle(kind: "attachment.chunk", conversationID: conversation, requesterID: "fixture",
            payload: ["upload_id": upload, "index": 0, "data_b64": bytes.base64EncodedString()], messageID: "chunk")
        let resolved = try await uploads.resolve(conversationID: conversation, references: [["upload_id": upload]])
        let exposedDirectory = URL(fileURLWithPath: try XCTUnwrap(resolved.directories.first))
        let exposed = try XCTUnwrap(FileManager.default.contentsOfDirectory(at: exposedDirectory, includingPropertiesForKeys: nil).first)
        let changed = Data(repeating: 120, count: bytes.count)
        try changed.write(to: exposed)

        let auditURL = profileRoot.deletingLastPathComponent().appendingPathComponent("audit.jsonl")
        let journal = NativeRuntimeAudit(url: auditURL)
        // Let the deletion intent replay, but leave no room for the required
        // preservation event. Cleanup must retain its durable retry state.
        try await journal.append(["event": "conversation.upload.deleted", "event_id": "upload:\(conversation):\(upload):deleted",
            "device_id": profile.id, "conversation_id": conversation, "upload_id": upload,
            "requester_uid": "fixture", "name": "note.txt", "size": bytes.count])
        let full = NativeRuntimeAudit(url: auditURL, maxBytes: try Data(contentsOf: auditURL).count)
        let blocked = NativeRelayUploads(profile: profile, audit: full)
        do { try await blocked.purge(conversationIDs: [conversation]); XCTFail("Owner preservation must be durably audited") }
        catch { XCTAssertTrue(error is NativeAuditFailure) }
        let internalDirectory = profileRoot.appendingPathComponent(".commands-com/native-uploads/\(conversation)/\(upload)")
        let record = try NativeFileIO.readObject(internalDirectory.appendingPathComponent("metadata.json"))
        XCTAssertEqual(record["workspace_cleanup_preserved"] as? Bool, true)
        XCTAssertEqual((record["audit_event"] as? [String: Any])?["event"] as? String, "conversation.upload.workspace_preserved")
        XCTAssertEqual(try Data(contentsOf: exposed), changed)

        // Even if the owner restores the original bytes before recovery, the
        // recorded handoff of ownership prevents a later retry from unlinking.
        try bytes.write(to: exposed)
        let recovered = NativeRelayUploads(profile: profile, audit: journal)
        try await recovered.purge(conversationIDs: [conversation])
        try await recovered.purge(conversationIDs: [conversation])
        XCTAssertEqual(try Data(contentsOf: exposed), bytes)
        XCTAssertFalse(FileManager.default.fileExists(atPath: internalDirectory.path))
        let events = try String(contentsOf: auditURL, encoding: .utf8).split(separator: "\n").compactMap {
            (try? JSONSerialization.jsonObject(with: Data($0.utf8))) as? [String: Any]
        }
        XCTAssertEqual(events.filter { $0["event"] as? String == "conversation.upload.workspace_preserved" }.count, 1)
        XCTAssertEqual(events.filter { $0["event"] as? String == "conversation.upload.deleted" }.count, 1)
    }

    func testAuditedAbortsAndLegacyAbortedRecordsDoNotAccumulate() async throws {
        let (uploads, profileRoot, _) = try fixture()
        let bytes = Data("abort fixture".utf8), conversation = "conv_fixture"
        for index in 0..<12 {
            let upload = "up_cycle_\(index)"
            _ = try await uploads.handle(kind: "attachment.begin", conversationID: conversation, requesterID: "recipient", payload: uploadMetadata(bytes, upload: upload), messageID: "begin-\(index)")
            let ack = try await uploads.handle(kind: "attachment.abort", conversationID: conversation, requesterID: "recipient", payload: ["upload_id": upload], messageID: "abort-\(index)")
            XCTAssertEqual(ack["status"] as? String, "aborted")
        }
        let directory = profileRoot.appendingPathComponent(".commands-com/native-uploads/" + conversation)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: directory.path).isEmpty)
        // Existing versions can have more aborted records than the hard scan
        // limit. These records have completed their audit/cleanup already.
        for index in 0..<10_001 {
            let upload = "up_old_\(index)", path = directory.appendingPathComponent("up_old_\(index)")
            try FileManager.default.createDirectory(at: path, withIntermediateDirectories: false)
            let record: [String: Any] = ["conversation_id": conversation, "upload_id": upload, "requester_uid": "recipient", "status": "aborted", "reserved_bytes": 0]
            try NativeJSON.data(withJSONObject: record).write(to: path.appendingPathComponent("metadata.json"))
        }
        try await uploads.expirePending()
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: directory.path).isEmpty)
        let ack = try await uploads.handle(kind: "attachment.begin", conversationID: conversation, requesterID: "recipient", payload: uploadMetadata(bytes, upload: "up_after"), messageID: "after")
        XCTAssertEqual(ack["status"] as? String, "receiving")
    }

    func testMalformedUploadDoesNotBlockUnrelatedMaintenanceOrClaimCleanup() async throws {
        let (uploads, profileRoot, _) = try fixture()
        let root = profileRoot.appendingPathComponent(".commands-com/native-uploads")
        let bad = root.appendingPathComponent("conv_bad/up_bad/metadata.json")
        try NativeFileIO.write(Data("{bad".utf8), to: bad)
        // A separate healthy item must still complete its cleanup.
        let healthy = root.appendingPathComponent("conv_good/up_good")
        try NativeFileIO.writeObject(["conversation_id": "conv_good", "upload_id": "up_good", "requester_uid": "recipient", "status": "aborted", "reserved_bytes": 0], to: healthy.appendingPathComponent("metadata.json"))
        try await uploads.expirePending()
        let cleaned = try await uploads.purge(conversationIDs: ["conv_bad", "conv_good"])
        XCTAssertEqual(cleaned, ["conv_good"])
        XCTAssertFalse(FileManager.default.fileExists(atPath: healthy.path))
        XCTAssertEqual(try Data(contentsOf: bad), Data("{bad".utf8))
    }

    func testLongNamesFinalizeAndExposedOverlongNamesRejectBeforeAdmission() async throws {
        let (uploads, profileRoot, _) = try fixture()
        let bytes = Data("long name".utf8), name = String(repeating: "a", count: 236) + ".txt"
        var metadata = uploadMetadata(bytes, upload: "up_long"); metadata["name"] = name
        _ = try await uploads.handle(kind: "attachment.begin", conversationID: "conv_fixture", requesterID: "recipient", payload: metadata, messageID: "begin")
        let ack = try await uploads.handle(kind: "attachment.chunk", conversationID: "conv_fixture", requesterID: "recipient", payload: ["upload_id": "up_long", "index": 0, "data_b64": bytes.base64EncodedString()], messageID: "chunk")
        XCTAssertEqual(ack["status"] as? String, "complete")
        XCTAssertEqual(try Data(contentsOf: profileRoot.appendingPathComponent(".commands-com/native-uploads/conv_fixture/up_long/content/" + name)), bytes)
        let (exposed, exposedRoot, _) = try fixture(exposed: true)
        do { _ = try await exposed.handle(kind: "attachment.begin", conversationID: "conv_fixture", requesterID: "recipient", payload: metadata, messageID: "too-long"); XCTFail("Actual exposed name must fit the filesystem") }
        catch { XCTAssertEqual(error.localizedDescription, "file_name_too_long") }
        XCTAssertFalse(FileManager.default.fileExists(atPath: exposedRoot.appendingPathComponent(".commands-com/native-uploads").path))
    }

    func testTrustedProfileAncestorSymlinkWorksWithoutAllowingUploadSymlinks() async throws {
        let (_, profileRoot, profile) = try fixture()
        let alias = profileRoot.deletingLastPathComponent().appendingPathComponent("profile-alias")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: profileRoot)
        let aliasProfile = NativeAgentProfile(id: profile.id, name: profile.name, provider: profile.provider, model: profile.model,
            workingDirectory: profile.workingDirectory, systemPrompt: profile.systemPrompt, executable: profile.executable,
            providerConfig: profile.providerConfig, sandboxPaths: profile.sandboxPaths, mcpServers: profile.mcpServers,
            effort: profile.effort, ollamaBaseURL: profile.ollamaBaseURL, policy: profile.policy, permissionProfileID: profile.permissionProfileID,
            conversationSettings: profile.conversationSettings, environment: profile.environment, profileRoot: alias)
        let uploads = NativeRelayUploads(profile: aliasProfile, audit: NativeRuntimeAudit(url: profileRoot.deletingLastPathComponent().appendingPathComponent("alias-audit.jsonl")))
        try await uploads.expirePending()
        let bytes = Data("alias".utf8)
        let ack = try await uploads.handle(kind: "attachment.begin", conversationID: "conv_fixture", requesterID: "recipient", payload: uploadMetadata(bytes, upload: "up_good"), messageID: "begin")
        XCTAssertEqual(ack["status"] as? String, "receiving")
        let root = profileRoot.appendingPathComponent(".commands-com/native-uploads/conv_fixture")
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent("up_bad"), withDestinationURL: profileRoot)
        do { _ = try await uploads.handle(kind: "attachment.begin", conversationID: "conv_fixture", requesterID: "recipient", payload: uploadMetadata(bytes, upload: "up_bad"), messageID: "symlink"); XCTFail("Attachment-controlled symlinks stay forbidden") }
        catch { XCTAssertEqual(error.localizedDescription, "unsafe_attachment_path") }
    }
}
