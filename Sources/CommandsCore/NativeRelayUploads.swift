import CryptoKit
import Darwin
import Foundation

/// Chunked attachment storage for the original conversation.v1 wire protocol.
/// Sender identifiers never become paths without validation, and published
/// content is checksum-verified and durably audited before a provider sees it.
actor NativeRelayUploads {
    private let profile: NativeAgentProfile
    private let audit: NativeRuntimeAudit
    private let root: URL
    private let settings: [String: Any]
    private var locked = Set<String>()
    private var scanFailures: [(conversation: String, upload: String, error: Error)] = []
    private var mode: String {
        profile.provider == .ollama || ([LocalProvider.claudeCLI, .gemini].contains(profile.provider) && profile.policy.preset == "safe") ? "inline_text" : "path"
    }
    init(profile: NativeAgentProfile, audit: NativeRuntimeAudit) {
        self.profile = profile; self.audit = audit
        // The profile location is owner-selected; canonicalize its ancestors
        // once. Attachment-controlled descendants still reject every symlink.
        root = Self.canonicalProfileRoot(profile.profileRoot).appendingPathComponent(".commands-com/native-uploads")
        settings = profile.conversationSettings["uploads"] as? [String: Any] ?? [:]
    }
    private static func canonicalProfileRoot(_ input: URL) -> URL {
        var ancestor = input, missing: [String] = []
        while true {
            if let physical = realpath(ancestor.path, nil) {
                let value = String(cString: physical); free(physical)
                return missing.reversed().reduce(URL(fileURLWithPath: value)) { $0.appendingPathComponent($1) }
            }
            if ancestor.path == "/" { return input }
            missing.append(ancestor.lastPathComponent); ancestor.deleteLastPathComponent()
        }
    }
    private func limit(_ key: String, _ fallback: Int) -> Int { settings[key] as? Int ?? fallback }
    func info(conversationID: String) -> [String: Any] {
        let used = (try? records().filter { $0["conversation_id"] as? String == conversationID && $0["status"] as? String != "aborted" }.reduce(0) { $0 + reserved($1) }) ?? limit("max_conversation_bytes", 209_715_200)
        return ["enabled": settings["enabled"] as? Bool ?? true, "mode": mode,
            "max_file_bytes": mode == "inline_text" ? min(65_536, limit("max_file_bytes", 20_971_520)) : limit("max_file_bytes", 20_971_520),
            "max_files_per_message": limit("max_files_per_message", 5),
            "remaining_bytes": max(0, limit("max_conversation_bytes", 209_715_200) - used)]
    }
    func handle(kind: String, conversationID: String, requesterID: String, payload: [String: Any], messageID: String) async throws -> [String: Any] {
        guard NativeFileIO.validID(conversationID), let uploadID = payload["upload_id"] as? String,
              uploadID.range(of: "^up_[A-Za-z0-9_-]{1,140}$", options: .regularExpression) != nil else { throw CommandsError("invalid_upload_id") }
        let key = conversationID + ":" + uploadID
        try await acquire(key); defer { locked.remove(key) }
        let directory = try directory(conversationID, uploadID)
        let metadataURL = directory.appendingPathComponent("metadata.json")
        var metadata = FileManager.default.fileExists(atPath: metadataURL.path) ? try NativeFileIO.readObject(metadataURL) : [:]
        if !metadata.isEmpty {
            guard metadata["requester_uid"] as? String == requesterID, metadata["conversation_id"] as? String == conversationID,
                  metadata["upload_id"] as? String == uploadID else { throw CommandsError("conversation_forbidden") }
            try await flushAudit(&metadata, url: metadataURL)
        }
        do {
            switch kind {
            case "attachment.begin":
                guard settings["enabled"] as? Bool != false else { throw CommandsError("uploads_disabled") }
                guard let name = payload["name"] as? String, !name.isEmpty, name.utf8.count <= 240,
                      name != ".", name != "..", !name.contains("/"), !name.contains("\\"),
                      !name.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
                      let size = Self.integer(payload["size"]), size >= 0,
                      let chunks = Self.integer(payload["total_chunks"]), chunks > 0, chunks <= limit("max_chunks_per_upload", 1024),
                      let hash = payload["sha256"] as? String, hash.range(of: "^[0-9a-fA-F]{64}$", options: .regularExpression) != nil else { throw CommandsError("invalid_metadata") }
                let mime = (payload["mime"] as? String ?? "application/octet-stream").lowercased()
                guard mime.range(of: "^[a-z0-9!#$&^_.+\\-]+/[a-z0-9!#$&^_.+\\-]+$", options: .regularExpression) != nil else { throw CommandsError("invalid_metadata") }
                let maximum = mode == "inline_text" ? min(65_536, limit("max_file_bytes", 20_971_520)) : limit("max_file_bytes", 20_971_520)
                // Bound sender-controlled sizes before any arithmetic. A valid
                // JSON integer near Int.max must be rejected, never trap here.
                guard size <= maximum else { throw CommandsError("file_too_large") }
                let chunkSize = Self.integer(payload["chunk_size"]) ?? 1_048_576
                guard chunkSize > 0, chunkSize <= 1_048_576,
                      chunks == max(1, size / chunkSize + (size % chunkSize == 0 ? 0 : 1)) else { throw CommandsError("invalid_metadata") }
                if let allowed = settings["allowed_declared_mime"] as? [String] {
                    guard allowed.contains(mime) || allowed.contains(where: {
                        ($0.hasSuffix("/*") && mime.hasPrefix(String($0.dropLast()))) || ($0.hasSuffix("/") && mime.hasPrefix($0))
                    }) else { throw CommandsError("mime_not_allowed") }
                }
                if mode == "inline_text", !Self.textMIME(mime) { throw CommandsError("inline_text_required") }
                if settings["expose_in_workspace"] as? Bool == true, name.utf8.count + 37 > 255 {
                    throw CommandsError("file_name_too_long")
                }
                if !metadata.isEmpty {
                    guard metadata["name"] as? String == name, metadata["size"] as? Int == size,
                          metadata["sha256"] as? String == hash.lowercased(), metadata["total_chunks"] as? Int == chunks,
                          metadata["chunk_size"] as? Int == chunkSize, metadata["declared_mime"] as? String == mime else { throw CommandsError("upload_conflict") }
                    try await recoverCompleted(&metadata, directory: directory, metadataURL: metadataURL)
                    return ack(metadata)
                }
                let expose = settings["expose_in_workspace"] as? Bool == true
                let all = try records().filter { $0["status"] as? String != "aborted" }
                let local = all.filter { $0["conversation_id"] as? String == conversationID }
                let reservation = size * (expose ? 2 : 1)
                guard all.reduce(0, { $0 + reserved($1) }) + reservation <= limit("max_profile_bytes", 2_147_483_648),
                      all.filter({ $0["requester_uid"] as? String == requesterID }).reduce(0, { $0 + reserved($1) }) + reservation <= limit("max_requester_bytes", 524_288_000),
                      local.reduce(0, { $0 + reserved($1) }) + reservation <= limit("max_conversation_bytes", 209_715_200) else { throw CommandsError("over_quota") }
                guard local.filter({ $0["status"] as? String == "receiving" }).count < limit("max_pending_uploads_per_conversation", 8),
                      local.count < limit("max_completed_uploads_per_conversation", 256) else { throw CommandsError("over_quota") }
                // Admission is the only operation that may create upload
                // directories. Never adopt unknown content left at this path.
                if try checkedDirectory(directory, create: false),
                   !(try FileManager.default.contentsOfDirectory(atPath: directory.path)).isEmpty {
                    throw CommandsError("upload_conflict")
                }
                _ = try self.directory(conversationID, uploadID, create: true)
                metadata = ["conversation_id": conversationID, "upload_id": uploadID, "requester_uid": requesterID,
                    "name": name, "size": size, "sha256": hash.lowercased(), "declared_mime": mime,
                    "total_chunks": chunks, "chunk_size": chunkSize, "chunks": [:], "status": "receiving",
                    "reserved_bytes": reservation, "expose": expose, "exposure_token": UUID().uuidString.lowercased(),
                    "created_at": NativeFileIO.timestamp(), "last_activity_at": NativeFileIO.timestamp()]
                try await save(&metadata, to: metadataURL, event: "conversation.upload.begin", eventID: "upload:\(key):begin")
            case "attachment.chunk":
                guard !metadata.isEmpty else { throw CommandsError("upload_not_found") }
                if metadata["status"] as? String == "complete" {
                    try await recoverCompleted(&metadata, directory: directory, metadataURL: metadataURL)
                    return ack(metadata)
                }
                guard metadata["status"] as? String == "receiving", let index = Self.integer(payload["index"]),
                      index >= 0, index < (metadata["total_chunks"] as? Int ?? 0),
                      let base64 = payload["data_b64"] as? String, base64.utf8.count <= 1_500_000,
                      let bytes = Data(base64Encoded: base64), bytes.count <= 1_048_576 else { throw CommandsError("invalid_chunk") }
                let total = metadata["total_chunks"] as! Int, size = metadata["size"] as! Int, chunkSize = metadata["chunk_size"] as! Int
                let expected = index == total - 1 ? size - chunkSize * (total - 1) : chunkSize
                guard bytes.count == expected else { throw CommandsError("invalid_chunk") }
                var chunks = metadata["chunks"] as? [String: String] ?? [:]
                let hash = AuditStore.digest(bytes)
                if let old = chunks[String(index)] { guard old == hash else { throw CommandsError("chunk_conflict") } }
                else {
                    try NativeFileIO.write(bytes, to: directory.appendingPathComponent("chunk-\(index)"))
                    chunks[String(index)] = hash; metadata["chunks"] = chunks
                    metadata["last_activity_at"] = NativeFileIO.timestamp()
                    try NativeFileIO.writeObject(metadata, to: metadataURL)
                }
                if chunks.count == total {
                    // Assembly temporarily coexists with chunk files and an
                    // optional exposed copy. Reserve that extra copy before
                    // writing any final file; retain reservation across crashes.
                    if metadata["finalizing"] as? Bool != true {
                        let all = try records().filter { $0["status"] as? String != "aborted" }
                        guard all.reduce(0, { $0 + reserved($1) }) + size <= limit("max_profile_bytes", 2_147_483_648),
                              all.filter({ $0["requester_uid"] as? String == requesterID }).reduce(0, { $0 + reserved($1) }) + size <= limit("max_requester_bytes", 524_288_000),
                              all.filter({ $0["conversation_id"] as? String == conversationID }).reduce(0, { $0 + reserved($1) }) + size <= limit("max_conversation_bytes", 209_715_200) else { throw CommandsError("over_quota") }
                        metadata["reserved_bytes"] = reserved(metadata) + size; metadata["finalizing"] = true
                        try NativeFileIO.writeObject(metadata, to: metadataURL)
                    }
                    var complete = Data(); complete.reserveCapacity(size)
                    for index in 0..<total {
                        let data = try readFile(directory.appendingPathComponent("chunk-\(index)"), maxBytes: 1_048_576)
                        guard AuditStore.digest(data) == chunks[String(index)] else { throw CommandsError("checksum_mismatch") }; complete.append(data)
                    }
                    guard complete.count == size, AuditStore.digest(complete) == metadata["sha256"] as? String else { throw CommandsError("checksum_mismatch") }
                    let declared = metadata["declared_mime"] as! String
                    let detected = Self.detectMIME(complete, fallback: declared)
                    if Self.textMIME(declared), !Self.textMIME(detected) { throw CommandsError("content_type_mismatch") }
                    if mode == "inline_text", Self.strictText(complete) == nil { throw CommandsError("inline_text_required") }
                    let file = directory.appendingPathComponent(metadata["name"] as! String)
                    // Content path is distinct from metadata/chunks even for hostile names.
                    let content = try contentDirectory(directory, create: true).appendingPathComponent(file.lastPathComponent)
                    try NativeFileIO.write(complete, to: content)
                    if metadata["expose"] as? Bool == true {
                        let exposed = try exposureURL(metadata, create: true)
                        try NativeFileIO.write(complete, to: exposed)
                    }
                    metadata["status"] = "complete"; metadata["detected_mime"] = detected
                    try await save(&metadata, to: metadataURL, event: "conversation.upload.complete", eventID: "upload:\(key):complete")
                    try releaseFinalizationScratch(&metadata, directory: directory, metadataURL: metadataURL)
                }
            case "attachment.abort":
                if metadata.isEmpty { return ["kind": "attachment.ack", "conversation_id": conversationID, "upload_id": uploadID, "status": "aborted"] }
                if metadata["status"] as? String == "complete" { throw CommandsError("upload_already_complete") }
                metadata["status"] = "aborting"
                try await save(&metadata, to: metadataURL, event: "conversation.upload.aborted", eventID: "upload:\(key):aborted")
                try await removeContent(&metadata, directory: directory, metadataURL: metadataURL)
                metadata["status"] = "aborted"; metadata["reserved_bytes"] = 0
                try NativeFileIO.writeObject(metadata, to: metadataURL)
                try retireAborted(directory, metadata: metadata)
            default: throw CommandsError("unsupported_kind")
            }
            return ack(metadata)
        } catch {
            try await audit.append(["event": "conversation.upload.rejected", "event_id": "upload-rejected:\(conversationID):\(messageID)",
                "at": NativeFileIO.timestamp(), "device_id": profile.id, "conversation_id": conversationID,
                "upload_id": uploadID, "message_id": messageID, "reason": NativeRelayHost.errorCode(error)])
            throw error
        }
    }

    func resolve(conversationID: String, references: [[String: Any]]) async throws -> (prompt: String, directories: [String]) {
        guard references.count <= limit("max_files_per_message", 5) else { throw CommandsError("too_many_attachments") }
        var blocks: [String] = [], directories: [String] = [], totalText = 0
        for reference in references {
            guard let uploadID = reference["upload_id"] as? String ?? reference["uploadId"] as? String,
                  NativeFileIO.validID(conversationID), NativeFileIO.validID(uploadID) else { throw CommandsError("invalid_upload_id") }
            let key = conversationID + ":" + uploadID
            try await acquire(key)
            do {
                let directory = try directory(conversationID, uploadID), metadataURL = directory.appendingPathComponent("metadata.json")
                var record = try NativeFileIO.readObject(metadataURL)
                try await flushAudit(&record, url: metadataURL)
                guard record["status"] as? String == "complete", record["conversation_id"] as? String == conversationID,
                      record["upload_id"] as? String == uploadID, let name = record["name"] as? String,
                      !name.contains("/"), !name.contains("\\"), name != ".", name != ".." else { throw CommandsError("attachment_not_ready") }
                try await recoverCompleted(&record, directory: directory, metadataURL: metadataURL)
                let file = try contentDirectory(directory).appendingPathComponent(name)
                let data = try readFile(file, maxBytes: limit("max_file_bytes", 20_971_520))
                guard data.count == record["size"] as? Int, AuditStore.digest(data) == record["sha256"] as? String else { throw CommandsError("checksum_mismatch") }
                if mode == "inline_text" {
                    totalText += data.count
                    guard totalText <= 65_536, let text = Self.strictText(data) else { throw CommandsError("inline_text_required") }
                    blocks.append("### \(name) (\(record["detected_mime"] as? String ?? "text/plain"))\n```\n\(text)\n```")
                } else {
                    let selected: URL
                    if record["expose"] as? Bool == true {
                        selected = try exposureURL(record)
                        let exposed = try readFile(selected, maxBytes: limit("max_file_bytes", 20_971_520))
                        guard AuditStore.digest(exposed) == record["sha256"] as? String else { throw CommandsError("checksum_mismatch") }
                    } else { selected = file }
                    blocks.append("- \(selected.path) (\(record["detected_mime"] as? String ?? "application/octet-stream"), \(data.count) bytes)")
                    directories.append(selected.deletingLastPathComponent().path)
                }
                locked.remove(key)
            } catch { locked.remove(key); throw error }
        }
        return (blocks.isEmpty ? "" : "\n\n[Attached files]\n" + blocks.joined(separator: "\n\n"), Array(Set(directories)))
    }

    /// Claude's policy hooks need prior attachment roots on resumed turns.
    /// Other CLI providers keep their current-message scope because their
    /// additional-directory flags may grant write access.
    func completedDirectories(conversationID: String) async throws -> [String] {
        guard profile.provider == .claude, mode == "path" else { return [] }
        guard NativeFileIO.validID(conversationID) else { throw CommandsError("invalid_upload_id") }
        let conversationRoot = root.appendingPathComponent(conversationID)
        let names = try uploadNames(conversationID, at: conversationRoot)
        guard names.count <= 10_000 else { throw CommandsError("over_quota") }
        var directories = Set<String>()
        for uploadID in names.sorted() where NativeFileIO.validID(uploadID) {
            try Task.checkCancellation()
            let metadataURL = try directory(conversationID, uploadID).appendingPathComponent("metadata.json")
            guard FileManager.default.fileExists(atPath: metadataURL.path) else { continue }
            let record = try NativeFileIO.readObject(metadataURL)
            guard record["conversation_id"] as? String == conversationID,
                  record["upload_id"] as? String == uploadID else { throw CommandsError("attachment_not_ready") }
            guard record["status"] as? String == "complete" else { continue }
            // Reuse the locked, audited checksum and path validation. Do not
            // grant a whole conversation tree containing pending chunks.
            do {
                let completed = try await resolve(conversationID: conversationID, references: [["upload_id": uploadID]])
                directories.formUnion(completed.directories)
            } catch {
                // Writable policies can legitimately edit an earlier attachment.
                // Revoke that historical grant without disabling unrelated turns.
                // Explicit references still use strict resolve(), and an audit
                // failure must never be treated as a harmless revoked grant.
                guard ["checksum_mismatch", "attachment_not_ready", "unsafe_attachment_path"].contains(error.localizedDescription) else { throw error }
                // Each rejection cause has immutable content and an idempotent ID.
                try await audit.append(["event": "conversation.upload.access_revoked", "event_id": "upload:\(conversationID):\(uploadID):access_revoked:\(error.localizedDescription)",
                    "at": NativeFileIO.timestamp(), "device_id": profile.id, "conversation_id": conversationID,
                    "upload_id": uploadID, "reason": error.localizedDescription])
            }
        }
        return directories.sorted()
    }

    private func acquire(_ key: String) async throws {
        while locked.contains(key) { try await Task.sleep(for: .milliseconds(2)) }
        try Task.checkCancellation(); locked.insert(key)
    }
    private func directory(_ conversation: String, _ upload: String, create: Bool = false) throws -> URL {
        guard NativeFileIO.validID(conversation), NativeFileIO.validID(upload) else { throw CommandsError("invalid_upload_id") }
        let conversationRoot = root.appendingPathComponent(conversation)
        let uploadRoot = conversationRoot.appendingPathComponent(upload)
        try checkedDirectory(uploadRoot, create: create)
        return uploadRoot
    }
    private func contentDirectory(_ directory: URL, create: Bool = false) throws -> URL {
        let content = directory.appendingPathComponent("content"); try checkedDirectory(content, create: create); return content
    }
    @discardableResult
    private func checkedDirectory(_ directory: URL, create: Bool = false) throws -> Bool {
        // Reject every existing symlink component; never follow one into an
        // unrelated workspace when writing or reading a remote attachment.
        var current = URL(fileURLWithPath: "/")
        for component in directory.pathComponents.dropFirst() {
            current.appendPathComponent(component)
            var info = stat()
            if lstat(current.path, &info) == 0 {
                guard (info.st_mode & S_IFMT) == S_IFDIR else { throw CommandsError("unsafe_attachment_path") }
            } else {
                guard errno == ENOENT else { throw CommandsError("unsafe_attachment_path") }
                if !create { return false }
            }
        }
        if create { try NativeFileIO.privateDirectory(directory) }
        return true
    }
    private func exposureURL(_ record: [String: Any], create: Bool = false) throws -> URL {
        guard let conversation = record["conversation_id"] as? String, let upload = record["upload_id"] as? String,
              let token = record["exposure_token"] as? String, let name = record["name"] as? String,
              NativeFileIO.validID(conversation), NativeFileIO.validID(upload), NativeFileIO.validID(token),
              !name.contains("/"), !name.contains("\\"), name != ".", name != ".." else { throw CommandsError("unsafe_attachment_path") }
        guard let resolved = realpath(profile.workingDirectory, nil) else { throw CommandsError("unsafe_attachment_path") }
        let workspace = String(cString: resolved); free(resolved)
        let root = URL(fileURLWithPath: workspace).appendingPathComponent(".commands-com/uploads").appendingPathComponent(conversation).appendingPathComponent(upload)
        try checkedDirectory(root, create: create)
        let original = URL(fileURLWithPath: name)
        let suffix = original.pathExtension.isEmpty ? "" : "." + original.pathExtension
        return root.appendingPathComponent(original.deletingPathExtension().lastPathComponent + "." + token + suffix)
    }
    private func readFile(_ file: URL, maxBytes: Int) throws -> Data {
        guard try checkedDirectory(file.deletingLastPathComponent(), create: false) else { throw CommandsError("attachment_not_ready") }
        let fd = open(file.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw CommandsError("attachment_not_ready") }; defer { close(fd) }
        return try NativeFileIO.read(fd: fd, maxBytes: maxBytes)
    }
    private func records(toleratingDamage: Bool = false) throws -> [[String: Any]] {
        guard try checkedDirectory(root, create: false) else { return [] }
        var result: [[String: Any]] = []
        for conversation in try FileManager.default.contentsOfDirectory(atPath: root.path) where NativeFileIO.validID(conversation) {
            let conversationRoot = root.appendingPathComponent(conversation)
            do {
                var retired = false
                for upload in try uploadNames(conversation, at: conversationRoot) where NativeFileIO.validID(upload) {
                    do {
                        let directory = try directory(conversation, upload), file = directory.appendingPathComponent("metadata.json")
                        if FileManager.default.fileExists(atPath: file.path) {
                            let record = try NativeFileIO.readObject(file)
                            guard record["conversation_id"] as? String == conversation, record["upload_id"] as? String == upload,
                                  let requester = record["requester_uid"] as? String, !requester.isEmpty,
                                  ["receiving", "complete", "aborting", "aborted"].contains(record["status"] as? String ?? "") else { throw CommandsError("upload_corrupt") }
                            if record["status"] as? String == "aborted", record["audit_event"] == nil, !locked.contains(conversation + ":" + upload) {
                                try retireAborted(directory, metadata: record, syncParent: false); retired = true
                            } else { result.append(record) }
                        }
                        if !toleratingDamage, result.count > 10_000 { throw CommandsError("over_quota") }
                    } catch {
                        guard toleratingDamage else { throw error }
                        scanFailures.append((conversation, upload, error))
                    }
                }
                if retired { try NativeFileIO.syncDirectory(conversationRoot) }
            } catch {
                guard toleratingDamage else { throw error }
                scanFailures.append((conversation, "", error))
            }
        }
        return result
    }

    private func retireAborted(_ directory: URL, metadata: [String: Any], syncParent: Bool = true) throws {
        guard metadata["status"] as? String == "aborted", metadata["audit_event"] == nil else { throw CommandsError("attachment_cleanup_pending") }
        try NativeFileIO.removeAbandonedTemporaryFiles(in: directory, legacyNames: ["metadata.json"])
        let files = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        guard files == ["metadata.json"] else { throw CommandsError("attachment_cleanup_pending") }
        // Only the audited metadata remains. A crash between unlink and rmdir
        // leaves an empty orphan handled by uploadNames on the next pass.
        guard unlink(directory.appendingPathComponent("metadata.json").path) == 0,
              rmdir(directory.path) == 0 else { throw CommandsError("attachment_cleanup_pending") }
        if syncParent { try NativeFileIO.syncDirectory(directory.deletingLastPathComponent()) }
    }

    private func maintenanceFailure(_ error: Error, conversation: String, upload: String) async throws {
        if error is NativeAuditFailure || error is CancellationError { throw error }
        try await audit.append(["event": "conversation.upload.maintenance_failed", "event_id": "upload-maintenance:\(UUID().uuidString)",
            "at": NativeFileIO.timestamp(), "device_id": profile.id, "conversation_id": conversation, "upload_id": upload,
            "error": error.localizedDescription])
    }

    private func maintenanceRecords() async throws -> (records: [[String: Any]], failedConversations: Set<String>) {
        scanFailures.removeAll()
        let found = try records(toleratingDamage: true), failures = scanFailures
        scanFailures.removeAll()
        for failure in failures { try await maintenanceFailure(failure.error, conversation: failure.conversation, upload: failure.upload) }
        return (found, Set(failures.map(\.conversation)))
    }

    /// Older rejected requests left empty directories without metadata. Remove
    /// only those recognizable, empty directories; preserve all unknown files,
    /// nonempty directories and symbolic links. unlinkat never follows the
    /// final entry and atomically refuses a directory that becomes nonempty.
    private func uploadNames(_ conversation: String, at directory: URL) throws -> [String] {
        guard try checkedDirectory(directory, create: false) else { return [] }
        let fd = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw CommandsError("unsafe_attachment_path") }
        defer { close(fd) }
        var names: [String] = [], removed = false
        for name in try FileManager.default.contentsOfDirectory(atPath: directory.path) {
            var info = stat()
            guard fstatat(fd, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else {
                if errno == ENOENT { continue }
                throw CommandsError("unsafe_attachment_path")
            }
            guard (info.st_mode & S_IFMT) == S_IFDIR else { continue }
            if info.st_uid == getuid(),
               name.range(of: "^up_[A-Za-z0-9_-]{1,140}$", options: .regularExpression) != nil,
               !locked.contains(conversation + ":" + name) {
                if unlinkat(fd, name, AT_REMOVEDIR) == 0 { removed = true; continue }
                guard [ENOTEMPTY, EEXIST, ENOENT].contains(errno) else { throw CommandsError("attachment_cleanup_pending") }
                if errno == ENOENT { continue }
            }
            names.append(name)
        }
        if removed, fsync(fd) != 0 { throw CommandsError("attachment_cleanup_pending") }
        return names
    }

    private func recoverCompleted(_ metadata: inout [String: Any], directory: URL, metadataURL: URL) async throws {
        guard metadata["status"] as? String == "complete" else { return }
        // Completion may have reached disk just before a crash or an audit
        // failure. Confirm its audit before releasing the durable reservation.
        try await flushAudit(&metadata, url: metadataURL)
        if metadata["finalizing"] as? Bool == true {
            try releaseFinalizationScratch(&metadata, directory: directory, metadataURL: metadataURL)
        }
    }
    private func reserved(_ record: [String: Any]) -> Int { record["reserved_bytes"] as? Int ?? (record["size"] as? Int ?? 0) * (record["expose"] as? Bool == true ? 2 : 1) }
    private func releaseFinalizationScratch(_ metadata: inout [String: Any], directory: URL, metadataURL: URL) throws {
        for index in 0..<(metadata["total_chunks"] as? Int ?? 0) {
            let chunk = directory.appendingPathComponent("chunk-\(index)")
            if unlink(chunk.path) != 0 && errno != ENOENT { throw CommandsError("attachment_cleanup_pending") }
        }
        metadata["reserved_bytes"] = (metadata["size"] as? Int ?? 0) * (metadata["expose"] as? Bool == true ? 2 : 1)
        metadata["finalizing"] = false
        try NativeFileIO.writeObject(metadata, to: metadataURL)
    }

    func expirePending() async throws {
        let cutoff = Date().addingTimeInterval(-600)
        let timestamp = ISO8601DateFormatter()
        timestamp.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let plainTimestamp = ISO8601DateFormatter()
        for record in try await maintenanceRecords().records {
            do {
            if record["status"] as? String == "complete" {
                guard let conversation = record["conversation_id"] as? String, let upload = record["upload_id"] as? String else { throw CommandsError("upload_corrupt") }
                let key = conversation + ":" + upload
                try await acquire(key)
                do {
                    let directory = try directory(conversation, upload), metadataURL = directory.appendingPathComponent("metadata.json")
                    var current = try NativeFileIO.readObject(metadataURL)
                    guard current["conversation_id"] as? String == conversation, current["upload_id"] as? String == upload else { throw CommandsError("upload_corrupt") }
                    try await recoverCompleted(&current, directory: directory, metadataURL: metadataURL)
                    locked.remove(key)
                } catch { locked.remove(key); throw error }
                continue
            }
            guard ["receiving", "aborting"].contains(record["status"] as? String ?? "") else { continue }
            guard let conversation = record["conversation_id"] as? String, let upload = record["upload_id"] as? String,
                  let requester = record["requester_uid"] as? String,
                  let stamp = record["last_activity_at"] as? String ?? record["created_at"] as? String,
                  let date = timestamp.date(from: stamp) ?? plainTimestamp.date(from: stamp), date < cutoff else { continue }
            _ = try await handle(kind: "attachment.abort", conversationID: conversation, requesterID: requester,
                payload: ["upload_id": upload], messageID: "expiry-" + upload)
            } catch {
                try await maintenanceFailure(error, conversation: record["conversation_id"] as? String ?? "", upload: record["upload_id"] as? String ?? "")
            }
        }
    }

    @discardableResult
    func purge(conversationIDs: [String]) async throws -> [String] {
        let deleted = Set(conversationIDs)
        let scan = try await maintenanceRecords()
        var failed = scan.failedConversations
        for original in scan.records where deleted.contains(original["conversation_id"] as? String ?? "") {
            guard let conversation = original["conversation_id"] as? String, let upload = original["upload_id"] as? String else { throw CommandsError("upload_corrupt") }
            let key = conversation + ":" + upload
            try await acquire(key)
            do {
                let directory = try directory(conversation, upload), metadataURL = directory.appendingPathComponent("metadata.json")
                var record = try NativeFileIO.readObject(metadataURL)
                try await flushAudit(&record, url: metadataURL)
                try await save(&record, to: metadataURL, event: "conversation.upload.deleted", eventID: "upload:\(key):deleted")
                try await removeContent(&record, directory: directory, metadataURL: metadataURL)
                // Only this store-owned upload directory is retired. The random
                // token prevents workspace cleanup from naming a sender's target.
                try FileManager.default.removeItem(at: directory)
                try NativeFileIO.syncDirectory(directory.deletingLastPathComponent())
                locked.remove(key)
            } catch {
                locked.remove(key); failed.insert(conversation)
                try await maintenanceFailure(error, conversation: conversation, upload: upload)
            }
        }
        return conversationIDs.filter { !failed.contains($0) }
    }

    private func removeContent(_ record: inout [String: Any], directory: URL, metadataURL: URL) async throws {
        try checkedDirectory(directory)
        if record["expose"] as? Bool == true, record["workspace_cleanup_preserved"] as? Bool != true {
            let exposed = try exposureURL(record)
            var info = stat()
            if lstat(exposed.path, &info) == 0 {
                var unchanged = false
                if (info.st_mode & S_IFMT) == S_IFREG, let size = record["size"] as? Int, info.st_size == Int64(size),
                   let data = try? readFile(exposed, maxBytes: limit("max_file_bytes", 20_971_520)),
                   AuditStore.digest(data) == record["sha256"] as? String {
                    var current = stat()
                    unchanged = lstat(exposed.path, &current) == 0 && current.st_dev == info.st_dev && current.st_ino == info.st_ino &&
                        current.st_size == info.st_size && current.st_mtimespec.tv_sec == info.st_mtimespec.tv_sec &&
                        current.st_mtimespec.tv_nsec == info.st_mtimespec.tv_nsec && current.st_ctimespec.tv_sec == info.st_ctimespec.tv_sec &&
                        current.st_ctimespec.tv_nsec == info.st_ctimespec.tv_nsec
                }
                if unchanged {
                    guard unlink(exposed.path) == 0 else { throw CommandsError("attachment_cleanup_pending") }
                    try NativeFileIO.syncDirectory(exposed.deletingLastPathComponent())
                } else {
                    // An exposed copy can become owner content through normal
                    // editing. Preserve it, durably explain why, and retire the
                    // private upload instead of disabling the host at retention.
                    // The marker prevents a retry from later deleting that file.
                    record["workspace_cleanup_preserved"] = true
                    let key = "\(record["conversation_id"] as? String ?? ""):\(record["upload_id"] as? String ?? "")"
                    try await save(&record, to: metadataURL, event: "conversation.upload.workspace_preserved",
                        eventID: "upload:\(key):workspace_preserved", details: ["reason": "modified_or_replaced", "path": exposed.path])
                }
            } else if errno != ENOENT { throw CommandsError("attachment_cleanup_pending") }
        }
        for index in 0..<(record["total_chunks"] as? Int ?? 0) {
            if unlink(directory.appendingPathComponent("chunk-\(index)").path) != 0 && errno != ENOENT { throw CommandsError("attachment_cleanup_pending") }
        }
        let content = directory.appendingPathComponent("content")
        if FileManager.default.fileExists(atPath: content.path) {
            try checkedDirectory(content); try FileManager.default.removeItem(at: content)
        }
    }
    private func save(_ metadata: inout [String: Any], to url: URL, event: String, eventID: String, details: [String: Any] = [:]) async throws {
        metadata["audit_event"] = details.merging(["event": event, "event_id": eventID, "at": NativeFileIO.timestamp(),
            "device_id": profile.id, "conversation_id": metadata["conversation_id"] ?? "", "upload_id": metadata["upload_id"] ?? "",
            "requester_uid": metadata["requester_uid"] ?? "", "name": metadata["name"] ?? "", "size": metadata["size"] ?? 0]) { _, fixed in fixed }
        try NativeFileIO.writeObject(metadata, to: url)
        try await flushAudit(&metadata, url: url)
    }
    private func flushAudit(_ metadata: inout [String: Any], url: URL) async throws {
        if let event = metadata["audit_event"] as? [String: Any] {
            try await audit.append(event); metadata.removeValue(forKey: "audit_event"); try NativeFileIO.writeObject(metadata, to: url)
        }
    }
    private func ack(_ record: [String: Any]) -> [String: Any] {
        var ack: [String: Any] = ["kind": "attachment.ack", "conversation_id": record["conversation_id"] ?? "", "upload_id": record["upload_id"] ?? "",
            "name": record["name"] ?? "", "size": record["size"] ?? 0, "status": record["status"] ?? "error",
            "received_chunks": (record["chunks"] as? [String: String])?.count ?? 0, "total_chunks": record["total_chunks"] ?? 0]
        ack["detected_mime"] = record["detected_mime"]; return ack
    }
    private static func integer(_ value: Any?) -> Int? {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(), number.doubleValue.isFinite,
              number.doubleValue >= 0, number.doubleValue < Double(Int.max), number.doubleValue.rounded() == number.doubleValue else { return nil }
        return number.intValue
    }
    private static func textMIME(_ value: String) -> Bool {
        value.hasPrefix("text/") || value.hasPrefix("message/") || value.hasSuffix("+json") || value.hasSuffix("+xml") || value.hasSuffix("+yaml") ||
        ["application/json", "application/xml", "application/javascript", "application/ecmascript", "application/x-yaml", "application/yaml", "application/toml", "application/x-sh", "application/sql", "application/csv", "application/x-ndjson", "application/graphql", "application/x-www-form-urlencoded"].contains(value)
    }
    private static func strictText(_ data: Data) -> String? {
        guard !data.contains(0), let text = String(data: data, encoding: .utf8) else { return nil }
        let bad = text.unicodeScalars.filter { ($0.value < 32 && ![9,10,13].contains($0.value)) || $0.value == 127 }.count
        guard text.isEmpty || Double(bad) / Double(text.unicodeScalars.count) < 0.05 else { return nil }; return text
    }
    private static func detectMIME(_ data: Data, fallback: String) -> String {
        let magic: [(String, [UInt8])] = [("application/pdf",[37,80,68,70]),("image/png",[137,80,78,71,13,10,26,10]),("image/jpeg",[255,216,255]),("image/gif",[71,73,70,56]),("image/bmp",[66,77]),("application/gzip",[31,139]),("application/x-elf",[127,69,76,70]),("application/x-mach-binary",[207,250,237,254]),("application/vnd.microsoft.portable-executable",[77,90]),("application/wasm",[0,97,115,109])]
        for (mime, prefix) in magic where data.starts(with: prefix) { return mime }
        if data.starts(with: [80,75,3,4]) || data.starts(with: [80,75,5,6]) || data.starts(with: [80,75,7,8]) {
            let head = String(decoding: data.prefix(4096), as: UTF8.self)
            for (path, mime) in [("word/", "wordprocessingml.document"), ("xl/", "spreadsheetml.sheet"), ("ppt/", "presentationml.presentation")] where head.contains(path) { return "application/vnd.openxmlformats-officedocument." + mime }
            return "application/zip"
        }
        return fallback
    }
}
