import CryptoKit
import Darwin
import Foundation

/// Read-only document tools run with a fresh HOME. Only the selected Claude
/// transcript and subagent metadata cross this boundary, never settings/hooks.
final class NativeClaudeSessionIsolation: @unchecked Sendable {
    let home: URL
    private let originalRoot: URL
    private let isolatedRoot: URL
    private let isolatedKey: String
    private var originalKey: String
    private let lock = NSLock()
    private var mirrored: [String: MirrorState] = [:]
    private static let maximumBytes = 64 * 1024 * 1024

    init(environment: [String: String], cwd: String, resumeSessionID: String?) throws {
        home = FileManager.default.temporaryDirectory.appendingPathComponent("commands-read-only-shell-\(UUID().uuidString)")
        let config = environment["CLAUDE_CONFIG_DIR"]?.trimmingCharacters(in: .whitespacesAndNewlines)
        let configPath = (config?.isEmpty == false ? config! : (environment["HOME"] ?? FileManager.default.homeDirectoryForCurrentUser.path) + "/.claude")
        let projects = URL(fileURLWithPath: configPath).appendingPathComponent("projects")
        // The original SDK sessionStore also creates the normal projects root.
        try Self.createRoot(projects)
        originalRoot = URL(fileURLWithPath: NativePermissionPolicy.normalizePath(projects.path))
        isolatedRoot = home.appendingPathComponent(".claude/projects")
        let canonicalCwd = NativePermissionPolicy.normalizePath(cwd)
        // The isolated process always has CLAUDE_CONFIG_DIR set, so its valid
        // project-name override is effective even when the original HOME did not.
        isolatedKey = Self.projectOverride(environment["CLAUDE_CODE_PROJECT_DIR_NAME"]) ?? Self.projectKey(canonicalCwd)
        originalKey = isolatedKey
        do {
            try Self.createRoot(home); try Self.createRoot(isolatedRoot)
            if let session = resumeSessionID {
                try Self.validateSession(session)
                do {
                    originalKey = try existingProject(session: session)
                    try importSession(session)
                } catch {
                    let unavailable = ["claude_session_store_transcript_missing", "claude_session_store_invalid_jsonl",
                        "claude_session_store_invalid_metadata", "claude_session_store_read_failed", "claude_session_store_transcript_changed"]
                    if unavailable.contains(error.localizedDescription) {
                        throw NativeProviderError(code: "provider_session_invalid", message: "Claude's saved transcript is unavailable or damaged; restore context from the durable conversation.")
                    }
                    throw error
                }
            }
        } catch { try? FileManager.default.removeItem(at: home); throw error }
    }

    func flush(sessionID: String?) throws {
        guard let sessionID else { return }
        try Self.validateSession(sessionID)
        lock.lock(); defer { lock.unlock() }
        let files = try sessionFiles(sessionID, root: isolatedRoot, project: isolatedKey)
        for suffix in files {
            guard let source = try readFile(root: isolatedRoot, components: [isolatedKey] + suffix.split(separator: "/").map(String.init)) else { continue }
            let normalized = try Self.validated(source.bytes, metadata: suffix.hasSuffix(".meta.json"))
            let prior = mirrored[suffix]
            if !suffix.hasSuffix(".meta.json"), let prior {
                guard prior.source.matches(Data(normalized.prefix(prior.source.count))) else { throw CommandsError("claude_session_store_source_changed") }
            }
            let destination = try writeMirror(normalized, suffix: suffix, prior: prior, metadata: suffix.hasSuffix(".meta.json"))
            mirrored[suffix] = MirrorState(source: Digest(normalized), destination: destination)
        }
    }

    func remove() { lock.lock(); defer { lock.unlock() }; try? FileManager.default.removeItem(at: home) }

    /// Same UTF-16 sanitization, signed 32-bit hash and length limit as Claude.
    static func projectKey(_ cwd: String) -> String {
        var safe = "", hash: Int32 = 0
        for unit in cwd.utf16 {
            hash = hash &* 31 &+ Int32(unit)
            if (48...57).contains(unit) || (65...90).contains(unit) || (97...122).contains(unit) { safe.append(Character(UnicodeScalar(unit)!)) }
            else { safe.append("-") }
        }
        guard safe.count > 200 else { return safe }
        return String(safe.prefix(200)) + "-" + String(abs(Int64(hash)), radix: 36)
    }

    static func projectOverride(_ value: String?) -> String? {
        guard let value, value.range(of: #"^[A-Za-z0-9_-]{1,64}$"#, options: .regularExpression) != nil,
              value.range(of: #"^(con|prn|aux|nul|com[0-9]|lpt[0-9])$"#, options: [.regularExpression, .caseInsensitive]) == nil else { return nil }
        return value
    }

    private func existingProject(session: String) throws -> String {
        if try readFile(root: originalRoot, components: [originalKey, session + ".jsonl"]) != nil { return originalKey }
        let projects = try FileManager.default.contentsOfDirectory(atPath: originalRoot.path)
        guard projects.count <= 20_000 else { throw CommandsError("Claude session index exceeds the supported size.") }
        var matches: [String] = []
        for project in projects.sorted() where Self.validSegment(project) {
            // Scan only the selected UUID. An unrelated unsafe project is not a
            // candidate; an unsafe selected transcript still fails closed.
            let candidate = originalRoot.appendingPathComponent(project).appendingPathComponent(session + ".jsonl")
            var info = stat()
            guard lstat(candidate.path, &info) == 0 else { continue }
            _ = try readFile(root: originalRoot, components: [project, session + ".jsonl"])
            matches.append(project)
        }
        guard matches.count <= 1 else { throw CommandsError("claude_session_store_ambiguous_session") }
        guard let project = matches.first else { throw NativeProviderError(code: "provider_session_invalid", message: "Claude session transcript is no longer available.") }
        return project
    }

    private func importSession(_ session: String) throws {
        let files = try sessionFiles(session, root: originalRoot, project: originalKey)
        guard files.contains(session + ".jsonl") else { throw CommandsError("claude_session_store_transcript_missing") }
        for suffix in files {
            let components = suffix.split(separator: "/").map(String.init)
            guard let snapshot = try readFile(root: originalRoot, components: [originalKey] + components) else { throw CommandsError("claude_session_store_transcript_changed") }
            let normalized = try Self.validated(snapshot.bytes, metadata: suffix.hasSuffix(".meta.json"))
            if suffix == session + ".jsonl", normalized.isEmpty { throw CommandsError("claude_session_store_transcript_missing") }
            let parent = try parentFD(root: isolatedRoot, components: [isolatedKey] + components, create: true)
            defer { close(parent) }
            let fd = openat(parent, components.last!, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard fd >= 0 else { throw CommandsError("claude_session_store_unsafe_transcript") }
            defer { close(fd) }
            try NativeFileIO.writeAll(fd: fd, data: normalized)
            try MacDurability.syncFile(fd)
            guard fsync(parent) == 0 else { throw CommandsError("claude_session_store_write_failed") }
            mirrored[suffix] = MirrorState(source: Digest(normalized), destination: Digest(snapshot.bytes))
        }
    }

    private func sessionFiles(_ session: String, root: URL, project: String) throws -> [String] {
        var files: [String] = []
        for suffix in [session + ".jsonl", session + ".meta.json"] {
            if try readFile(root: root, components: [project, suffix]) != nil { files.append(suffix) }
        }
        let subtree = root.appendingPathComponent(project).appendingPathComponent(session)
        var info = stat()
        guard lstat(subtree.path, &info) == 0 else {
            if errno == ENOENT { return files }
            throw CommandsError("claude_session_store_unsafe_parent")
        }
        // Open the directory chain without following any child symlinks before
        // enumerating; every discovered file is reopened through that same rule.
        let parent = try parentFD(root: root, components: [project, session, "probe"], create: false)
        guard parent >= 0 else { throw CommandsError("claude_session_store_unsafe_parent") }; close(parent)
        var enumerationFailed = false
        guard let enumerator = FileManager.default.enumerator(at: subtree, includingPropertiesForKeys: nil, options: [], errorHandler: { _, _ in enumerationFailed = true; return false }) else { throw CommandsError("claude_session_store_read_failed") }
        let subtreePath = NativePermissionPolicy.normalizePath(subtree.path)
        var count = 0
        for case let file as URL in enumerator {
            count += 1
            guard count <= 1000 else { throw CommandsError("Claude session contains too many records.") }
            var entry = stat()
            guard lstat(file.path, &entry) == 0, (entry.st_mode & S_IFMT) != S_IFLNK else { throw CommandsError("claude_session_store_unsafe_transcript") }
            if (entry.st_mode & S_IFMT) == S_IFDIR { continue }
            // Do not import tool-result spools as resumable or trusted files.
            guard file.pathExtension == "jsonl" || file.lastPathComponent.hasSuffix(".meta.json") else { continue }
            let filePath = NativePermissionPolicy.normalizePath(file.path)
            guard filePath.hasPrefix(subtreePath + "/") else { throw CommandsError("claude_session_store_parent_escape") }
            let suffix = session + "/" + filePath.dropFirst(subtreePath.count + 1)
            guard suffix.split(separator: "/").allSatisfy({ Self.validSegment(String($0)) }) else { throw CommandsError("claude_session_store_invalid_subpath") }
            files.append(String(suffix))
        }
        guard !enumerationFailed else { throw CommandsError("claude_session_store_read_failed") }
        return files.sorted()
    }

    private func writeMirror(_ source: Data, suffix: String, prior: MirrorState?, metadata: Bool) throws -> Digest {
        let components = [originalKey] + suffix.split(separator: "/").map(String.init)
        let parent = try parentFD(root: originalRoot, components: components, create: true)
        defer { close(parent) }
        let name = components.last!
        var initial = stat()
        let exists = fstatat(parent, name, &initial, AT_SYMLINK_NOFOLLOW) == 0
        if !exists, errno != ENOENT { throw CommandsError("claude_session_store_read_failed") }
        guard exists || prior == nil else { throw CommandsError("claude_session_store_destination_changed") }
        let flags = O_RDWR | O_NOFOLLOW | O_CLOEXEC | (exists ? O_APPEND : O_CREAT | O_EXCL)
        let fd = openat(parent, name, flags, 0o600)
        guard fd >= 0 else { throw CommandsError("claude_session_store_unsafe_transcript") }
        defer { close(fd) }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { throw CommandsError("claude_session_store_destination_busy") }
        defer { _ = flock(fd, LOCK_UN) }
        let snapshot = try snapshot(fd: fd)
        if exists, Stamp(initial) != snapshot.stamp { throw CommandsError("claude_session_store_transcript_changed") }
        if let prior, !prior.destination.matches(snapshot.bytes) { throw CommandsError("claude_session_store_destination_changed") }
        let target = try Self.validated(snapshot.bytes, metadata: metadata, allowEmpty: !exists)
        if metadata {
            if source == snapshot.bytes { return Digest(snapshot.bytes) }
            guard !exists || prior != nil else { throw CommandsError("claude_session_store_destination_changed") }
            // Metadata is small and mutable. Write through the checked inode;
            // never replace a concurrent writer's renamed destination.
            try verify(fd: fd, parent: parent, name: name, expected: snapshot.stamp)
            guard fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_APPEND) == 0,
                  lseek(fd, 0, SEEK_SET) == 0 else { throw CommandsError("claude_session_store_write_failed") }
            try NativeFileIO.writeAll(fd: fd, data: source)
            guard ftruncate(fd, off_t(source.count)) == 0 else { throw CommandsError("claude_session_store_write_failed") }
        } else {
            guard source.starts(with: target) else { throw CommandsError("claude_session_store_destination_changed") }
            // A CLI may be between writes. Drop only an unterminated invalid tail,
            // exactly as the original SessionStore's guarded tail repair does.
            if source == snapshot.bytes { return Digest(snapshot.bytes) }
            try verify(fd: fd, parent: parent, name: name, expected: snapshot.stamp)
            let prefix = Self.commonPrefix(snapshot.bytes, target)
            if prefix < snapshot.bytes.count {
                guard ftruncate(fd, off_t(prefix)) == 0 else { throw CommandsError("claude_session_store_write_failed") }
            }
            guard lseek(fd, 0, SEEK_END) >= 0 else { throw CommandsError("claude_session_store_write_failed") }
            try NativeFileIO.writeAll(fd: fd, data: Data(source.dropFirst(prefix)))
        }
        try MacDurability.syncFile(fd)
        guard fsync(parent) == 0 else { throw CommandsError("claude_session_store_write_failed") }
        let written = try self.snapshot(fd: fd)
        guard written.bytes == source else { throw CommandsError("claude_session_store_transcript_changed") }
        try verify(fd: fd, parent: parent, name: name, expected: written.stamp)
        return Digest(written.bytes)
    }

    private func readFile(root: URL, components: [String]) throws -> Snapshot? {
        let parent = try parentFD(root: root, components: components, create: false)
        if parent < 0 { return nil }; defer { close(parent) }
        let name = components.last!
        var initial = stat()
        guard fstatat(parent, name, &initial, AT_SYMLINK_NOFOLLOW) == 0 else {
            if errno == ENOENT { return nil }; throw CommandsError("claude_session_store_read_failed")
        }
        let fd = openat(parent, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { throw CommandsError("claude_session_store_unsafe_transcript") }; defer { close(fd) }
        let value = try snapshot(fd: fd)
        guard Stamp(initial) == value.stamp else { throw CommandsError("claude_session_store_transcript_changed") }
        try verify(fd: fd, parent: parent, name: name, expected: value.stamp)
        return value
    }

    private func parentFD(root: URL, components: [String], create: Bool) throws -> Int32 {
        guard !components.isEmpty, components.allSatisfy(Self.validSegment) else { throw CommandsError("claude_session_store_invalid_subpath") }
        var fd = open(root.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw CommandsError("claude_session_store_unsafe_parent") }
        do {
            try Self.checkDirectory(fd)
            for segment in components.dropLast() {
                if create, mkdirat(fd, segment, 0o700) != 0, errno != EEXIST { throw CommandsError("claude_session_store_write_failed") }
                let child = openat(fd, segment, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                if child < 0, !create, errno == ENOENT { close(fd); return -1 }
                guard child >= 0 else { throw CommandsError("claude_session_store_unsafe_parent") }
                close(fd); fd = child; try Self.checkDirectory(fd)
            }
            return fd
        } catch { close(fd); throw error }
    }

    private func snapshot(fd: Int32) throws -> Snapshot {
        var before = stat(), after = stat()
        guard fstat(fd, &before) == 0, (before.st_mode & S_IFMT) == S_IFREG,
              before.st_uid == getuid(), before.st_mode & 0o022 == 0 else { throw CommandsError("claude_session_store_unsafe_transcript") }
        let bytes = try NativeFileIO.read(fd: fd, maxBytes: Self.maximumBytes)
        guard fstat(fd, &after) == 0, Stamp(before) == Stamp(after) else { throw CommandsError("claude_session_store_transcript_changed") }
        return Snapshot(bytes: bytes, stamp: Stamp(after))
    }
    private func verify(fd: Int32, parent: Int32, name: String, expected: Stamp) throws {
        var opened = stat(), path = stat()
        guard fstat(fd, &opened) == 0, fstatat(parent, name, &path, AT_SYMLINK_NOFOLLOW) == 0,
              Stamp(opened) == expected, Stamp(path) == expected else { throw CommandsError("claude_session_store_transcript_changed") }
    }
    private static func checkDirectory(_ fd: Int32) throws {
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR, info.st_uid == getuid(), info.st_mode & 0o022 == 0 else { throw CommandsError("claude_session_store_unsafe_parent") }
    }
    private static func createRoot(_ url: URL) throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let canonical = NativePermissionPolicy.normalizePath(url.path)
        let fd = open(canonical, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw CommandsError("claude_session_store_unsafe_parent") }; defer { close(fd) }
        try checkDirectory(fd)
    }
    private static func validateSession(_ value: String) throws {
        guard value.range(of: #"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"#, options: [.regularExpression, .caseInsensitive]) != nil else { throw CommandsError("claude_session_store_invalid_session_id") }
    }
    private static func validSegment(_ value: String) -> Bool {
        value != "." && value != ".." && value.range(of: #"^[A-Za-z0-9._-]{1,240}$"#, options: .regularExpression) != nil
    }
    private static func validated(_ bytes: Data, metadata: Bool, allowEmpty: Bool = false) throws -> Data {
        if metadata {
            if allowEmpty && bytes.isEmpty { return bytes }
            guard bytes.count <= 1024 * 1024, (try? NativeJSON.parse(bytes)) is [String: Any] else { throw CommandsError("claude_session_store_invalid_metadata") }
            return bytes
        }
        var result = Data(), offset = 0
        while offset < bytes.count {
            let newline = bytes[offset...].firstIndex(of: 10), end = newline ?? bytes.count
            let line = Data(bytes[offset..<end])
            if !line.isEmpty {
                guard (try? NativeJSON.parse(line, options: [.fragmentsAllowed])) != nil else {
                    if newline == nil { break }
                    throw CommandsError("claude_session_store_invalid_jsonl")
                }
            }
            result.append(line); result.append(10)
            offset = newline.map { $0 + 1 } ?? bytes.count
        }
        return result
    }
    private static func commonPrefix(_ a: Data, _ b: Data) -> Int { zip(a, b).prefix(while: { $0 == $1 }).count }
    private struct Digest {
        let count: Int, hash: Data
        init(_ bytes: Data) { count = bytes.count; hash = Data(SHA256.hash(data: bytes)) }
        func matches(_ bytes: Data) -> Bool { count == bytes.count && hash == Data(SHA256.hash(data: bytes)) }
    }
    private struct MirrorState { let source: Digest, destination: Digest }
    private struct Snapshot { let bytes: Data, stamp: Stamp }
    private struct Stamp: Equatable {
        let dev: Int32, ino: UInt64, size: Int64, uid: UInt32, mode: UInt16
        let mtimeSeconds: Int, mtimeNanos: Int, ctimeSeconds: Int, ctimeNanos: Int
        init(_ value: stat) {
            dev = value.st_dev; ino = value.st_ino; size = value.st_size; uid = value.st_uid; mode = value.st_mode
            mtimeSeconds = value.st_mtimespec.tv_sec; mtimeNanos = value.st_mtimespec.tv_nsec
            ctimeSeconds = value.st_ctimespec.tv_sec; ctimeNanos = value.st_ctimespec.tv_nsec
        }
    }
}
