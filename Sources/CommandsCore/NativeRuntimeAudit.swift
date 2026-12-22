import Darwin
import Foundation

struct NativeAuditFailure: Error, LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// Original Commands audit JSONL vocabulary, including stable `event_id` values.
/// This is separate from the menu application's hash-chained activity journal.
actor NativeRuntimeAudit {
    let url: URL
    private let maxBytes: Int
    private var cachedIdentity: String?
    private var cachedIDs = Set<String>()
    private var cachedEvents: [String: String] = [:]
    private(set) var reloadCount = 0
    init(url: URL, maxBytes: Int = 64 * 1024 * 1024) { self.url = url; self.maxBytes = maxBytes }

    func append(_ event: [String: Any]) throws {
        do { try appendEvent(event) }
        catch { cachedIdentity = nil; cachedIDs.removeAll(); cachedEvents.removeAll(); throw NativeAuditFailure(message: error.localizedDescription) }
    }

    private func appendEvent(_ event: [String: Any]) throws {
        try NativeFileIO.privateDirectory(url.deletingLastPathComponent())
        let fd = open(url.path, O_RDWR | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw CommandsError("Cannot open the agent audit trail.") }
        defer { _ = flock(fd, LOCK_UN); close(fd) }
        guard flock(fd, LOCK_EX) == 0 else { throw CommandsError("Cannot lock the agent audit trail.") }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_size >= 0, info.st_size <= maxBytes else { throw CommandsError("Invalid agent audit file.") }
        if info.st_mode & 0o777 != 0o600 {
            guard fchmod(fd, 0o600) == 0, fstat(fd, &info) == 0 else { throw CommandsError("Cannot secure the agent audit trail.") }
        }
        var count = Int(info.st_size)
        if cachedIdentity != identity(info) {
            var bytes = try NativeFileIO.read(fd: fd, maxBytes: maxBytes)
            if !bytes.isEmpty, bytes.last != 10 {
                let end = bytes.lastIndex(of: 10).map { $0 + 1 } ?? 0
                let tail = bytes.subdata(in: end..<bytes.count)
                try NativeFileIO.write(tail, to: url.deletingLastPathComponent().appendingPathComponent("audit-recovery-\(UUID().uuidString).fragment"))
                guard ftruncate(fd, off_t(end)) == 0 else { throw CommandsError("Cannot recover the agent audit trail.") }
                try MacDurability.syncFile(fd)
                bytes.removeSubrange(end..<bytes.count)
            }
            cachedIDs.removeAll(keepingCapacity: true); cachedEvents.removeAll(keepingCapacity: true); reloadCount += 1
            for line in bytes.split(separator: 10) {
                if let existing = try? NativeJSON.parse( Data(line)) as? [String: Any], let id = existing["event_id"] as? String, !id.isEmpty {
                    cachedIDs.insert(id); cachedEvents[id] = try signature(existing)
                }
            }
            count = bytes.count
        }
        let id = event["event_id"] as? String
        if let id, !id.isEmpty, cachedIDs.contains(id) {
            guard cachedEvents[id] == (try signature(event)) else { throw CommandsError("audit_event_id_conflict") }
            // A previous append may have reached the page cache before fsync
            // failed. An idempotent retry still owes durability.
            try MacDurability.syncFile(fd)
            try NativeFileIO.syncDirectory(url.deletingLastPathComponent())
            try MacDurability.syncFile(fd)
            guard fstat(fd, &info) == 0 else { throw CommandsError("Cannot verify the agent audit trail.") }
            cachedIdentity = identity(info)
            return
        }
        var line = try NativeJSON.data(withJSONObject: event, options: [.sortedKeys, .withoutEscapingSlashes]); line.append(10)
        guard count + line.count <= maxBytes else { throw CommandsError("Agent audit log is full; archive it before retrying.") }
        try NativeFileIO.writeAll(fd: fd, data: line)
        try MacDurability.syncFile(fd)
        try NativeFileIO.syncDirectory(url.deletingLastPathComponent())
        try MacDurability.syncFile(fd)
        if let id, !id.isEmpty { cachedIDs.insert(id); cachedEvents[id] = try signature(event) }
        guard fstat(fd, &info) == 0 else { throw CommandsError("Cannot verify the agent audit trail.") }
        cachedIdentity = identity(info)
    }
    private func identity(_ info: stat) -> String {
        "\(info.st_dev):\(info.st_ino):\(info.st_size):\(info.st_mtimespec.tv_sec):\(info.st_mtimespec.tv_nsec):\(info.st_ctimespec.tv_sec):\(info.st_ctimespec.tv_nsec)"
    }
    private func signature(_ event: [String: Any]) throws -> String {
        var content = event
        content.removeValue(forKey: "at") // Retry time is not event identity.
        return AuditStore.digest(try NativeJSON.data(withJSONObject: content, options: [.sortedKeys, .withoutEscapingSlashes]))
    }
}

enum NativeFileIO {
    static func privateDirectory(_ url: URL) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        var info = stat()
        guard lstat(url.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR else { throw CommandsError("Unsafe runtime directory.") }
        guard chmod(url.path, 0o700) == 0 else { throw CommandsError("Cannot secure the runtime directory.") }
    }
    static func readJSON(_ url: URL, maxBytes: Int = 16 * 1024 * 1024) throws -> Any {
        // Reject special files in read(fd:) without blocking while opening a FIFO.
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw CommandsError("Cannot read configuration: \(url.lastPathComponent)") }
        defer { close(fd) }
        let data = try read(fd: fd, maxBytes: maxBytes)
        do { return try NativeJSON.parse( data) }
        catch { throw CommandsError("Invalid JSON in \(url.lastPathComponent).") }
    }
    static func readObject(_ url: URL, maxBytes: Int = 16 * 1024 * 1024) throws -> [String: Any] {
        guard let object = try readJSON(url, maxBytes: maxBytes) as? [String: Any] else { throw CommandsError("Expected an object in \(url.lastPathComponent).") }; return object
    }
    static func read(fd: Int32, maxBytes: Int) throws -> Data {
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_size >= 0, info.st_size <= maxBytes else { throw CommandsError("Invalid or oversized runtime file.") }
        var data = Data(count: Int(info.st_size)), offset = 0
        while offset < data.count {
            let total = data.count
            let count = data.withUnsafeMutableBytes { pread(fd, $0.baseAddress!.advanced(by: offset), total - offset, off_t(offset)) }
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { throw CommandsError("Cannot read runtime file.") }; offset += count
        }
        return data
    }
    static func writeObject(_ object: [String: Any], to url: URL) throws {
        var data = try NativeJSON.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes]); data.append(10)
        guard data.count <= 64 * 1024 * 1024 else { throw CommandsError("Runtime record exceeds the storage limit.") }
        try write(data, to: url)
    }
    static func write(_ data: Data, to url: URL) throws {
        let parent = url.deletingLastPathComponent()
        try privateDirectory(parent)
        // A maximum-length destination must not make its temporary filename
        // exceed NAME_MAX. The random name is independent of caller input.
        let temporary = parent.appendingPathComponent(".commands-write.\(UUID().uuidString).tmp")
        let fd = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw CommandsError("Cannot create runtime file.") }
        defer { close(fd); unlink(temporary.path) }
        try writeAll(fd: fd, data: data)
        try MacDurability.syncFile(fd)
        guard rename(temporary.path, url.path) == 0 else { throw CommandsError("Cannot commit runtime file.") }
        try syncDirectory(parent)
        try MacDurability.syncFile(fd)
    }
    static func writeAll(fd: Int32, data: Data) throws {
        var offset = 0
        while offset < data.count {
            let count = data.withUnsafeBytes { Darwin.write(fd, $0.baseAddress!.advanced(by: offset), data.count - offset) }
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { throw CommandsError("Cannot write runtime file.") }; offset += count
        }
    }
    static func syncDirectory(_ url: URL) throws {
        let fd = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw CommandsError("Cannot open runtime directory.") }; defer { close(fd) }
        guard fsync(fd) == 0 else { throw CommandsError("Cannot flush runtime directory.") }
    }
    static func removeAbandonedTemporaryFiles(in directory: URL, legacyNames: [String]) throws {
        let uuid = "[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
        let bases = ["commands-write"] + legacyNames
        let pattern = "^\\.(?:" + bases.map(NSRegularExpression.escapedPattern(for:)).joined(separator: "|") + ")\\." + uuid + "\\.tmp$"
        var removed = false
        for name in try FileManager.default.contentsOfDirectory(atPath: directory.path) where name.range(of: pattern, options: .regularExpression) != nil {
            let url = directory.appendingPathComponent(name)
            var info = stat()
            guard lstat(url.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
                  info.st_uid == getuid(), info.st_mode & 0o777 == 0o600 else { continue }
            guard unlink(url.path) == 0 else { throw CommandsError("runtime_cleanup_failed") }
            removed = true
        }
        if removed { try syncDirectory(directory) }
    }
    static func timestamp() -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: Date())
    }
    static func validID(_ id: String) -> Bool {
        !id.isEmpty && id.utf8.count <= 160 && id.range(of: "^[A-Za-z0-9][A-Za-z0-9_-]*$", options: .regularExpression) != nil
    }
}
