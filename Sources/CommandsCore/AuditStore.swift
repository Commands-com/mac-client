import Foundation
import CryptoKit
import Darwin

public struct AuditEvent: Codable, Identifiable, Sendable {
    public var id: String
    public var timestamp: String
    public var kind: String
    public var source: RequestSource
    public var agentID: String?
    public var requestID: String?
    public var detail: String
    public var metadata: [String: String]
    public var previousHash: String
    public var hash: String

    public init(id: String = UUID().uuidString, timestamp: String = ISO8601DateFormatter().string(from: Date()),
                kind: String, source: RequestSource, agentID: String? = nil, requestID: String? = nil,
                detail: String, metadata: [String: String] = [:]) {
        self.id = id; self.timestamp = timestamp; self.kind = kind; self.source = source
        self.agentID = agentID; self.requestID = requestID; self.detail = detail; self.metadata = metadata
        self.previousHash = ""; self.hash = ""
    }
}

/// An append-only, fsync'd journal. Writes fail closed; no unlogged work is admitted.
/// The hash chain detects edits to existing records, not malicious truncation of the tail.
public actor AuditStore {
    public nonisolated let fileURL: URL
    private let maxBytes: Int
    private let encoder: JSONEncoder
    private let syncJournal: @Sendable (Int32) -> Int32
    private var loaded = false
    private var events: [AuditEvent] = []
    private var ids = Set<String>()
    private var size = 0
    private var fileIdentity: String?
    private var requestBytes: [String: Int] = [:]
    private var terminalRequests = Set<String>()

    // The journal flock also serializes this private sidecar across processes.
    // Consumption is derived from committed journal rows, so a crash between
    // two files cannot accidentally make spent capacity available again.
    private struct Reservation: Codable {
        var pid: Int32
        var seconds: UInt64
        var microseconds: UInt64
        var budget: Int
        var terminalBytes: Int
    }
    private var reservationsURL: URL { fileURL.appendingPathExtension("reservations.json") }
    private static let terminalKinds: Set<String> = ["request.completed", "request.cancelled", "request.failed"]


    public init(fileURL: URL = AuditStore.defaultURL, maxBytes: Int = 64 * 1024 * 1024) {
        self.fileURL = fileURL; self.maxBytes = maxBytes
        syncJournal = { fd in
            do { try MacDurability.syncFile(fd); return 0 } catch { return -1 }
        }
        encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    }

    // Exercises failed durable writes without depending on a damaged filesystem.
    init(fileURL: URL, maxBytes: Int = 64 * 1024 * 1024, syncJournal: @escaping @Sendable (Int32) -> Int32) {
        self.fileURL = fileURL; self.maxBytes = maxBytes; self.syncJournal = syncJournal
        encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    }

    public static var defaultURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/Commands Menu/audit.jsonl")
    }

    public static func digest(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func checkedHash(_ event: AuditEvent) throws -> String {
        var value = event; value.hash = ""
        return Self.digest(try encoder.encode(value))
    }

    private func openJournal() throws -> Int32 {
        let fm = FileManager.default
        try fm.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: fileURL.deletingLastPathComponent().path)
        let fd = Darwin.open(fileURL.path, O_RDWR | O_CREAT | O_NOFOLLOW | O_APPEND | O_NONBLOCK | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw CommandsError("Cannot open the audit trail: \(String(cString: strerror(errno)))") }
        guard flock(fd, LOCK_EX) == 0, fchmod(fd, 0o600) == 0 else {
            close(fd); throw CommandsError("Cannot secure the audit trail.")
        }
        let directory = Darwin.open(fileURL.deletingLastPathComponent().path, O_RDONLY)
        guard directory >= 0 else { close(fd); throw CommandsError("Cannot open the audit directory.") }
        let synced = fsync(directory)
        close(directory)
        guard synced == 0 else { close(fd); throw CommandsError("Cannot flush the audit directory.") }
        return fd
    }

    private func load(fd: Int32) throws {
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else {
            throw CommandsError("The audit trail must be a regular file.")
        }
        let identity = "\(info.st_dev):\(info.st_ino):\(info.st_size):\(info.st_mtimespec.tv_sec):\(info.st_mtimespec.tv_nsec)"
        if loaded && identity == fileIdentity { return }
        guard info.st_size <= maxBytes else { throw CommandsError("The audit trail is full. Archive it before continuing.") }
        // Read the locked inode, never reopen a path that may have been replaced.
        var data = Data(count: Int(info.st_size))
        try data.withUnsafeMutableBytes { raw in
            var offset = 0
            while offset < raw.count {
                let count = pread(fd, raw.baseAddress!.advanced(by: offset), raw.count - offset, off_t(offset))
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { throw CommandsError("Cannot read the audit trail.") }
                offset += count
            }
        }
        // Never silently discard evidence: save an interrupted append before repair.
        var complete = data
        if !data.isEmpty && data.last != 10 {
            let cut = data.lastIndex(of: 10).map { $0 + 1 } ?? 0
            let fragmentURL = fileURL.deletingLastPathComponent().appendingPathComponent("audit-recovery-\(UUID().uuidString).fragment")
            try NativeFileIO.write(Data(data.suffix(from: cut)), to: fragmentURL)
            guard ftruncate(fd, off_t(cut)) == 0, syncJournal(fd) == 0 else {
                throw CommandsError("Cannot recover an interrupted audit write.")
            }
            complete = Data(data.prefix(cut))
        }
        var result: [AuditEvent] = []
        var seen = Set<String>()
        var previous = ""
        var consumed: [String: Int] = [:], terminals = Set<String>()
        for line in complete.split(separator: 10, omittingEmptySubsequences: false).dropLast() {
            guard !line.isEmpty, let event = try? JSONDecoder().decode(AuditEvent.self, from: Data(line)),
                  event.previousHash == previous, try checkedHash(event) == event.hash,
                  seen.insert(event.id).inserted else {
                throw CommandsError("Audit integrity check failed. Preserve the file and investigate before continuing.")
            }
            result.append(event); previous = event.hash
            if let requestID = event.requestID, event.kind != "request.started" {
                consumed[requestID, default: 0] += line.count + 1
                if Self.terminalKinds.contains(event.kind) { terminals.insert(requestID) }
            }
        }
        events = result; ids = seen; size = complete.count; loaded = true
        requestBytes = consumed; terminalRequests = terminals
        fstat(fd, &info)
        fileIdentity = "\(info.st_dev):\(info.st_ino):\(info.st_size):\(info.st_mtimespec.tv_sec):\(info.st_mtimespec.tv_nsec)"
    }

    private func encoded(_ input: AuditEvent, estimate: Bool = false) throws -> (AuditEvent, Data) {
        var event = input
        event.previousHash = estimate ? String(repeating: "0", count: 64) : (events.last?.hash ?? "")
        event.hash = try checkedHash(event)
        var line = try encoder.encode(event); line.append(10)
        return (event, line)
    }

    private static func owner() throws -> (Int32, UInt64, UInt64) {
        var info = proc_bsdinfo()
        let pid = getpid(), count = MemoryLayout<proc_bsdinfo>.size
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, Int32(count)) == count else {
            throw CommandsError("Cannot verify the audit reservation owner.")
        }
        return (pid, info.pbi_start_tvsec, info.pbi_start_tvusec)
    }

    private static func ownerHasEnded(_ reservation: Reservation) -> Bool {
        var info = proc_bsdinfo()
        let count = MemoryLayout<proc_bsdinfo>.size
        errno = 0
        guard proc_pidinfo(reservation.pid, PROC_PIDTBSDINFO, 0, &info, Int32(count)) == count else {
            // Ambiguous permission failures retain capacity. Never replay work.
            return Darwin.kill(reservation.pid, 0) == -1 && errno == ESRCH
        }
        return info.pbi_status == SZOMB || info.pbi_start_tvsec != reservation.seconds ||
            info.pbi_start_tvusec != reservation.microseconds
    }

    private func readReservations(fd: Int32) throws -> [String: Reservation] {
        var info = stat()
        guard lstat(reservationsURL.path, &info) == 0 else {
            if errno == ENOENT { return [:] }
            throw CommandsError("Cannot inspect audit capacity reservations.")
        }
        guard (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == getuid(), info.st_size <= 1024 * 1024 else {
            throw CommandsError("Invalid audit capacity reservations.")
        }
        let object = try NativeFileIO.readJSON(reservationsURL, maxBytes: 1024 * 1024)
        let entries = try JSONDecoder().decode([String: Reservation].self, from: NativeJSON.data(withJSONObject: object))
        guard entries.count <= 256, entries.allSatisfy({ key, item in
            !key.isEmpty && key.utf8.count <= 256 && item.pid > 0 && item.seconds > 0 &&
                item.microseconds < 1_000_000 && item.budget > 0 && item.budget <= maxBytes &&
                item.terminalBytes > 0 && item.terminalBytes <= item.budget
        }) else { throw CommandsError("Invalid audit capacity reservations.") }
        // Complete rows can remain in the page cache after an earlier failed
        // append sync. Persist them before a sidecar update relies on consumed
        // bytes or releases a terminal reservation.
        guard syncJournal(fd) == 0 else { throw CommandsError("Cannot flush the audit trail to disk.") }
        return entries.filter { !terminalRequests.contains($0.key) && !Self.ownerHasEnded($0.value) }
    }

    private func saveReservations(_ entries: [String: Reservation]) throws {
        try NativeFileIO.write(encoder.encode(entries), to: reservationsURL)
    }

    private func remaining(_ entry: Reservation, requestID: String) -> Int {
        max(0, entry.budget - (requestBytes[requestID] ?? 0))
    }

    private func reservedBytes(_ entries: [String: Reservation], excluding: String? = nil) throws -> Int {
        var total = 0
        for (id, entry) in entries where id != excluding {
            let value = remaining(entry, requestID: id)
            guard value <= maxBytes - total else { throw CommandsError("The audit trail is full. Archive it before continuing.") }
            total += value
        }
        return total
    }

    /// Admit the remote effect only after its start and reply/terminal capacity
    /// are durable. No lock is held while the remote completion runs.
    func beginRequest(_ start: AuditEvent, responseTemplate: AuditEvent, terminalTemplate: AuditEvent,
                      maximumResponseBytes: Int = 2_100_000, maximumResponseEvents: Int = 1) throws {
        let fd = try openJournal()
        defer { flock(fd, LOCK_UN); close(fd) }
        do {
            try load(fd: fd)
            guard let id = start.requestID, !id.isEmpty, start.kind == "request.started",
                  responseTemplate.requestID == id, terminalTemplate.requestID == id,
                  !events.contains(where: { $0.requestID == id }), maximumResponseBytes >= 0,
                  maximumResponseEvents > 0, maximumResponseEvents <= 1024 else {
                throw CommandsError("Invalid audit request admission.")
            }
            var entries = try readReservations(fd: fd)
            guard entries[id] == nil, entries.count < 256 else { throw CommandsError("Too many active audited requests.") }
            let startSize = try encoded(start).1.count
            let responseHeaderSize = try encoded(responseTemplate, estimate: true).1.count
            let (responseHeader, overflow) = responseHeaderSize.multipliedReportingOverflow(by: maximumResponseEvents)
            guard !overflow else { throw CommandsError("Invalid audit request admission.") }
            let terminalSize = try encoded(terminalTemplate, estimate: true).1.count
            // Bounded failure descriptions can expand sixfold when JSON escaped.
            let terminalBudget = terminalSize + 32_768
            let available = maxBytes - size - (try reservedBytes(entries))
            guard available >= 0, startSize <= available, responseHeader <= available - startSize,
                  terminalBudget <= available - startSize - responseHeader,
                  maximumResponseBytes <= available - startSize - responseHeader - terminalBudget else {
                throw CommandsError("The audit trail is full. Archive it before continuing.")
            }
            let owner = try Self.owner()
            entries[id] = Reservation(pid: owner.0, seconds: owner.1, microseconds: owner.2,
                                      budget: maximumResponseBytes + responseHeader + terminalBudget,
                                      terminalBytes: terminalBudget)
            try saveReservations(entries)
            do { try appendLocked(start, fd: fd) }
            catch {
                entries.removeValue(forKey: id)
                try? saveReservations(entries)
                throw error
            }
        } catch { loaded = false; throw error }
    }

    public func append(_ input: AuditEvent) throws { try append(input, reservationID: nil) }

    func append(_ input: AuditEvent, reservationID: String?, terminal: Bool = false) throws {
        let fd = try openJournal()
        defer { flock(fd, LOCK_UN); close(fd) }
        do {
            try load(fd: fd)
            if ids.contains(input.id) {
                // A previous failed sync may leave a complete but non-durable row.
                try appendLocked(input, fd: fd)
                return
            }
            let lineSize = try encoded(input).1.count
            var entries = try readReservations(fd: fd)
            if let id = reservationID {
                let owner = try Self.owner()
                guard var entry = entries[id], input.requestID == id, entry.pid == owner.0,
                      entry.seconds == owner.1, entry.microseconds == owner.2,
                      terminal == Self.terminalKinds.contains(input.kind) else {
                    throw CommandsError("The audit request has no active capacity reservation.")
                }
                let floor = terminal ? 0 : entry.terminalBytes
                let other = try reservedBytes(entries, excluding: id)
                guard lineSize <= maxBytes - size - other - floor else {
                    throw CommandsError("The response exceeds available audit capacity.")
                }
                let required = lineSize + floor
                let remaining = remaining(entry, requestID: id)
                if required > remaining {
                    // Generic completions may deliver multiple chunks. Grow only
                    // into unreserved space; terminal capacity is never spent.
                    entry.budget += required - remaining
                    guard entry.budget <= maxBytes else { throw CommandsError("The response exceeds available audit capacity.") }
                    entries[id] = entry
                    try saveReservations(entries)
                }
            } else {
                guard lineSize <= maxBytes - size - (try reservedBytes(entries)) else {
                    throw CommandsError("The audit trail is full. Archive it before continuing.")
                }
            }
            try appendLocked(input, fd: fd)
            if terminal, let id = reservationID {
                entries.removeValue(forKey: id)
                // The durable terminal row also releases this reservation on
                // reopening, even if a sidecar cleanup write is interrupted.
                try? saveReservations(entries)
            }
        } catch { loaded = false; throw error }
    }

    private func appendLocked(_ input: AuditEvent, fd: Int32) throws {
        if ids.contains(input.id) {
            guard let existing = events.first(where: { $0.id == input.id }) else {
                throw CommandsError("Audit integrity check failed.")
            }
            var candidate = input
            candidate.previousHash = existing.previousHash
            guard try checkedHash(candidate) == existing.hash else {
                throw CommandsError("An audit event ID was reused with different content.")
            }
            guard syncJournal(fd) == 0 else { throw CommandsError("Cannot flush the audit trail to disk.") }
            return
        }
        let (event, line) = try encoded(input)
        guard line.count <= maxBytes - size else { throw CommandsError("The audit trail is full. Archive it before continuing.") }
        try NativeFileIO.writeAll(fd: fd, data: line)
        guard syncJournal(fd) == 0 else { throw CommandsError("Cannot flush the audit trail to disk.") }
        events.append(event); ids.insert(event.id); size += line.count
        if let id = event.requestID, event.kind != "request.started" {
            requestBytes[id, default: 0] += line.count
            if Self.terminalKinds.contains(event.kind) { terminalRequests.insert(id) }
        }
        var info = stat(); fstat(fd, &info)
        fileIdentity = "\(info.st_dev):\(info.st_ino):\(info.st_size):\(info.st_mtimespec.tv_sec):\(info.st_mtimespec.tv_nsec)"
    }

    public func recent(limit: Int = 200) throws -> [AuditEvent] {
        let fd = try openJournal()
        defer { flock(fd, LOCK_UN); close(fd) }
        try load(fd: fd)
        return Array(events.suffix(max(0, limit)).reversed())
    }

    /// Settings activity remains useful while streamed text is retained in the
    /// complete journal and shown as one reply in the conversation browser.
    public func recentActivity(limit: Int = 200) throws -> [AuditEvent] {
        let fd = try openJournal()
        defer { flock(fd, LOCK_UN); close(fd) }
        try load(fd: fd)
        return Array(events.reversed().lazy.filter {
            !["response.received", "response.replaced"].contains($0.kind)
        }.prefix(max(0, limit)))
    }

    /// Only a durable prior input permits recording the next user turn alone.
    func conversationCheckpoint(_ conversationID: String, agentID: String, gatewayURL: String) throws -> String? {
        let fd = try openJournal()
        defer { flock(fd, LOCK_UN); close(fd) }
        try load(fd: fd)
        return events.last {
            $0.kind == "request.started" && $0.agentID == agentID &&
                $0.metadata["conversation_id"] == conversationID && $0.metadata["gateway"] == gatewayURL
        }?.requestID
    }
}
