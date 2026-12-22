import Darwin
import Foundation

/// Stores the IDs the user intends to keep running, scoped to their gateway.
/// Profiles, credentials, and runtime state remain in their existing stores.
public final class AgentResumeStore: @unchecked Sendable {
    public let fileURL: URL

    // A shared lock also serializes separate store instances in this process.
    // Always reload inside the lock so one instance cannot overwrite another's changes.
    private static let lock = NSLock()
    private static let maxBytes = 1024 * 1024
    private let persist: @Sendable (Data, URL) throws -> Void

    private struct Document: Codable {
        var version: Int = 1
        var gateways: [String: [String]] = [:]
    }

    public init(fileURL: URL = AgentResumeStore.defaultURL) {
        self.fileURL = fileURL
        persist = { try Self.writeAtomically($0, to: $1) }
    }

    // Allows tests to exercise a failed filesystem commit without changing real permissions.
    init(fileURL: URL, persist: @escaping @Sendable (Data, URL) throws -> Void) {
        self.fileURL = fileURL
        self.persist = persist
    }

    public static var defaultURL: URL {
        AuditStore.defaultURL.deletingLastPathComponent().appendingPathComponent("agent-resume.json")
    }

    public func agentIDs(gatewayURL: URL) throws -> Set<String> {
        Self.lock.lock(); defer { Self.lock.unlock() }
        let key = try Self.gatewayKey(gatewayURL)
        return Set(try load().gateways[key] ?? [])
    }

    public func setResumes(_ enabled: Bool, agentID: String, gatewayURL: URL) throws {
        Self.lock.lock(); defer { Self.lock.unlock() }
        guard !agentID.isEmpty else { throw CommandsError("An agent ID is required to save resume settings.") }
        let key = try Self.gatewayKey(gatewayURL)
        var document = try load()
        var ids = Set(document.gateways[key] ?? [])
        if enabled { ids.insert(agentID) } else { ids.remove(agentID) }
        if ids.isEmpty { document.gateways.removeValue(forKey: key) }
        else { document.gateways[key] = ids.sorted() }
        try save(document)
    }

    public func clear(gatewayURL: URL) throws {
        Self.lock.lock(); defer { Self.lock.unlock() }
        let key = try Self.gatewayKey(gatewayURL)
        var document = try load()
        document.gateways.removeValue(forKey: key)
        try save(document)
    }

    private static func gatewayKey(_ url: URL) throws -> String {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = components.scheme?.lowercased(), ["https", "http"].contains(scheme),
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil else {
            throw CommandsError("A gateway URL is required to save agent resume settings.")
        }
        components.scheme = scheme
        components.host = host.lowercased()
        while components.percentEncodedPath.hasSuffix("/") { components.percentEncodedPath.removeLast() }
        guard let key = components.string else { throw CommandsError("Invalid gateway URL in agent resume settings.") }
        return key
    }

    private func load() throws -> Document {
        let fd = Darwin.open(fileURL.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT { return Document() }
            throw CommandsError("Cannot read saved agent resume settings.")
        }
        defer { Darwin.close(fd) }
        let data = try NativeFileIO.read(fd: fd, maxBytes: Self.maxBytes)
        let document: Document
        do { document = try JSONDecoder().decode(Document.self, from: data) }
        catch { throw CommandsError("Saved agent resume settings are damaged. The file has not been changed.") }
        guard document.version == 1 else {
            throw CommandsError("Saved agent resume settings use an unsupported version. The file has not been changed.")
        }
        for (key, ids) in document.gateways {
            guard let url = URL(string: key), (try? Self.gatewayKey(url)) == key,
                  ids.allSatisfy({ !$0.isEmpty }) else {
                throw CommandsError("Saved agent resume settings are damaged. The file has not been changed.")
            }
        }
        return document
    }

    private func save(_ document: Document) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        var data = try encoder.encode(document)
        data.append(10)
        guard data.count <= Self.maxBytes else { throw CommandsError("Agent resume settings exceed the storage limit.") }
        try persist(data, fileURL)
    }

    private static func writeAtomically(_ data: Data, to url: URL) throws {
        let parent = url.deletingLastPathComponent()
        try NativeFileIO.privateDirectory(parent)
        let temporary = parent.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
        let fd = Darwin.open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw CommandsError("Cannot save agent resume settings.") }
        defer { Darwin.close(fd); Darwin.unlink(temporary.path) }
        guard fchmod(fd, 0o600) == 0 else { throw CommandsError("Cannot secure agent resume settings.") }
        try NativeFileIO.writeAll(fd: fd, data: data)
        guard fsync(fd) == 0 else { throw CommandsError("Cannot flush agent resume settings.") }
        // There are no throwing operations after replacement: a reported failure
        // always leaves the previous file in place, and no unsaved state is cached.
        guard rename(temporary.path, url.path) == 0 else { throw CommandsError("Cannot commit agent resume settings.") }
    }
}
