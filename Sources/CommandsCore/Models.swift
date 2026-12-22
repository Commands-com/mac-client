import Foundation
import Darwin

/// Foundation can decode overflowing JSON numbers as non-finite NSNumbers,
/// then raise an Objective-C exception when they are serialized again. Keep
/// untrusted trees inside the JSON domain before any caller can reuse them.
enum NativeJSON {
    static func parse(_ data: Data, options: JSONSerialization.ReadingOptions = []) throws -> Any {
        let value = try JSONSerialization.jsonObject(with: data, options: options)
        guard JSONSerialization.isValidJSONObject(value) ||
                (options.contains(.fragmentsAllowed) && JSONSerialization.isValidJSONObject([value])) else {
            throw CommandsError("Invalid JSON value: numbers must be finite.")
        }
        return value
    }

    static func data(withJSONObject value: Any, options: JSONSerialization.WritingOptions = []) throws -> Data {
        guard JSONSerialization.isValidJSONObject(value) ||
                (options.contains(.fragmentsAllowed) && JSONSerialization.isValidJSONObject([value])) else {
            throw CommandsError("Invalid JSON value: numbers must be finite.")
        }
        return try JSONSerialization.data(withJSONObject: value, options: options)
    }
}

enum MacDurability {
    /// fsync commits to the filesystem; F_FULLFSYNC also requests a device-cache
    /// barrier on macOS before an audited operation is acknowledged.
    static func syncFile(_ fd: Int32) throws {
        guard fsync(fd) == 0, fcntl(fd, F_FULLFSYNC) == 0 else {
            throw CommandsError("Cannot durably synchronize the file (\(errno)).")
        }
    }
}

public struct SharedAgent: Identifiable, Codable, Hashable, Sendable {
    public var id: String
    public var name: String
    public var owner: String
    public var status: String
    public var role: String
    public var isOwned: Bool { role == "owner" }
    public var isOnline: Bool { status == "online" || status == "connected" }
    /// Device IDs, not display names, keep model names stable and unambiguous.
    public var modelName: String { "commands/" + id }

    public init(id: String, name: String, owner: String = "", status: String = "offline", role: String = "collaborator") {
        self.id = id; self.name = name; self.owner = owner; self.status = status; self.role = role
    }
}

public struct ChatMessage: Codable, Equatable, Sendable {
    public var role: String
    public var content: String
    public init(role: String, content: String) { self.role = role; self.content = content }
}

/// UI chats retain one logical conversation; local API requests explicitly
/// require a fresh provider context even though their audit storage is reused.
public enum ChatContext: Equatable, Sendable {
    case conversation(id: String)
    case stateless
}

public struct ShareGrant: Identifiable, Codable, Sendable {
    public var id: String
    public var email: String
    public var status: String
    public init(id: String, email: String, status: String = "active") {
        self.id = id; self.email = email; self.status = status
    }

    /// Revoked and expired shares no longer give anyone access.
    public var hasEnded: Bool { ["revoked", "expired"].contains(status.lowercased()) }
}

public struct CommandsError: LocalizedError, Sendable {
    public let message: String
    public var errorDescription: String? { message }
    public init(_ message: String) { self.message = message }
}

public enum RequestSource: String, Codable, Sendable {
    case chat, ollama, sharing, account, system
}
