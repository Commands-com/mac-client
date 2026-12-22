import CryptoKit
import Darwin
import Foundation

/// Persists a random installation identifier and scoped retirement generations,
/// never credentials, account names, or prompts.
/// Derived IDs remain separate across gateways, accounts, agents and UI chats.
struct GatewayConversationIdentity: Sendable {
    let fileURL: URL
    private static let lock = NSLock()
    init(fileURL: URL = AuditStore.defaultURL.deletingLastPathComponent().appendingPathComponent("client-identity.json")) {
        self.fileURL = fileURL
    }

    func conversationID(gatewayURL: URL, agentID: String, accountID: String, context: ChatContext) throws -> String {
        Self.lock.lock(); defer { Self.lock.unlock() }
        let identity = try loadIdentity()
        let scope = try scopeID(identity: identity, gatewayURL: gatewayURL, agentID: agentID, accountID: accountID, context: context)
        return Self.derivedID(scope: scope, identity: identity, context: context)
    }

    /// Compare-and-replace makes concurrent rejected probes converge on one new
    /// slot. Other accounts, agents, gateways and ordinary UI chats keep theirs.
    func replaceDeletedStatelessConversation(gatewayURL: URL, agentID: String, accountID: String, rejectedID: String) throws -> String {
        Self.lock.lock(); defer { Self.lock.unlock() }
        var identity = try loadIdentity()
        let scope = try scopeID(identity: identity, gatewayURL: gatewayURL, agentID: agentID, accountID: accountID, context: .stateless)
        let current = Self.derivedID(scope: scope, identity: identity, context: .stateless)
        guard current == rejectedID else { return current }
        var generations = identity["stateless_generations"] as? [String: String] ?? [:]
        guard generations[scope] != nil || generations.count < 4096 else {
            throw CommandsError("The saved local API identities are full.")
        }
        generations[scope] = UUID().uuidString.lowercased()
        identity["stateless_generations"] = generations
        try NativeFileIO.writeObject(identity, to: fileURL)
        return Self.derivedID(scope: scope, identity: identity, context: .stateless)
    }

    private static func derivedID(scope: String, identity: [String: Any], context: ChatContext) -> String {
        guard context == .stateless, let generation = (identity["stateless_generations"] as? [String: String])?[scope] else { return scope }
        return "conv_" + AuditStore.digest(Data((scope + ":" + generation).utf8))
    }

    private func scopeID(identity: [String: Any], gatewayURL: URL, agentID: String, accountID: String, context: ChatContext) throws -> String {
        guard !accountID.isEmpty, !agentID.isEmpty,
              var gateway = URLComponents(url: gatewayURL, resolvingAgainstBaseURL: false) else {
            throw CommandsError("The gateway account could not be identified for this chat.")
        }
        gateway.scheme = gateway.scheme?.lowercased(); gateway.host = gateway.host?.lowercased()
        while gateway.percentEncodedPath.hasSuffix("/") { gateway.percentEncodedPath.removeLast() }
        let purpose: String
        switch context {
        case .stateless: purpose = "stateless.v1"
        case .conversation(let id):
            guard !id.isEmpty, id.utf8.count <= 512 else { throw CommandsError("Invalid chat identifier.") }
            purpose = "chat:" + id
        }
        let parts = [identity["installation_id"] as! String, gateway.string ?? gatewayURL.absoluteString, accountID, agentID, purpose]
        let bytes = try JSONEncoder().encode(parts)
        return "conv_" + AuditStore.digest(bytes)
    }

    // Caller holds the process-wide lock across validation and replacement.
    private func loadIdentity() throws -> [String: Any] {
        var info = stat()
        if lstat(fileURL.path, &info) == 0 {
            guard (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == geteuid() else {
                throw CommandsError("The saved client identity is not a regular file owned by you.")
            }
            let object = try NativeFileIO.readObject(fileURL, maxBytes: 1024 * 1024)
            guard let version = object["version"] as? NSNumber, CFGetTypeID(version) != CFBooleanGetTypeID(), version == 1,
                  let id = object["installation_id"] as? String, UUID(uuidString: id) != nil else {
                throw CommandsError("The saved client identity is damaged or unsupported. It has not been changed.")
            }
            if let raw = object["stateless_generations"] {
                guard let generations = raw as? [String: String], generations.count <= 4096,
                      generations.allSatisfy({ key, value in
                          key.range(of: "^conv_[0-9a-f]{64}$", options: .regularExpression) != nil && UUID(uuidString: value) != nil
                      }) else { throw CommandsError("The saved local API identities are damaged. The file has not been changed.") }
            }
            return object
        }
        guard errno == ENOENT else { throw CommandsError("Cannot read the saved client identity.") }
        let id = UUID().uuidString.lowercased()
        let object: [String: Any] = ["version": 1, "installation_id": id]
        try NativeFileIO.writeObject(object, to: fileURL)
        return object
    }

    /// These claims come only from our gateway-issued bearer token. They scope
    /// local storage; the gateway still authenticates every network request.
    static func accountID(token: String) throws -> String {
        let parts = token.split(separator: ".")
        guard parts.count == 3, parts[1].utf8.count <= 16_384 else { throw CommandsError("The gateway sign-in does not identify its account. Sign in again to use chat.") }
        var encoded = String(parts[1]).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        encoded += String(repeating: "=", count: (4 - encoded.count % 4) % 4)
        guard let data = Data(base64Encoded: encoded), let claims = try NativeJSON.parse( data) as? [String: Any],
              let id = claims["sub"] as? String, !id.isEmpty, id.utf8.count <= 2048 else {
            throw CommandsError("The gateway sign-in does not identify its account. Sign in again to use chat.")
        }
        return id
    }
}
