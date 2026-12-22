import CryptoKit
import Foundation
import Network
import Security
import Darwin

struct GatewayCredentials: Codable, Sendable, Equatable {
    let accessToken: String
    let refreshToken: String?
    let expiresAt: Date
}

enum GatewayTokenError: Error { case revoked }

/// Credentials are stored only in the user's login Keychain, scoped to the gateway.
actor GatewayAuth {
    private let baseURL: URL
    private let session: URLSession
    private let keychainAccount: String
    private let refreshLockURL: URL
    private let readOverride: (@Sendable () throws -> GatewayCredentials?)?
    private let saveOverride: (@Sendable (GatewayCredentials) throws -> Void)?
    private let deleteOverride: (@Sendable () throws -> Void)?
    private let exchangeOverride: (@Sendable ([String: String]) async throws -> GatewayCredentials)?
    private var credentials: GatewayCredentials?
    private var persistencePending = false
    private var persistenceBaseline: GatewayCredentials?
    private var refreshTask: Task<GatewayCredentials, Error>?
    private var refreshID: UUID?
    private var loginActive = false
    private var loginAttempt: UUID?
    private var activeCallback: OAuthLoopbackCallback?
    private var generation = 0
    private var signingOut = false
    private var locallySignedOut = false

    init(baseURL: URL, session: URLSession) {
        self.baseURL = baseURL
        self.session = session
        self.keychainAccount = baseURL.absoluteString
        refreshLockURL = AuditStore.defaultURL.deletingLastPathComponent().appendingPathComponent("credential-locks")
            .appendingPathComponent(AuditStore.digest(Data(baseURL.absoluteString.utf8)) + ".lock")
        readOverride = nil; saveOverride = nil; deleteOverride = nil; exchangeOverride = nil
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.commands.lite.gateway", kSecAttrAccount as String: baseURL.absoluteString,
            kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        let (status, value) = NativeKeychain.copyMatching(query)
        if status == errSecSuccess,
           let data = value as? Data {
            credentials = try? JSONDecoder().decode(GatewayCredentials.self, from: data)
        }
    }

    init(baseURL: URL, session: URLSession = .shared, lockURL: URL,
         read: @escaping @Sendable () throws -> GatewayCredentials?,
         save: @escaping @Sendable (GatewayCredentials) throws -> Void,
         delete: @escaping @Sendable () throws -> Void,
         exchange: @escaping @Sendable ([String: String]) async throws -> GatewayCredentials) {
        self.baseURL = baseURL; self.session = session; keychainAccount = baseURL.absoluteString
        refreshLockURL = lockURL
        readOverride = read; saveOverride = save; deleteOverride = delete; exchangeOverride = exchange
        credentials = try? read()
    }

    func isSignedIn() -> Bool { credentials != nil }

    func signIn(openURL: @escaping @Sendable (URL) async -> Void) async throws {
        guard !signingOut else { throw GatewayError.invalidResponse("Sign-out is still in progress.") }
        guard !loginActive else { throw GatewayError.invalidResponse("Sign-in is already in progress.") }
        loginActive = true
        let attempt = UUID(); loginAttempt = attempt
        defer { if loginAttempt == attempt { loginActive = false; loginAttempt = nil } }
        let currentGeneration = generation
        let verifier = randomURLString()
        let state = randomURLString()
        let callback = OAuthLoopbackCallback(state: state)
        activeCallback = callback
        defer { callback.close(); if activeCallback === callback { activeCallback = nil } }
        let port = try await callback.start()
        try Task.checkCancellation()
        guard loginAttempt == attempt else { throw CancellationError() }
        let redirect = OAuthLoopbackCallback.redirectURI(port: port)
        let challenge = Self.base64URL(Data(SHA256.hash(data: Data(verifier.utf8))))
        var authorize = URLComponents(url: baseURL.appendingPathComponent("oauth/authorize"), resolvingAgainstBaseURL: false)!
        authorize.queryItems = [URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: "commands-agent"),
            URLQueryItem(name: "redirect_uri", value: redirect), URLQueryItem(name: "scope", value: "profile email"),
            URLQueryItem(name: "state", value: state), URLQueryItem(name: "code_challenge", value: challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256")]
        guard let url = authorize.url else { throw GatewayError.invalidResponse("Invalid authorization URL.") }
        await openURL(url)
        let code = try await callback.waitForCode()
        let result = try await exchange(["grant_type": "authorization_code", "code": code,
            "redirect_uri": redirect, "client_id": "commands-agent", "code_verifier": verifier])
        let lock = try await acquireRefreshLock()
        defer { flock(lock, LOCK_UN); close(lock) }
        try Task.checkCancellation()
        guard currentGeneration == generation, loginAttempt == attempt else { throw CancellationError() }
        try persist(result, allowInteraction: true)
        credentials = result; persistencePending = false; persistenceBaseline = nil; locallySignedOut = false
    }

    func cancelSignIn() {
        loginAttempt = nil; loginActive = false
        activeCallback?.close(); activeCallback = nil
    }

    func signOut() async throws {
        guard !signingOut else { throw GatewayError.invalidResponse("Sign-out is already in progress.") }
        signingOut = true
        defer { signingOut = false }
        let previous = credentials, previousPending = persistencePending, previousBaseline = persistenceBaseline
        cancelPending()
        credentials = nil
        persistencePending = false; persistenceBaseline = nil
        do {
            let lock = try await acquireRefreshLock()
            defer { flock(lock, LOCK_UN); close(lock) }
            if let deleteOverride { try deleteOverride() }
            else {
                let status = NativeKeychain.delete(keychainQuery, allowInteraction: true)
                guard status == errSecSuccess || status == errSecItemNotFound else {
                    throw GatewayError.invalidResponse("Keychain could not remove the saved sign-in (\(status)).")
                }
            }
            credentials = nil; locallySignedOut = true
        } catch {
            // Report a failed deletion honestly: the surviving account is
            // still signed in. Preserve an unpersisted rotated token if its
            // stale baseline is all that remains in the Keychain.
            let saved: GatewayCredentials?
            do { saved = try readStored() } catch { saved = previous }
            if previousPending, saved == previousBaseline {
                credentials = previous; persistencePending = true; persistenceBaseline = previousBaseline
            } else { credentials = saved }
            throw error
        }
    }

    func cancelPending() {
        generation += 1
        refreshTask?.cancel()
        refreshTask = nil
        refreshID = nil
        cancelSignIn()
    }

    /// A transport disconnect preserves the saved login. An issued refresh may
    /// already have consumed its predecessor at the gateway, so let its bounded
    /// exchange commit before a gateway switch or normal app shutdown finishes.
    /// Sign-out uses cancelPending instead and still invalidates the account.
    func prepareForDisconnect() async {
        cancelSignIn()
        if let task = refreshTask { _ = await task.result }
        guard persistencePending, !signingOut, !locallySignedOut else { return }
        let expected = generation
        do {
            let lock = try await acquireRefreshLock()
            defer { flock(lock, LOCK_UN); close(lock) }
            guard generation == expected, !signingOut, !locallySignedOut else { return }
            try persistPendingLocked()
        } catch { /* Retain the successor in memory if Keychain is still unavailable. */ }
    }

    func accessToken(forceRefresh: Bool = false) async throws -> String {
        guard !signingOut, !locallySignedOut else { throw GatewayError.signedOut }
        if persistencePending {
            let expected = generation
            let lock = try await acquireRefreshLock()
            defer { flock(lock, LOCK_UN); close(lock) }
            try Task.checkCancellation()
            guard generation == expected, !signingOut, !locallySignedOut else { throw GatewayError.signedOut }
            try persistPendingLocked()
        } else {
            // Another installed/Xcode copy may have rotated the shared token.
            // A temporary Keychain failure must not discard a usable cached one.
            do { credentials = try readStored() } catch { }
        }
        guard let current = credentials else { throw GatewayError.signedOut }
        if !forceRefresh && current.expiresAt.timeIntervalSinceNow > 60 { return current.accessToken }
        guard current.refreshToken != nil else { credentials = nil; throw GatewayError.signedOut }
        if let task = refreshTask { return try await task.value.accessToken }
        let currentGeneration = generation
        let attempt = UUID()
        let task = Task { try await self.refresh(current: current, force: forceRefresh, generation: currentGeneration) }
        refreshTask = task; refreshID = attempt
        defer { if refreshID == attempt { refreshTask = nil; refreshID = nil } }
        return try await task.value.accessToken
    }

    private func refresh(current original: GatewayCredentials, force: Bool, generation expected: Int) async throws -> GatewayCredentials {
        let lock = try await acquireRefreshLock()
        defer { flock(lock, LOCK_UN); close(lock) }
        try Task.checkCancellation()
        guard generation == expected else { throw GatewayError.signedOut }
        if persistencePending { try persistPendingLocked() }
        else { do { credentials = try readStored() } catch { } }
        guard let current = credentials else { throw GatewayError.signedOut }
        if current.expiresAt.timeIntervalSinceNow > 60, !force || current.accessToken != original.accessToken { return current }
        guard let refresh = current.refreshToken else { credentials = nil; throw GatewayError.signedOut }
        let token: GatewayCredentials
        do { token = try await exchange(["grant_type": "refresh_token", "refresh_token": refresh, "client_id": "commands-agent"]) }
        catch GatewayTokenError.revoked {
            guard generation == expected else { throw GatewayError.signedOut }
            // A concurrent browser sign-in can replace the account independently
            // of refresh. Never delete that replacement on an old-token error.
            let saved: GatewayCredentials?
            do { saved = try readStored() }
            catch { credentials = nil; persistencePending = false; persistenceBaseline = nil; throw GatewayError.signedOut }
            if saved != current {
                credentials = saved
                if let saved { return saved }
                throw GatewayError.signedOut
            }
            credentials = nil; persistencePending = false; persistenceBaseline = nil
            if let deleteOverride { try? deleteOverride() } else { _ = NativeKeychain.delete(keychainQuery) }
            throw GatewayError.signedOut
        }
        try Task.checkCancellation()
        guard generation == expected else { throw GatewayError.signedOut }
        let result = GatewayCredentials(accessToken: token.accessToken, refreshToken: token.refreshToken ?? refresh, expiresAt: token.expiresAt)
        // Rotation invalidates the old refresh token even if persistence fails.
        // Retain the new token in memory and retry the Keychain write next time.
        credentials = result; persistencePending = true; persistenceBaseline = current
        // Respect a replacement or deletion even if another credential writer
        // did not participate in our lock. A denied read retains the successor
        // in memory for a safe, compare-before-write retry.
        try persistPendingLocked()
        guard let saved = credentials else { throw GatewayError.signedOut }
        return saved
    }

    /// Caller holds the cross-process lock. A failed rotation write must not
    /// overwrite a newer browser sign-in (or another copy's successful logout).
    private func persistPendingLocked() throws {
        guard persistencePending, let pending = credentials else { return }
        let saved = try readStored()
        if saved != persistenceBaseline, saved != pending {
            credentials = saved; persistencePending = false; persistenceBaseline = nil
            return
        }
        try persist(pending)
        persistencePending = false; persistenceBaseline = nil
    }

    private func acquireRefreshLock() async throws -> Int32 {
        try NativeFileIO.privateDirectory(refreshLockURL.deletingLastPathComponent())
        let fd = open(refreshLockURL.path, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw CommandsError("Cannot coordinate gateway credential refresh.") }
        do {
            var info = stat()
            guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == geteuid() else {
                throw CommandsError("The credential refresh lock is not owned by this account.")
            }
            let deadline = ContinuousClock.now.advanced(by: .seconds(65))
            while flock(fd, LOCK_EX | LOCK_NB) != 0 {
                guard errno == EWOULDBLOCK || errno == EAGAIN, ContinuousClock.now < deadline else {
                    throw CommandsError("Gateway credential refresh is busy. Try again shortly.")
                }
                try await Task.sleep(for: .milliseconds(50))
            }
            return fd
        } catch { close(fd); throw error }
    }

    private func readStored() throws -> GatewayCredentials? {
        if let readOverride { return try readOverride() }
        var query = keychainQuery
        query[kSecReturnData as String] = true; query[kSecMatchLimit as String] = kSecMatchLimitOne
        // Polling and refresh must never wait on an authentication dialog.
        // accessToken keeps a usable cached credential if this read is denied.
        let (status, value) = NativeKeychain.copyMatching(query)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = value as? Data else { throw CommandsError("Keychain could not read the gateway sign-in (\(status)).") }
        return try JSONDecoder().decode(GatewayCredentials.self, from: data)
    }

    private var keychainQuery: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "com.commands.lite.gateway", kSecAttrAccount as String: keychainAccount]
    }

    private func persist(_ value: GatewayCredentials, allowInteraction: Bool = false) throws {
        if let saveOverride { try saveOverride(value); return }
        let data = try JSONEncoder().encode(value)
        let status = NativeKeychain.update(keychainQuery, attributes: [kSecValueData as String: data], allowInteraction: allowInteraction)
        if status == errSecItemNotFound {
            var insert = keychainQuery
            insert[kSecValueData as String] = data
            insert[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let added = NativeKeychain.add(insert, allowInteraction: allowInteraction)
            guard added == errSecSuccess else {
                throw GatewayError.invalidResponse("Keychain could not save sign-in (\(added)).")
            }
        } else if status != errSecSuccess {
            throw GatewayError.invalidResponse("Keychain could not update sign-in (\(status)).")
        }
    }

    private func exchange(_ fields: [String: String]) async throws -> GatewayCredentials {
        if let exchangeOverride { return try await exchangeOverride(fields) }
        var request = URLRequest(url: baseURL.appendingPathComponent("oauth/token"))
        request.httpMethod = "POST"
        request.timeoutInterval = 30
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
        request.httpBody = Data(fields.sorted(by: { $0.key < $1.key }).map {
            "\($0.key.addingPercentEncoding(withAllowedCharacters: allowed)!)=\($0.value.addingPercentEncoding(withAllowedCharacters: allowed)!)"
        }.joined(separator: "&").utf8)
        let (data, response) = try await session.data(for: request)
        let object = try NativeJSON.parse(data) as? [String: Any]
        if fields["grant_type"] == "refresh_token", let http = response as? HTTPURLResponse,
           [400, 401].contains(http.statusCode), ["invalid_grant", "invalid_token"].contains(object?["error"] as? String ?? "") {
            throw GatewayTokenError.revoked
        }
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw GatewayError.invalidResponse("Commands.com sign-in could not be completed. Please sign in again.")
        }
        guard let token = object?["access_token"] as? String, !token.isEmpty,
              let expires = object?["expires_in"] as? Double, expires > 0 else {
            throw GatewayError.invalidResponse("Commands.com returned an invalid sign-in response.")
        }
        return GatewayCredentials(accessToken: token, refreshToken: object?["refresh_token"] as? String,
                                  expiresAt: Date().addingTimeInterval(expires))
    }

    private func randomURLString() -> String {
        // CryptoKit creates a cryptographically random 256-bit key.
        SymmetricKey(size: .bits256).withUnsafeBytes { Self.base64URL(Data($0)) }
    }

    private static func base64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}

/// Narrow, ephemeral loopback HTTP listener for the existing OAuth redirect contract.
final class OAuthLoopbackCallback: @unchecked Sendable {
    private static let host = "127.0.0.1"
    private let state: String
    private let queue = DispatchQueue(label: "com.commands.lite.oauth")
    private var listener: NWListener?
    private var codeContinuation: CheckedContinuation<String, Error>?
    private var result: Result<String, Error>?
    private var timeout: DispatchWorkItem?
    private var connections: [UUID: NWConnection] = [:]

    init(state: String) { self.state = state }

    static func redirectURI(port: UInt16) -> String {
        // Match the bound address exactly; the gateway accepts native loopback
        // redirects on ephemeral ports, as used by the existing CLI.
        "http://\(host):\(port)/callback"
    }

    func start() async throws -> UInt16 {
        try await withCheckedThrowingContinuation { continuation in
            queue.async {
                do {
                    let parameters = NWParameters.tcp
                    parameters.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(Self.host), port: .any)
                    let listener = try NWListener(using: parameters)
                    self.listener = listener
                    var completed = false
                    listener.stateUpdateHandler = { newState in
                        switch newState {
                        case .ready:
                            guard !completed, let port = listener.port else { return }
                            completed = true
                            continuation.resume(returning: port.rawValue)
                        case .failed(let error):
                            if !completed { completed = true; continuation.resume(throwing: error) }
                            self.finish(.failure(error))
                        case .cancelled:
                            if !completed { completed = true; continuation.resume(throwing: CancellationError()) }
                        default: break
                        }
                    }
                    listener.newConnectionHandler = { connection in self.accept(connection) }
                    listener.start(queue: self.queue)
                    let timeout = DispatchWorkItem { self.finish(.failure(CommandsError("Sign-in timed out. Try signing in again."))) }
                    self.timeout = timeout
                    self.queue.asyncAfter(deadline: .now() + 300, execute: timeout)
                } catch { continuation.resume(throwing: error) }
            }
        }
    }

    func waitForCode() async throws -> String {
        try await withTaskCancellationHandler(operation: {
            try await withCheckedThrowingContinuation { continuation in
                queue.async {
                    if let result = self.result { continuation.resume(with: result) }
                    else { self.codeContinuation = continuation }
                }
            }
        }, onCancel: { self.close() })
    }

    func close() {
        queue.async {
            self.finish(.failure(CancellationError()))
            self.listener?.cancel()
            self.connections.values.forEach { $0.cancel() }
            self.connections.removeAll()
        }
    }

    private func finish(_ result: Result<String, Error>) {
        guard self.result == nil else { return }
        self.result = result
        timeout?.cancel()
        codeContinuation?.resume(with: result)
        codeContinuation = nil
    }

    private func accept(_ connection: NWConnection) {
        guard connections.count < 8 else { connection.cancel(); return }
        let id = UUID()
        connections[id] = connection
        connection.start(queue: queue)
        read(connection, id: id, buffer: Data())
        queue.asyncAfter(deadline: .now() + 10) {
            self.connections.removeValue(forKey: id)?.cancel()
        }
    }

    private func read(_ connection: NWConnection, id: UUID, buffer: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, done, error in
            var received = buffer
            if let data { received.append(data) }
            guard received.count <= 16384 else { connection.cancel(); return }
            if let raw = String(data: received, encoding: .utf8), raw.contains("\r\n\r\n") {
                let first = raw.components(separatedBy: "\r\n").first?.split(separator: " ") ?? []
                var accepted = false
                if first.count == 3, first[0] == "GET",
                   let components = URLComponents(string: "http://localhost\(first[1])"),
                   components.path == "/callback" {
                    let items = components.queryItems ?? []
                    let states = items.filter { $0.name == "state" }
                    let codes = items.filter { $0.name == "code" }
                    if states.count == 1, states.first?.value == self.state,
                       codes.count == 1, let code = codes.first?.value, !code.isEmpty {
                        self.finish(.success(code)); accepted = true
                    } else if states.count == 1, states.first?.value == self.state,
                              items.contains(where: { $0.name == "error" }) {
                        self.finish(.failure(GatewayError.invalidResponse("Sign-in was cancelled.")))
                    }
                }
                let body = accepted ? "Signed in. You can return to Commands.com." : "Invalid sign-in callback. Return to Commands.com and try again."
                let response = "HTTP/1.1 \(accepted ? "200 OK" : "400 Bad Request")\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n\(body)"
                connection.send(content: Data(response.utf8), completion: .contentProcessed { _ in
                    connection.cancel(); self.connections.removeValue(forKey: id)
                })
            } else if done || error != nil { connection.cancel(); self.connections.removeValue(forKey: id) }
            else { self.read(connection, id: id, buffer: received) }
        }
    }
}
