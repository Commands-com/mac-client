import XCTest
import Darwin
@testable import CommandsCore

final class OAuthLoopbackCallbackTests: XCTestCase {
    private func fixture() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("commands-auth-tests-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        return root.appendingPathComponent("refresh.lock")
    }

    private func auth(_ store: AuthTestStorage, endpoint: AuthTestEndpoint, lock: URL) -> GatewayAuth {
        GatewayAuth(baseURL: URL(string: "https://auth.fixture.invalid")!, lockURL: lock,
            read: { store.read() }, save: { try store.save($0) }, delete: { try store.clear() }, exchange: { try await endpoint.exchange($0) })
    }

    func testTwoAppCopiesCoordinateRotatingRefreshTokens() async throws {
        let store = AuthTestStorage(), endpoint = AuthTestEndpoint(), lock = try fixture()
        let first = auth(store, endpoint: endpoint, lock: lock), second = auth(store, endpoint: endpoint, lock: lock)
        async let a = first.accessToken()
        async let b = second.accessToken()
        let values = try await [a, b]
        XCTAssertEqual(values, ["access-1", "access-1"])
        let calls = await endpoint.calls
        XCTAssertEqual(calls, 1, "The second app must reload the rotated token after acquiring the lock")
    }

    func testDeniedBackgroundKeychainReadKeepsUsableCachedToken() async throws {
        let store = AuthTestStorage(), endpoint = AuthTestEndpoint()
        store.replace(GatewayCredentials(accessToken: "authorized-cached-token", refreshToken: "refresh-0", expiresAt: .distantFuture))
        let gateway = GatewayAuth(baseURL: URL(string: "https://auth.fixture.invalid")!, lockURL: try fixture(),
            read: { try store.checkedRead() }, save: { try store.save($0) }, delete: { try store.clear() },
            exchange: { try await endpoint.exchange($0) })
        store.setReadUnavailable(true)
        let token = try await gateway.accessToken()
        XCTAssertEqual(token, "authorized-cached-token")
        let signedIn = await gateway.isSignedIn(), exchanges = await endpoint.calls
        XCTAssertTrue(signedIn)
        XCTAssertEqual(exchanges, 0)
    }

    func testFailedKeychainWriteRetainsRotatedCredentialForRetry() async throws {
        let store = AuthTestStorage(failures: 1), endpoint = AuthTestEndpoint()
        let gateway = auth(store, endpoint: endpoint, lock: try fixture())
        do { _ = try await gateway.accessToken(); XCTFail("The failed save should be reported") } catch { }
        let recovered = try await gateway.accessToken()
        XCTAssertEqual(recovered, "access-1")
        XCTAssertEqual(store.read()?.refreshToken, "refresh-1")
        let calls = await endpoint.calls
        XCTAssertEqual(calls, 1, "Never refresh again with the invalidated credential")
    }

    func testPendingRotationWriteCannotOverwriteNewerSignInOrLogout() async throws {
        for replacement in [GatewayCredentials(accessToken: "new-account", refreshToken: "new-refresh", expiresAt: .distantFuture), nil] as [GatewayCredentials?] {
            let store = AuthTestStorage(failures: 1), endpoint = AuthTestEndpoint()
            let gateway = auth(store, endpoint: endpoint, lock: try fixture())
            do { _ = try await gateway.accessToken(); XCTFail("Expected the first persistence failure") } catch { }
            store.replace(replacement)
            do {
                let token = try await gateway.accessToken()
                XCTAssertEqual(token, replacement?.accessToken)
            } catch { XCTAssertNil(replacement) }
            XCTAssertEqual(store.read(), replacement)
            let calls = await endpoint.calls
            XCTAssertEqual(calls, 1)
        }
    }

    func testRevokedRefreshMovesAccountToSignedOut() async throws {
        let store = AuthTestStorage(), endpoint = AuthTestEndpoint(revoked: true)
        let gateway = auth(store, endpoint: endpoint, lock: try fixture())
        do { _ = try await gateway.accessToken(); XCTFail("Revoked refresh must fail") } catch { }
        let signedIn = await gateway.isSignedIn()
        XCTAssertFalse(signedIn)
        XCTAssertNil(store.read())
    }

    func testDisconnectPreservesInflightRotationForNextAppCopy() async throws {
        for failures in [0, 1] {
            let store = AuthTestStorage(failures: failures), endpoint = AuthTestEndpoint(holdRefresh: true), lock = try fixture()
            let gateway = auth(store, endpoint: endpoint, lock: lock)
            let pending = Task { try await gateway.accessToken() }
            await endpoint.waitForRefresh()
            let disconnect = Task { await gateway.prepareForDisconnect() }
            await endpoint.releaseRefresh()
            await disconnect.value
            _ = await pending.result
            XCTAssertEqual(store.read()?.refreshToken, "refresh-1")
            let restarted = auth(store, endpoint: endpoint, lock: lock)
            let token = try await restarted.accessToken()
            XCTAssertEqual(token, "access-1")
            let calls = await endpoint.calls, wasCancelled = await endpoint.refreshWasCancelled
            XCTAssertEqual(calls, 1)
            XCTAssertFalse(wasCancelled, "Disconnect must not cancel a server-side rotation")
        }
    }

    func testCompletedRotationCannotOverwriteReplacementOrDeletedCredentials() async throws {
        for replacement in [GatewayCredentials(accessToken: "replacement", refreshToken: "replacement-refresh", expiresAt: .distantFuture), nil] as [GatewayCredentials?] {
            let store = AuthTestStorage(), endpoint = AuthTestEndpoint(holdRefresh: true)
            let gateway = auth(store, endpoint: endpoint, lock: try fixture())
            let pending = Task { try await gateway.accessToken() }
            await endpoint.waitForRefresh()
            store.replace(replacement)
            let disconnect = Task { await gateway.prepareForDisconnect() }
            await endpoint.releaseRefresh()
            await disconnect.value
            _ = await pending.result
            XCTAssertEqual(store.read(), replacement)
            let signedIn = await gateway.isSignedIn()
            XCTAssertEqual(signedIn, replacement != nil)
        }
    }

    func testSignOutWhileDisconnectWaitsNeverRestoresRotatedCredentials() async throws {
        let store = AuthTestStorage(), endpoint = AuthTestEndpoint(holdRefresh: true)
        let gateway = auth(store, endpoint: endpoint, lock: try fixture())
        let pending = Task { try await gateway.accessToken() }
        await endpoint.waitForRefresh()
        let disconnect = Task { await gateway.prepareForDisconnect() }
        let logout = Task { try await gateway.signOut() }
        while await gateway.isSignedIn() { await Task.yield() }
        await endpoint.releaseRefresh()
        try await logout.value
        await disconnect.value
        _ = await pending.result
        let signedIn = await gateway.isSignedIn()
        XCTAssertFalse(signedIn)
        XCTAssertNil(store.read())
    }

    func testSignOutDuringRefreshCannotRestoreCredentials() async throws {
        let store = AuthTestStorage(), endpoint = AuthTestEndpoint()
        let gateway = auth(store, endpoint: endpoint, lock: try fixture())
        let pending = Task { try await gateway.accessToken() }
        while await endpoint.calls == 0 { try await Task.sleep(for: .milliseconds(5)) }
        try await gateway.signOut()
        _ = await pending.result
        let signedIn = await gateway.isSignedIn()
        XCTAssertFalse(signedIn); XCTAssertNil(store.read())
    }

    func testSignOutWaitingForLockCannotReloadCredentialsAndFailedDeleteStaysSignedIn() async throws {
        let store = AuthTestStorage(), endpoint = AuthTestEndpoint(), lockURL = try fixture()
        store.replace(GatewayCredentials(accessToken: "still-valid", refreshToken: "refresh-0", expiresAt: .distantFuture))
        let gateway = auth(store, endpoint: endpoint, lock: lockURL)
        let fd = open(lockURL.path, O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        XCTAssertGreaterThanOrEqual(fd, 0)
        guard fd >= 0 else { return }
        defer { flock(fd, LOCK_UN); close(fd) }
        XCTAssertEqual(flock(fd, LOCK_EX | LOCK_NB), 0)
        let pending = Task { try await gateway.signOut() }
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        while await gateway.isSignedIn(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
        do { _ = try await gateway.accessToken(); XCTFail("A pending logout must not reload the old saved token") } catch { }
        XCTAssertEqual(flock(fd, LOCK_UN), 0)
        try await pending.value
        let signedIn = await gateway.isSignedIn()
        XCTAssertFalse(signedIn); XCTAssertNil(store.read())

        let failedStore = AuthTestStorage(deleteFailure: true)
        let failed = auth(failedStore, endpoint: endpoint, lock: try fixture())
        do { try await failed.signOut(); XCTFail("Deletion failure must be reported") } catch { }
        let survives = await failed.isSignedIn()
        XCTAssertTrue(survives); XCTAssertNotNil(failedStore.read())
    }

    func testBrowserSignInCommitWaitsForOlderRefreshAndPreservesNewAccount() async throws {
        let store = AuthTestStorage(), endpoint = AuthTestEndpoint(holdRefresh: true)
        let gateway = auth(store, endpoint: endpoint, lock: try fixture())
        let refresh = Task { try await gateway.accessToken() }
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        while await endpoint.calls == 0, ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
        let signIn = Task {
            try await gateway.signIn { authorization in
                let parts = URLComponents(url: authorization, resolvingAgainstBaseURL: false)!
                let query = Dictionary(uniqueKeysWithValues: parts.queryItems!.map { ($0.name, $0.value!) })
                var callback = URLComponents(string: query["redirect_uri"]!)!
                callback.queryItems = [URLQueryItem(name: "state", value: query["state"]), URLQueryItem(name: "code", value: "synthetic-code")]
                let configuration = URLSessionConfiguration.ephemeral
                configuration.timeoutIntervalForRequest = 3
                let session = URLSession(configuration: configuration)
                defer { session.invalidateAndCancel() }
                _ = try? await session.data(from: callback.url!)
            }
        }
        let loginDeadline = ContinuousClock.now.advanced(by: .seconds(3))
        while await endpoint.browserCalls == 0, ContinuousClock.now < loginDeadline { try await Task.sleep(for: .milliseconds(5)) }
        let browserCalls = await endpoint.browserCalls
        XCTAssertEqual(browserCalls, 1)
        if browserCalls == 0 { await gateway.cancelSignIn() }
        await endpoint.releaseRefresh()
        _ = await refresh.result
        try await signIn.value
        XCTAssertEqual(store.read()?.accessToken, "browser-account")
        let token = try await gateway.accessToken()
        XCTAssertEqual(token, "browser-account")
    }

    func testCancelledBrowserSignInReleasesItsLoopbackWaitPromptly() async throws {
        let store = AuthTestStorage(), endpoint = AuthTestEndpoint()
        let gateway = auth(store, endpoint: endpoint, lock: try fixture())
        let opened = AuthOpenedURL()
        for _ in 0..<2 {
            await opened.reset()
            let pending = Task { try await gateway.signIn { _ in await opened.mark() } }
            let deadline = ContinuousClock.now.advanced(by: .seconds(3))
            while !(await opened.value) && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
            let didOpen = await opened.didOpen()
            XCTAssertTrue(didOpen)
            await gateway.cancelSignIn()
            do { try await pending.value; XCTFail("Cancellation must end sign-in") } catch { }
        }
        let calls = await endpoint.calls
        XCTAssertEqual(calls, 0)
    }

    func testAdvertisedRedirectReachesBoundListenerAndChecksState() async throws {
        let callback = OAuthLoopbackCallback(state: "fixture-state")
        defer { callback.close() }
        let port = try await callback.start()
        let redirect = try XCTUnwrap(URL(string: OAuthLoopbackCallback.redirectURI(port: port)))
        XCTAssertEqual(redirect.scheme, "http")
        XCTAssertEqual(redirect.host, "127.0.0.1")
        XCTAssertEqual(redirect.port, Int(port))
        XCTAssertEqual(redirect.path, "/callback")

        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 3
        configuration.timeoutIntervalForResource = 5
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }

        var request = URLComponents(url: redirect, resolvingAgainstBaseURL: false)!
        request.queryItems = [URLQueryItem(name: "state", value: "wrong-state"),
                              URLQueryItem(name: "code", value: "fixture-code")]
        let (_, rejected) = try await session.data(from: XCTUnwrap(request.url))
        XCTAssertEqual((rejected as? HTTPURLResponse)?.statusCode, 400)

        request.queryItems = [URLQueryItem(name: "state", value: "fixture-state"),
                              URLQueryItem(name: "code", value: "fixture-code")]
        let (_, accepted) = try await session.data(from: XCTUnwrap(request.url))
        guard (accepted as? HTTPURLResponse)?.statusCode == 200 else {
            return XCTFail("The advertised redirect must deliver a valid callback to the listener.")
        }
        let code = try await callback.waitForCode()
        XCTAssertEqual(code, "fixture-code")
    }
}

private final class AuthTestStorage: @unchecked Sendable {
    private let lock = NSLock()
    private var value: GatewayCredentials? = GatewayCredentials(accessToken: "expired-access", refreshToken: "refresh-0", expiresAt: .distantPast)
    private var failures: Int
    private let deleteFailure: Bool
    private var readUnavailable = false
    init(failures: Int = 0, deleteFailure: Bool = false) { self.failures = failures; self.deleteFailure = deleteFailure }
    func read() -> GatewayCredentials? { lock.withLock { value } }
    func setReadUnavailable(_ unavailable: Bool) { lock.withLock { readUnavailable = unavailable } }
    func checkedRead() throws -> GatewayCredentials? {
        try lock.withLock {
            if readUnavailable { throw CommandsError("Synthetic Keychain interaction required") }
            return value
        }
    }
    func save(_ new: GatewayCredentials) throws {
        try lock.withLock {
            if failures > 0 { failures -= 1; throw CommandsError("Synthetic Keychain write failure") }
            value = new
        }
    }
    func replace(_ replacement: GatewayCredentials?) { lock.withLock { value = replacement } }
    func clear() throws {
        try lock.withLock {
            if deleteFailure { throw CommandsError("Synthetic Keychain delete failure") }
            value = nil
        }
    }
}

private actor AuthTestEndpoint {
    private(set) var calls = 0
    private(set) var browserCalls = 0
    private var valid = "refresh-0"
    let revoked: Bool
    private let holdRefresh: Bool
    private var refreshReleased = false
    private var continuation: CheckedContinuation<Void, Never>?
    private var started: [CheckedContinuation<Void, Never>] = []
    private(set) var refreshWasCancelled = false
    init(revoked: Bool = false, holdRefresh: Bool = false) { self.revoked = revoked; self.holdRefresh = holdRefresh }
    func releaseRefresh() { refreshReleased = true; continuation?.resume(); continuation = nil }
    func waitForRefresh() async {
        if calls > 0 { return }
        await withCheckedContinuation { started.append($0) }
    }
    func exchange(_ fields: [String: String]) async throws -> GatewayCredentials {
        if fields["grant_type"] == "authorization_code" {
            browserCalls += 1
            return GatewayCredentials(accessToken: "browser-account", refreshToken: "browser-refresh", expiresAt: .distantFuture)
        }
        calls += 1
        started.forEach { $0.resume() }; started.removeAll()
        guard !revoked, fields["refresh_token"] == valid else { throw GatewayTokenError.revoked }
        if holdRefresh, !refreshReleased { await withCheckedContinuation { continuation = $0 } }
        try? await Task.sleep(for: .milliseconds(100))
        refreshWasCancelled = Task.isCancelled
        valid = "refresh-\(calls)"
        return GatewayCredentials(accessToken: "access-\(calls)", refreshToken: valid, expiresAt: Date().addingTimeInterval(3600))
    }
}

private actor AuthOpenedURL {
    var value = false
    func mark() { value = true }
    func reset() { value = false }
    func didOpen() -> Bool { value }
}
