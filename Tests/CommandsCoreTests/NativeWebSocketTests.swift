import CryptoKit
import Foundation
import Network
import XCTest
@testable import CommandsCore

final class NativeWebSocketTests: XCTestCase {
    func testUpgradeCanSendHelloWithoutReceivingAPong() async throws {
        let server = try await LoopbackWebSocketServer.start(.upgradeWithoutPong)
        defer { server.stop() }
        let socket = try await NativeWebSocket.connect(request: URLRequest(url: server.url), timeout: .seconds(2))
        try await socket.send(Data(#"{"type":"agent.hello"}"#.utf8))
        await fulfillment(of: [server.helloReceived], timeout: 2)
        let observed = await server.observedFrames()
        XCTAssertEqual(observed.text, [#"{"type":"agent.hello"}"#])
        XCTAssertEqual(observed.pings, 0)
        // The gateway sends setup messages before reading the runtime's hello.
        // They must remain available to the normal receive loop after startup.
        let first = try await socket.receive()
        let second = try await socket.receive()
        XCTAssertEqual(String(decoding: first, as: UTF8.self), #"{"type":"gateway.connected"}"#)
        XCTAssertEqual(String(decoding: second, as: UTF8.self), #"{"type":"transport.init"}"#)
        await socket.close()
        await fulfillment(of: [server.peerClosed], timeout: 2)
    }

    func testRejectedUpgradeFailsBeforeStartupTimeout() async throws {
        let server = try await LoopbackWebSocketServer.start(.reject)
        defer { server.stop() }
        do {
            _ = try await NativeWebSocket.connect(request: URLRequest(url: server.url), timeout: .seconds(2))
            XCTFail("An HTTP rejection must fail startup")
        } catch {
            XCTAssertNotEqual((error as? URLError)?.code, .timedOut)
        }
    }

    func testClosedTransportFailsBeforeStartupTimeout() async throws {
        let server = try await LoopbackWebSocketServer.start(.close)
        defer { server.stop() }
        do {
            _ = try await NativeWebSocket.connect(request: URLRequest(url: server.url), timeout: .seconds(2))
            XCTFail("A closed transport must fail startup")
        } catch {
            XCTAssertNotEqual((error as? URLError)?.code, .timedOut)
        }
    }

    func testStartupTimeoutClosesTheTransport() async throws {
        let server = try await LoopbackWebSocketServer.start(.withholdUpgrade)
        defer { server.stop() }
        do {
            _ = try await NativeWebSocket.connect(request: URLRequest(url: server.url), timeout: .milliseconds(500))
            XCTFail("A stalled upgrade must time out")
        } catch {
            XCTAssertEqual((error as? URLError)?.code, .timedOut)
        }
        await fulfillment(of: [server.peerClosed], timeout: 2)
    }

    func testCancellationClosesAStalledUpgrade() async throws {
        let server = try await LoopbackWebSocketServer.start(.withholdUpgrade)
        defer { server.stop() }
        let connect = Task { try await NativeWebSocket.connect(request: URLRequest(url: server.url)) }
        await fulfillment(of: [server.accepted], timeout: 2)
        connect.cancel()
        do {
            _ = try await connect.value
            XCTFail("Cancelled startup must not return a socket")
        } catch {
            XCTAssertTrue(error is CancellationError)
        }
        await fulfillment(of: [server.peerClosed], timeout: 2)
    }

    func testStartupDoesNotFollowRedirects() async throws {
        let target = try await LoopbackWebSocketServer.start(.upgradeWithoutPong)
        defer { target.stop() }
        let server = try await LoopbackWebSocketServer.start(.redirect(target.url))
        defer { server.stop() }
        var request = URLRequest(url: server.url)
        request.setValue("Bearer fixture-only", forHTTPHeaderField: "Authorization")
        do {
            _ = try await NativeWebSocket.connect(request: request, timeout: .seconds(2))
            XCTFail("Gateway redirects must be rejected")
        } catch {
            XCTAssertNotEqual((error as? URLError)?.code, .timedOut)
        }
        let targetFrames = await target.observedFrames()
        XCTAssertFalse(targetFrames.accepted)
    }
}

/// A real loopback HTTP/WebSocket peer. It intentionally ignores ping frames,
/// reproducing startup peers that send data before replying to control traffic.
private final class LoopbackWebSocketServer: @unchecked Sendable {
    enum Mode { case upgradeWithoutPong, reject, close, withholdUpgrade, redirect(URL) }
    let accepted = XCTestExpectation(description: "loopback connection accepted")
    let helloReceived = XCTestExpectation(description: "agent hello received")
    let peerClosed = XCTestExpectation(description: "client transport closed")
    private let listener: NWListener
    private let mode: Mode
    private let queue = DispatchQueue(label: "commands.websocket-test")
    private var connection: NWConnection?
    private var buffer = Data()
    private var upgraded = false
    private var sawRequest = false
    private var sawClose = false
    private var textFrames: [String] = []
    private var pingCount = 0

    var url: URL { URL(string: "ws://127.0.0.1:\(listener.port!.rawValue)/gateway/v1/agent/connect")! }

    private init(_ mode: Mode) throws {
        self.mode = mode
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        listener = try NWListener(using: parameters)
    }

    static func start(_ mode: Mode) async throws -> LoopbackWebSocketServer {
        let server = try LoopbackWebSocketServer(mode)
        try await withCheckedThrowingContinuation { (ready: CheckedContinuation<Void, Error>) in
            server.listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    server.listener.stateUpdateHandler = nil
                    ready.resume()
                case .failed(let error):
                    server.listener.stateUpdateHandler = nil
                    ready.resume(throwing: error)
                default: break
                }
            }
            server.listener.newConnectionHandler = { connection in
                server.connection = connection
                // URLSession may retry an HTTP upgrade after an early EOF.
                server.buffer.removeAll()
                server.sawRequest = false
                server.upgraded = false
                server.accepted.fulfill()
                connection.start(queue: server.queue)
                server.receive(connection)
            }
            server.listener.start(queue: server.queue)
        }
        return server
    }

    func stop() {
        queue.async {
            self.connection?.cancel()
            self.listener.cancel()
        }
    }

    func observedFrames() async -> (text: [String], pings: Int, accepted: Bool) {
        await withCheckedContinuation { continuation in
            queue.async { continuation.resume(returning: (self.textFrames, self.pingCount, self.connection != nil)) }
        }
    }

    private func receive(_ connection: NWConnection) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, complete, error in
            if let data {
                self.buffer.append(data)
                self.process(connection)
            }
            if complete || error != nil {
                if !self.sawClose { self.sawClose = true; self.peerClosed.fulfill() }
                connection.cancel()
            } else {
                self.receive(connection)
            }
        }
    }

    private func process(_ connection: NWConnection) {
        if !sawRequest {
            guard let end = buffer.range(of: Data("\r\n\r\n".utf8)) else { return }
            let request = String(decoding: buffer[..<end.upperBound], as: UTF8.self)
            buffer = Data(buffer[end.upperBound...])
            sawRequest = true
            switch mode {
            case .upgradeWithoutPong:
                let key = request.components(separatedBy: "\r\n").first { $0.lowercased().hasPrefix("sec-websocket-key:") }!
                    .split(separator: ":", maxSplits: 1)[1].trimmingCharacters(in: .whitespaces)
                let accept = Data(Insecure.SHA1.hash(data: Data((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").utf8))).base64EncodedString()
                var response = Data("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: \(accept)\r\n\r\n".utf8)
                for text in [#"{"type":"gateway.connected"}"#, #"{"type":"transport.init"}"#] {
                    let payload = Data(text.utf8)
                    response.append(contentsOf: [0x81, UInt8(payload.count)])
                    response.append(payload)
                }
                upgraded = true
                connection.send(content: response, completion: .contentProcessed { _ in })
            case .reject:
                connection.send(content: Data("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8),
                                completion: .contentProcessed { _ in connection.cancel() })
            case .close: connection.cancel()
            case .withholdUpgrade: break
            case .redirect(let url):
                connection.send(content: Data("HTTP/1.1 302 Found\r\nLocation: \(url.absoluteString)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8),
                                completion: .contentProcessed { _ in connection.cancel() })
            }
        }
        guard upgraded else { return }
        while buffer.count >= 2 {
            let bytes = [UInt8](buffer)
            let opcode = bytes[0] & 0x0f
            let masked = bytes[1] & 0x80 != 0
            let length = Int(bytes[1] & 0x7f)
            // Fixture messages are intentionally short and unfragmented.
            guard length < 126 else { return }
            let offset = masked ? 6 : 2
            guard bytes.count >= offset + length else { return }
            let payload = (0..<length).map { index in bytes[offset + index] ^ (masked ? bytes[2 + index % 4] : 0) }
            buffer = Data(bytes.dropFirst(offset + length))
            if opcode == 1 {
                textFrames.append(String(decoding: payload, as: UTF8.self))
                helloReceived.fulfill()
            } else if opcode == 9 {
                pingCount += 1 // Deliberately do not send a pong.
            } else if opcode == 8 {
                // Acknowledge the close so URLSession can release its transport.
                connection.send(content: Data([0x88, 0]), completion: .contentProcessed { _ in connection.cancel() })
            }
        }
    }
}
