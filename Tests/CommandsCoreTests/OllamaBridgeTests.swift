import XCTest
import Foundation
import Darwin
@testable import CommandsCore

final class OllamaBridgeTests: XCTestCase {
    private let received = SharedAgent(id: "agent-123", name: "Research", owner: "Alex", status: "online")
    private let owned = SharedAgent(id: "mine", name: "Private", status: "online", role: "owner")

    private func request(_ text: String, port: UInt16 = 11435) throws -> OllamaHTTPRequest? {
        try OllamaHTTPRequest.parse(Data(text.utf8), port: port)
    }

    func testParserWaitsForCompleteBody() throws {
        let header = "POST /api/chat HTTP/1.1\r\nHost: 127.0.0.1:11435\r\nContent-Length: 2\r\n\r\n"
        XCTAssertNil(try request(header + "{"))
        XCTAssertEqual(try request(header + "{}")?.body, Data("{}".utf8))
        XCTAssertThrowsError(try request(header + "{}x"))
    }

    func testParserRejectsBrowserAndAmbiguousFramingRequests() throws {
        let inputs = [
            "GET / HTTP/1.1\r\nHost: evil.example:11435\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: localhost:11435\r\nOrigin: https://evil.example\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: localhost:11435\r\nOrigin: null\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: localhost:11435\r\nSec-Fetch-Site: cross-site\r\n\r\n",
            "POST /api/chat HTTP/1.1\r\nHost: localhost:11435\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
            "POST /api/chat HTTP/1.1\r\nHost: localhost:11435\r\nTransfer-Encoding: chunked\r\n\r\n",
            "POST /api/chat HTTP/1.1\r\nHost: localhost:11435\r\nContent-Length: -1\r\n\r\n",
            "POST /api/chat HTTP/1.1\r\nHost: localhost:11435\r\nContent-Length: 1048577\r\n\r\n"
        ]
        for input in inputs { XCTAssertThrowsError(try request(input), input) }
        XCTAssertNotNil(try request("GET / HTTP/1.1\r\nHost: localhost:11435\r\nOrigin: http://localhost:11435\r\n\r\n"))
    }

    func testParserCapsHeadersBeforeTerminator() throws {
        XCTAssertThrowsError(try request(String(repeating: "x", count: OllamaHTTPRequest.maximumHeaderBytes + 1)))
    }

    func testInferenceValidatesHistoryAndPreservesRoles() throws {
        let input = try OllamaInferenceRequest(body: json([
            "model": received.modelName,
            "messages": [["role": "system", "content": "Be concise"], ["role": "user", "content": "One"], ["role": "assistant", "content": "Two"], ["role": "user", "content": "Three"]]
        ]), generate: false)
        XCTAssertTrue(input.stream)
        XCTAssertEqual(input.messages.map(\.role), ["system", "user", "assistant", "user"])
        XCTAssertEqual(input.messages.last?.content, "Three")
        for body: [String: Any] in [
            ["model": "a", "messages": [["role": "tool", "content": "a"]]],
            ["model": "a", "messages": [["role": "user", "content": "a", "images": ["data"]]]],
            ["model": "a", "messages": [["role": "user", "content": "a"]], "stream": 1],
            ["model": "a", "messages": [["role": "user", "content": "a"]], "tools": [["type": "function"]]],
            ["model": "a", "messages": [["role": "user", "content": "a"]], "options": ["temperature": 0]],
            ["model": "a", "messages": "invalid"]
        ] { XCTAssertThrowsError(try OllamaInferenceRequest(body: json(body), generate: false)) }
    }

    func testNeutralClientDefaultsAreAcceptedWithoutEnablingFeatures() throws {
        let body: [String: Any] = [
            "model": "a", "messages": [["role": "user", "content": "Hi", "images": [], "tool_calls": NSNull(), "thinking": ""]],
            "options": [:], "tools": [], "format": "", "think": false, "stream": NSNull(), "keep_alive": NSNull(),
            "images": NSNull(), "logprobs": false, "top_logprobs": 0
        ]
        let input = try OllamaInferenceRequest(body: json(body), generate: false)
        XCTAssertEqual(input.messages, [ChatMessage(role: "user", content: "Hi")])
        XCTAssertTrue(input.stream)
        XCTAssertNil(input.warmupReason)
        let generation = try OllamaInferenceRequest(body: json([
            "model": "a", "prompt": "Hi", "system": NSNull(), "options": NSNull(), "format": NSNull(),
            "think": NSNull(), "raw": false, "context": [], "images": [], "suffix": "", "template": ""
        ]), generate: true)
        XCTAssertEqual(generation.messages, [ChatMessage(role: "user", content: "Hi")])
        for value: [String: Any] in [
            ["format": "json"], ["format": ["type": "object"]], ["think": true], ["think": "low"],
            ["raw": true], ["options": ["temperature": 0]], ["tools": [["type": "function"]]],
            ["images": ["image"]], ["logprobs": true], ["top_logprobs": 1], ["keep_alive": false]
        ] {
            var unsupported: [String: Any] = ["model": "a", "prompt": "Hello"]
            unsupported.merge(value) { _, value in value }
            XCTAssertThrowsError(try OllamaInferenceRequest(body: json(unsupported), generate: true))
        }
    }

    func testWarmupRequestsResolveAccessWithoutInvokingAgent() async throws {
        let received = self.received, owned = self.owned
        let bridge = OllamaBridge(agents: { [received, owned] }, chat: { _, _, _ in
            XCTFail("Load/unload probes must never invoke remote inference")
        })
        try await bridge.start(port: 0)
        let boundPort = await bridge.port
        let port = try XCTUnwrap(boundPort)
        do {
            let probes: [(String, [String: Any], String)] = [
                ("/api/generate", [:], "load"),
                ("/api/generate", ["prompt": "", "options": [:]], "load"),
                ("/api/generate", ["prompt": NSNull(), "keep_alive": 0], "unload"),
                ("/api/generate", ["keep_alive": "0s", "stream": false], "unload"),
                ("/api/chat", ["messages": [], "tools": []], "load"),
                ("/api/chat", ["messages": NSNull(), "stream": NSNull()], "load"),
                ("/api/chat", ["keep_alive": 0], "unload"),
                ("/api/chat", ["messages": [], "keep_alive": "0.0m"], "unload")
            ]
            for (path, defaults, reason) in probes {
                var body = defaults
                body["model"] = received.modelName
                let (data, response) = try await URLSession.shared.data(for: makeRequest(port, path: path, body: body))
                XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
                XCTAssertEqual((response as? HTTPURLResponse)?.value(forHTTPHeaderField: "Content-Type"), "application/json")
                let result = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
                XCTAssertEqual(result["done"] as? Bool, true)
                XCTAssertEqual(result["done_reason"] as? String, reason)
                if path == "/api/generate" { XCTAssertEqual(result["response"] as? String, "") }
                else { XCTAssertEqual((result["message"] as? [String: String])?["content"], "") }
            }
            for model in ["missing", owned.modelName] {
                let (_, response) = try await URLSession.shared.data(for: makeRequest(port, path: "/api/generate", body: ["model": model]))
                XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 404, "Probes must authorize the shared model")
            }
        } catch { await bridge.stop(); throw error }
        await bridge.stop()
    }

    func testKeepAliveZeroDurationsAndMalformedLongValuesAreBounded() throws {
        for duration in ["0", "-0", "+00", "0s", "0.0m", "0h0m0.000s", "0ns0us0µs0μs0ms"] {
            let input = try OllamaInferenceRequest(body: json(["model": "a", "keep_alive": duration]), generate: true)
            XCTAssertEqual(input.warmupReason, "unload", duration)
        }
        let started = Date()
        for duration in ["5m", "-1", "0s1m", "+", "0.x", String(repeating: "0", count: 100_000) + "x"] {
            let input = try OllamaInferenceRequest(body: json(["model": "a", "keep_alive": duration]), generate: true)
            XCTAssertEqual(input.warmupReason, "load", String(duration.prefix(40)))
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 2)
    }

    func testGenerateMapsSystemAndPrompt() throws {
        let input = try OllamaInferenceRequest(body: json(["model": "a", "system": "Be kind", "prompt": "Hello", "stream": false, "keep_alive": "5m"]), generate: true)
        XCTAssertFalse(input.stream)
        XCTAssertEqual(input.messages, [ChatMessage(role: "system", content: "Be kind"), ChatMessage(role: "user", content: "Hello")])
        XCTAssertThrowsError(try OllamaInferenceRequest(body: json(["model": "a", "prompt": "Hello", "context": [1, 2]]), generate: true))
    }

    func testLoopbackDiscoveryAndNonStreamingChat() async throws {
        let received = self.received, owned = self.owned
        let captured = CapturedMessages()
        let bridge = OllamaBridge(agents: { [received, owned] }, chat: { agent, messages, delta in
            await captured.set(agent: agent, messages: messages)
            try await delta("Hello ")
            try await delta("world")
        })
        try await bridge.start(port: 0)
        let boundPort = await bridge.port
        let port = try XCTUnwrap(boundPort)
        do {
            let (tags, tagResponse) = try await URLSession.shared.data(from: URL(string: "http://127.0.0.1:\(port)/api/tags")!)
            XCTAssertEqual((tagResponse as? HTTPURLResponse)?.statusCode, 200)
            let models = try XCTUnwrap((JSONSerialization.jsonObject(with: tags) as? [String: Any])?["models"] as? [[String: Any]])
            XCTAssertEqual(models.count, 1)
            XCTAssertEqual(models.first?["name"] as? String, received.modelName)
            let (data, response) = try await URLSession.shared.data(for: makeRequest(port, path: "/api/chat", body: [
                "model": received.modelName, "messages": [["role": "user", "content": "Hi"]], "stream": false
            ]))
            XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
            let answer = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual((answer["message"] as? [String: String])?["content"], "Hello world")
            XCTAssertEqual(answer["done"] as? Bool, true)
            XCTAssertNil(answer["eval_count"], "The bridge must not invent token counts")
            let history = await captured.messages
            XCTAssertEqual(history, [ChatMessage(role: "user", content: "Hi")])
        } catch { await bridge.stop(); throw error }
        await bridge.stop()
    }

    func testBusyReplacementPortPreservesWorkingAPIThenCanRetry() async throws {
        let original = OllamaBridge(agents: { [] }, chat: { _, _, _ in })
        let occupied = OllamaBridge(agents: { [] }, chat: { _, _, _ in })
        try await original.start(port: 0)
        do {
            try await occupied.start(port: 0)
            let current = await original.port, busy = await occupied.port
            let oldPort = try XCTUnwrap(current), newPort = try XCTUnwrap(busy)
            XCTAssertNotEqual(oldPort, newPort)
            do {
                try await original.start(port: newPort)
                XCTFail("An occupied port must fail")
            } catch { }
            let unchanged = await original.port
            XCTAssertEqual(unchanged, oldPort)
            let (_, response) = try await URLSession.shared.data(from: URL(string: "http://127.0.0.1:\(oldPort)/api/tags")!)
            XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
            await occupied.stop()
            // Allow Network.framework to finish the asynchronous listener cancellation.
            for attempt in 0...20 {
                do { try await original.start(port: newPort); break }
                catch where attempt < 20 { try await Task.sleep(for: .milliseconds(25)) }
            }
            let active = await original.port
            XCTAssertEqual(active, newPort)
            let (_, next) = try await URLSession.shared.data(from: URL(string: "http://127.0.0.1:\(newPort)/api/tags")!)
            XCTAssertEqual((next as? HTTPURLResponse)?.statusCode, 200)
        } catch { await original.stop(); await occupied.stop(); throw error }
        await original.stop()
    }

    func testAuthoritativeAnswerReplacesBufferedProgressWithoutDuplicatingStreamSuffix() async throws {
        let received = self.received
        let bridge = OllamaBridge(updateChat: { _, _, update in
            try await update(.delta("Working…\n"))
            try await update(.delta("Final answer"))
            try await update(.replace("Final answer"))
        }, agents: { [received] })
        try await bridge.start(port: 0)
        let bound = await bridge.port
        let port = try XCTUnwrap(bound)
        do {
            for stream in [false, true] {
                let (body, _) = try await URLSession.shared.data(for: makeRequest(port, path: "/api/generate",
                    body: ["model": received.modelName, "prompt": "Hello", "stream": stream]))
                let frames = try body.split(separator: 10).map {
                    try XCTUnwrap(JSONSerialization.jsonObject(with: Data($0)) as? [String: Any])
                }
                XCTAssertEqual(frames.compactMap { $0["response"] as? String }.joined(), stream ? "Working…\nFinal answer" : "Final answer")
                XCTAssertEqual(frames.last?["done"] as? Bool, true)
            }
        } catch { await bridge.stop(); throw error }
        await bridge.stop()
    }

    func testStreamingDeliversDeltaBeforeAgentCompletes() async throws {
        let received = self.received
        let gate = StreamGate()
        let bridge = OllamaBridge(agents: { [received] }, chat: { _, _, delta in
            try await delta("First")
            await gate.wait()
            try await delta(" second")
        })
        try await bridge.start(port: 0)
        let boundPort = await bridge.port
        let port = try XCTUnwrap(boundPort)
        do {
            let (bytes, response) = try await URLSession.shared.bytes(for: makeRequest(port, path: "/api/chat", body: [
                "model": received.modelName, "messages": [["role": "user", "content": "Hello"]]
            ]))
            XCTAssertEqual((response as? HTTPURLResponse)?.value(forHTTPHeaderField: "Content-Type"), "application/x-ndjson")
            var iterator = bytes.lines.makeAsyncIterator()
            let firstLine = try await iterator.next()
            let first = try XCTUnwrap(firstLine)
            let firstJSON = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(first.utf8)) as? [String: Any])
            XCTAssertEqual((firstJSON["message"] as? [String: String])?["content"], "First")
            XCTAssertEqual(firstJSON["done"] as? Bool, false)
            await gate.open()
            var remaining: [[String: Any]] = []
            while let line = try await iterator.next() { remaining.append(try XCTUnwrap(JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any])) }
            XCTAssertEqual(remaining.count, 2)
            XCTAssertEqual(remaining.last?["done"] as? Bool, true)
        } catch { await gate.open(); await bridge.stop(); throw error }
        await bridge.stop()
    }

    func testOfflineAndUnknownModelsFailBeforeInference() async throws {
        let offline = SharedAgent(id: "offline", name: "Offline")
        let bridge = OllamaBridge(agents: { [offline] }, chat: { _, _, _ in XCTFail("Inference must not be called") })
        try await bridge.start(port: 0)
        let boundPort = await bridge.port
        let port = try XCTUnwrap(boundPort)
        do {
            for (model, expected) in [(offline.modelName, 503), ("missing", 404)] {
                let (data, response) = try await URLSession.shared.data(for: makeRequest(port, path: "/api/generate", body: ["model": model, "prompt": "Hello"]))
                XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, expected)
                XCTAssertNotNil((try JSONSerialization.jsonObject(with: data) as? [String: Any])?["error"])
            }
        } catch { await bridge.stop(); throw error }
        await bridge.stop()
    }

    func testClientDisconnectCancelsAgentRequest() async throws {
        let received = self.received
        let entered = expectation(description: "Agent started")
        let cancelled = expectation(description: "Agent cancelled")
        let bridge = OllamaBridge(agents: { [received] }, chat: { _, _, _ in
            entered.fulfill()
            do { try await Task.sleep(nanoseconds: 30_000_000_000) }
            catch { cancelled.fulfill(); throw error }
        })
        try await bridge.start(port: 0)
        let boundPort = await bridge.port
        let port = try XCTUnwrap(boundPort)
        let body = try json(["model": received.modelName, "messages": [["role": "user", "content": "Hello"]], "stream": false])
        let descriptor = try await Task.detached { try rawOllamaConnection(port: port, body: body) }.value
        await fulfillment(of: [entered], timeout: 5)
        // An ordinary FIN must cancel quiet inference, without requiring RST.
        Darwin.close(descriptor)
        await fulfillment(of: [cancelled], timeout: 5)
        await bridge.stop()
    }

    func testWriteHalfCloseDoesNotContinueInference() async throws {
        let received = self.received
        let bridge = OllamaBridge(agents: { [received] }, chat: { _, _, delta in
            try await Task.sleep(for: .milliseconds(50))
            try await delta("Half-close answer")
        })
        try await bridge.start(port: 0)
        let boundPort = await bridge.port
        let port = try XCTUnwrap(boundPort)
        let body = try json(["model": received.modelName, "messages": [["role": "user", "content": "Hello"]], "stream": false])
        do {
            let response = try await Task.detached {
                let descriptor = try rawOllamaConnection(port: port, body: body)
                defer { Darwin.close(descriptor) }
                guard shutdown(descriptor, SHUT_WR) == 0 else { throw CommandsError("Cannot half-close fixture socket") }
                var response = Data(), buffer = [UInt8](repeating: 0, count: 4096)
                while true {
                    let count = recv(descriptor, &buffer, buffer.count, 0)
                    guard count >= 0 else { throw CommandsError("Fixture response timed out") }
                    if count == 0 { break }
                    response.append(contentsOf: buffer.prefix(count))
                }
                return String(decoding: response, as: UTF8.self)
            }.value
            XCTAssertFalse(response.contains("Half-close answer"))
        } catch { await bridge.stop(); throw error }
        await bridge.stop()
    }

    func testTruncatedRequestReturnsBadRequestInsteadOfGatewayError() async throws {
        let received = self.received
        let bridge = OllamaBridge(agents: { [received] }, chat: { _, _, _ in XCTFail("Incomplete request must never execute") })
        try await bridge.start(port: 0)
        let bound = await bridge.port, port = try XCTUnwrap(bound)
        let response = try await Task.detached {
            let fd = try rawOllamaConnection(port: port, body: Data("{}".utf8), declaredLength: 20)
            defer { Darwin.close(fd) }
            _ = shutdown(fd, SHUT_WR)
            return try rawOllamaResponse(fd)
        }.value
        XCTAssertTrue(response.contains("400 Bad Request"))
        XCTAssertFalse(response.contains("CancellationError"))
        await bridge.stop()
    }

    func testIncompleteRequestTimeoutReturnsExplicitHTTPError() async throws {
        let received = self.received
        let bridge = OllamaBridge(agents: { [received] }, requestTimeoutSeconds: 0.1, chat: { _, _, _ in XCTFail("Incomplete request must never execute") })
        try await bridge.start(port: 0)
        let bound = await bridge.port, port = try XCTUnwrap(bound)
        let response = try await Task.detached {
            let fd = try rawOllamaConnection(port: port, body: Data("{}".utf8), declaredLength: 20)
            defer { Darwin.close(fd) }
            return try rawOllamaResponse(fd)
        }.value
        XCTAssertTrue(response.contains("408 Request Timeout"))
        XCTAssertTrue(response.contains("Timed out"))
        await bridge.stop()
    }

    func testServerStopReturnsExplicitStreamingAndNonStreamingErrors() async throws {
        let received = self.received
        for stream in [false, true] {
            let entered = expectation(description: "Inference entered")
            let bridge = OllamaBridge(agents: { [received] }, chat: { _, _, _ in
                entered.fulfill(); try await Task.sleep(for: .seconds(30))
            })
            try await bridge.start(port: 0)
            let bound = await bridge.port, port = try XCTUnwrap(bound)
            let request = try makeRequest(port, path: "/api/chat", body: ["model": received.modelName, "messages": [["role": "user", "content": "Hello"]], "stream": stream])
            let response = Task { try await URLSession.shared.data(for: request) }
            await fulfillment(of: [entered], timeout: 3)
            await bridge.stop()
            let (data, http) = try await response.value
            XCTAssertEqual((http as? HTTPURLResponse)?.statusCode, stream ? 200 : 503)
            let body = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertTrue((body["error"] as? String)?.contains("stopped") == true)
        }
    }

    func testShutdownDuringDiscoveryNeverStartsLateInference() async throws {
        let received = self.received, gate = StreamGate()
        let entered = expectation(description: "Discovery suspended")
        let released = expectation(description: "Discovery resumed")
        let bridge = OllamaBridge(agents: {
            entered.fulfill(); await gate.wait(); released.fulfill(); return [received]
        }, chat: { _, _, _ in XCTFail("Cancelled discovery must not start inference") })
        try await bridge.start(port: 0)
        let bound = await bridge.port, port = try XCTUnwrap(bound)
        let request = try makeRequest(port, path: "/api/chat", body: ["model": received.modelName, "messages": [["role": "user", "content": "Hello"]], "stream": false])
        let response = Task { try await URLSession.shared.data(for: request) }
        await fulfillment(of: [entered], timeout: 3)
        await bridge.stop()
        await gate.open()
        await fulfillment(of: [released], timeout: 3)
        let (data, http) = try await response.value
        XCTAssertEqual((http as? HTTPURLResponse)?.statusCode, 503)
        XCTAssertTrue(String(decoding: data, as: UTF8.self).contains("stopped"))
    }

    func testInferenceOutlivesRequestReadDeadlineAndEscapesUnicodeLineSeparators() async throws {
        let received = self.received
        let answer = "first\u{2028}second\u{2029}third"
        let bridge = OllamaBridge(agents: { [received] }, requestTimeoutSeconds: 0.1, chat: { _, _, delta in
            try await Task.sleep(for: .milliseconds(300)); try await delta(answer)
        })
        try await bridge.start(port: 0)
        let bound = await bridge.port, port = try XCTUnwrap(bound)
        let request = try makeRequest(port, path: "/api/chat", body: ["model": received.modelName, "messages": [["role": "user", "content": "Hello"]], "stream": true])
        let (data, response) = try await URLSession.shared.data(for: request)
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        let raw = String(decoding: data, as: UTF8.self)
        XCTAssertFalse(raw.contains("\u{2028}")); XCTAssertFalse(raw.contains("\u{2029}"))
        let lines = data.split(separator: 10)
        XCTAssertEqual(lines.count, 2)
        let first = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(lines[0])) as? [String: Any])
        XCTAssertEqual((first["message"] as? [String: String])?["content"], answer)
        await bridge.stop()
    }

    private func json(_ value: [String: Any]) throws -> Data { try JSONSerialization.data(withJSONObject: value) }
    private func makeRequest(_ port: UInt16, path: String, body: [String: Any]) throws -> URLRequest {
        var request = URLRequest(url: URL(string: "http://127.0.0.1:\(port)\(path)")!)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try json(body)
        request.timeoutInterval = 10
        return request
    }
}

private func rawOllamaConnection(port: UInt16, body: Data, declaredLength: Int? = nil) throws -> Int32 {
    let descriptor = socket(AF_INET, SOCK_STREAM, 0)
    guard descriptor >= 0 else { throw CommandsError("Cannot create fixture socket") }
    do {
        var timeout = timeval(tv_sec: 3, tv_usec: 0)
        guard setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0 else { throw CommandsError("Cannot bound fixture socket") }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian; address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard connected == 0 else { throw CommandsError("Cannot connect fixture socket") }
        var request = Data("POST /api/chat HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nContent-Type: application/json\r\nContent-Length: \(declaredLength ?? body.count)\r\n\r\n".utf8)
        request.append(body)
        let sent = request.withUnsafeBytes { Darwin.send(descriptor, $0.baseAddress, request.count, 0) }
        guard sent == request.count else { throw CommandsError("Cannot send fixture request") }
        return descriptor
    } catch { Darwin.close(descriptor); throw error }
}

private func rawOllamaResponse(_ fd: Int32) throws -> String {
    var response = Data(), buffer = [UInt8](repeating: 0, count: 4096)
    while true {
        let count = recv(fd, &buffer, buffer.count, 0)
        guard count >= 0 else { throw CommandsError("Fixture response timed out") }
        if count == 0 { break }
        response.append(contentsOf: buffer.prefix(count))
    }
    return String(decoding: response, as: UTF8.self)
}

private actor CapturedMessages {
    var messages: [ChatMessage] = []
    func set(agent: SharedAgent, messages: [ChatMessage]) { self.messages = messages }
}

private actor StreamGate {
    private var continuation: CheckedContinuation<Void, Never>?
    private var isOpen = false
    func wait() async {
        guard !isOpen else { return }
        await withCheckedContinuation { continuation = $0 }
    }
    func open() { isOpen = true; continuation?.resume(); continuation = nil }
}
