import Foundation
import Darwin
import XCTest
@testable import CommandsCore

final class NativeProcessTests: XCTestCase {
    func testExitedProviderCannotLeaveTermIgnoringChildHoldingOutputPipes() async throws {
        let start = ContinuousClock.now
        let result = try await NativeProcess.run(executable: "/bin/sh",
            arguments: ["-c", "(trap '' TERM; printf 'child-ready\\n'; /bin/sleep 30) & /bin/sleep .2; exit 0"],
            cwd: "/private/tmp", environment: ["PATH": "/usr/bin:/bin"], timeoutSeconds: 8, initialInput: Data())
        XCTAssertEqual(result.status, 0)
        XCTAssertTrue(String(decoding: result.output, as: UTF8.self).contains("child-ready"))
        XCTAssertLessThan(start.duration(to: .now), .seconds(5))
    }

    func testStreamingOutputHasNoLifetimeCapAndKeepsBoundedDiagnostics() async throws {
        let lines = ProcessLineLengths()
        let script = "import os,time\nfor i in range(2048):\n os.write(1,b'x'*1023+b'\\n'); time.sleep(.0005)\nprint('completed')"
        let result = try await NativeProcess.run(executable: "/usr/bin/python3", arguments: ["-c", script],
            cwd: "/private/tmp", environment: ["PATH": "/usr/bin:/bin"], timeoutSeconds: 10,
            maximumOutputBytes: 262_144, streamingOutput: true, initialInput: Data(), onLine: { line, _ in
                await lines.append(line.utf8.count)
            })
        XCTAssertEqual(result.status, 0)
        XCTAssertEqual(result.output.count, 262_144)
        XCTAssertTrue(String(decoding: result.output, as: UTF8.self).hasSuffix("completed\n"))
        let values = await lines.values
        XCTAssertEqual(values.count, 2049)
    }

    func testEarlyProviderExitPreservesDiagnosticInsteadOfStdinEPIPE() async throws {
        for _ in 0..<10 {
            let result = try await NativeProcess.run(executable: "/bin/sh", arguments: ["-c", "printf 'fixture authentication rejected\\n' >&2; exit 42"],
                cwd: "/private/tmp", environment: ["PATH": "/usr/bin:/bin"], timeoutSeconds: 5,
                initialInput: Data(repeating: 120, count: 300_000))
            XCTAssertEqual(result.status, 42)
            XCTAssertTrue(String(decoding: result.errorOutput, as: UTF8.self).contains("fixture authentication rejected"))
        }
    }

    func testCancellationAllowsProviderToCleanUpDetachedTool() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("commands-process-grace-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let ready = root.appendingPathComponent("ready"), cleaned = root.appendingPathComponent("cleaned")
        let script = """
        import subprocess,signal,time,pathlib,sys
        child=subprocess.Popen(['/bin/sleep','30'],start_new_session=True)
        def cleanup(signum,frame):
            time.sleep(.4)
            child.terminate()
            child.wait()
            pathlib.Path(sys.argv[2]).write_text('done')
            sys.exit(0)
        signal.signal(signal.SIGTERM,cleanup)
        pathlib.Path(sys.argv[1]).write_text(str(child.pid))
        while True: time.sleep(.1)
        """
        let task = Task {
            try await NativeProcess.run(executable: "/usr/bin/python3", arguments: ["-c", script, ready.path, cleaned.path],
                cwd: root.path, environment: ["PATH": "/usr/bin:/bin"], timeoutSeconds: 10,
                initialInput: Data(), closeInput: false)
        }
        defer {
            task.cancel()
            if let raw = try? String(contentsOf: ready), let pid = Int32(raw), pid > 1 { _ = kill(pid, SIGKILL) }
        }
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while !FileManager.default.fileExists(atPath: ready.path) && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(FileManager.default.fileExists(atPath: ready.path))
        task.cancel()
        do { _ = try await task.value; XCTFail("Cancelled process should fail") } catch { }
        XCTAssertTrue(FileManager.default.fileExists(atPath: cleaned.path), "SIGTERM cleanup must finish before run returns")
        let pid = try XCTUnwrap(Int32(String(contentsOf: ready)))
        XCTAssertEqual(kill(pid, 0), -1)
        XCTAssertEqual(errno, ESRCH)
    }

    func testOutputRemainsLosslessWhenConsumerStallsBeyond256ReadEvents() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("commands-buffer-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let finished = root.appendingPathComponent("producer-finished")
        // read() is capped at64KiB, so this cannot fit into256 read events.
        // The consumer stays suspended until the complete payload is buffered.
        let payloadBytes = 18 * 1024 * 1024
        let recordCount = payloadBytes / 4096
        let script = """
        printf 'pause\\n'
        /usr/bin/awk 'BEGIN { line = sprintf("%4095s", ""); gsub(/ /, "x", line); for (i = 0; i < \(recordCount); i++) print line }'
        printf 'diagnostic\\n' >&2
        : > "$1"
        """
        let lines = ProcessLineLengths()
        let result = try await NativeProcess.run(executable: "/bin/bash", arguments: ["-c", script, "fixture", finished.path],
            cwd: root.path, environment: ["PATH": "/usr/bin:/bin"], timeoutSeconds: 10,
            maximumOutputBytes: 32 * 1024 * 1024, initialInput: Data(), onLine: { line, _ in
                if line == "pause" {
                    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
                    while !FileManager.default.fileExists(atPath: finished.path) {
                        guard ContinuousClock.now < deadline else { throw CommandsError("Synthetic producer did not finish while the consumer was paused.") }
                        try await Task.sleep(for: .milliseconds(10))
                    }
                }
                await lines.append(line.utf8.count)
            })
        XCTAssertEqual(result.status, 0)
        XCTAssertEqual(result.output.count, "pause\n".utf8.count + payloadBytes)
        XCTAssertEqual(String(data: result.errorOutput, encoding: .utf8), "diagnostic\n")
        let observed = await lines.values
        XCTAssertEqual(observed.count, recordCount + 1)
        XCTAssertEqual(observed.first, 5)
        XCTAssertTrue(observed.dropFirst().allSatisfy { $0 == 4095 })
    }

    func testOutputByteLimitStillAppliesWhileConsumerIsStalled() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("commands-buffer-limit-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        do {
            _ = try await NativeProcess.run(executable: "/bin/bash",
                arguments: ["-c", "printf 'pause\\n'; /usr/bin/head -c 131072 /dev/zero"],
                cwd: root.path, environment: ["PATH": "/usr/bin:/bin"], timeoutSeconds: 5,
                maximumOutputBytes: 65_536, initialInput: Data(), onLine: { _, _ in
                    try await Task.sleep(for: .milliseconds(100))
                })
            XCTFail("The byte limit must remain enforced while event delivery is paused")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("exceeded 65536 bytes"), "Unexpected error: \(error)")
        }
    }
}

private actor ProcessLineLengths {
    private(set) var values: [Int] = []
    func append(_ length: Int) { values.append(length) }
}
