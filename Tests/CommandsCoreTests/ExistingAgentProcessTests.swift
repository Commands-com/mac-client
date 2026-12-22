import Darwin
import Foundation
import XCTest
@testable import CommandsCore

final class ExistingAgentProcessTests: XCTestCase {
    func testAbsentAndDeadMarkersAreNotRunning() async throws {
        let fixture = try Fixture()
        addTeardownBlock { try await fixture.remove() }
        XCTAssertFalse(try ExistingAgentProcess.isRunning(agent: fixture.agent))
        do { try await ExistingAgentProcess.stop(agent: fixture.agent); XCTFail("Missing runtime must not report a successful stop") }
        catch { XCTAssertTrue(error.localizedDescription.contains("not running")) }
        try fixture.launch()
        fixture.process.terminate(); try await fixture.waitForExit()
        XCTAssertFalse(try ExistingAgentProcess.isRunning(agent: fixture.agent))
    }

    func testVerifiedSyntheticLauncherCanStopWithoutChangingMarker() async throws {
        let fixture = try Fixture()
        addTeardownBlock { try await fixture.remove() }
        try fixture.launch()
        let original = try Data(contentsOf: fixture.markerURL)
        XCTAssertTrue(try ExistingAgentProcess.isRunning(agent: fixture.agent))
        try await ExistingAgentProcess.stop(agent: fixture.agent)
        try await fixture.waitForExit()
        XCTAssertFalse(fixture.process.isRunning)
        XCTAssertEqual(try Data(contentsOf: fixture.markerURL), original)
        XCTAssertFalse(try ExistingAgentProcess.isRunning(agent: fixture.agent))
    }

    func testWrongTokenProfileAndStartTimeNeverSignalProcess() async throws {
        let fixture = try Fixture()
        addTeardownBlock { try await fixture.remove() }
        try fixture.launch()
        for override: [String: Any] in [
            ["runtimeToken": String(repeating: "f", count: 32)],
            ["profileId": "another-profile"],
            ["agentRoot": fixture.root.appendingPathComponent("other-root").path],
            ["startedAt": "2001-01-01T00:00:00.000Z"]
        ] {
            try fixture.writeMarker(overrides: override)
            XCTAssertFalse(try ExistingAgentProcess.isRunning(agent: fixture.agent))
            do { try await ExistingAgentProcess.stop(agent: fixture.agent); XCTFail("Unverified process was stopped") } catch {}
            XCTAssertTrue(fixture.process.isRunning)
        }
        try fixture.writeMarker()
        XCTAssertTrue(try ExistingAgentProcess.isRunning(agent: fixture.agent))
        try await ExistingAgentProcess.stop(agent: fixture.agent)
    }

    func testLegacyConfigDeviceIDFallbackRejectsConflictingBindings() async throws {
        let fixture = try Fixture()
        addTeardownBlock { try await fixture.remove() }
        try fixture.launch()
        let profileURL = fixture.profileRoot.appendingPathComponent("profile.json")
        let configRoot = fixture.profileRoot.appendingPathComponent(".commands-com")
        let configURL = configRoot.appendingPathComponent("config.json")
        try NativeFileIO.privateDirectory(configRoot)
        try NativeFileIO.writeObject(["id": "test-profile", "provider": "claude"], to: profileURL)
        try NativeFileIO.writeObject(["deviceId": "existing-device"], to: configURL)
        XCTAssertTrue(try ExistingAgentProcess.isRunning(agent: fixture.agent))

        try NativeFileIO.writeObject(["deviceId": "another-device"], to: configURL)
        XCTAssertFalse(try ExistingAgentProcess.isRunning(agent: fixture.agent))
        try NativeFileIO.writeObject(["id": "test-profile", "provider": "claude", "deviceId": "existing-device"], to: profileURL)
        XCTAssertFalse(try ExistingAgentProcess.isRunning(agent: fixture.agent))
        do { try await ExistingAgentProcess.stop(agent: fixture.agent); XCTFail("Conflicting config must not authorize a signal") } catch {}
        XCTAssertTrue(fixture.process.isRunning)

        try NativeFileIO.writeObject(["deviceId": "existing-device"], to: configURL)
        XCTAssertTrue(try ExistingAgentProcess.isRunning(agent: fixture.agent))
        try await ExistingAgentProcess.stop(agent: fixture.agent)
    }

    func testDuplicateIdentityFlagsAndForeignProfileCannotBeStopped() async throws {
        let fixture = try Fixture()
        addTeardownBlock { try await fixture.remove() }
        try fixture.launch(extraArguments: ["--desktop-profile-id=another-profile"])
        XCTAssertFalse(try ExistingAgentProcess.isRunning(agent: fixture.agent))
        do { try await ExistingAgentProcess.stop(agent: fixture.agent); XCTFail("Duplicate flags must fail closed") } catch {}
        XCTAssertTrue(fixture.process.isRunning)
        var foreign = fixture.agent; foreign.id = "different-device"
        XCTAssertFalse(try ExistingAgentProcess.isRunning(agent: foreign))
    }

    func testUnrelatedProcessMarkerAndSymlinkAreRejected() async throws {
        let fixture = try Fixture()
        addTeardownBlock { try await fixture.remove() }
        try fixture.launch(executableSignature: false)
        XCTAssertFalse(try ExistingAgentProcess.isRunning(agent: fixture.agent))
        do { try await ExistingAgentProcess.stop(agent: fixture.agent); XCTFail("Wrong launcher must fail closed") } catch {}
        XCTAssertTrue(fixture.process.isRunning)
        let replacement = fixture.root.appendingPathComponent("marker-data.json")
        try FileManager.default.moveItem(at: fixture.markerURL, to: replacement)
        try FileManager.default.createSymbolicLink(at: fixture.markerURL, withDestinationURL: replacement)
        XCTAssertThrowsError(try ExistingAgentProcess.isRunning(agent: fixture.agent))
    }

    func testIncompleteMarkerIsNotRunningAndDoesNotAuthorizeStop() async throws {
        let fixture = try Fixture()
        addTeardownBlock { try await fixture.remove() }
        try fixture.launch()
        try Data("{\"pid\":".utf8).write(to: fixture.markerURL)
        XCTAssertFalse(try ExistingAgentProcess.isRunning(agent: fixture.agent))
        do { try await ExistingAgentProcess.stop(agent: fixture.agent); XCTFail("Incomplete marker must never authorize signaling") } catch {}
        XCTAssertTrue(fixture.process.isRunning)
    }

    func testDeletedLauncherDirectoryDoesNotInvalidateRunningProcessIdentity() async throws {
        let fixture = try Fixture()
        addTeardownBlock { try await fixture.remove() }
        try fixture.launch()
        // Process.run() can return before Bash opens the script we're about to delete.
        try await fixture.waitForLauncherReady()
        XCTAssertTrue(try ExistingAgentProcess.isRunning(agent: fixture.agent))
        try FileManager.default.removeItem(at: fixture.agentRoot)
        XCTAssertTrue(try ExistingAgentProcess.isRunning(agent: fixture.agent))
        try await ExistingAgentProcess.stop(agent: fixture.agent)
        try await fixture.waitForExit()
    }

    func testArgumentDecoderDoesNotReturnEnvironmentAndRejectsAmbiguity() throws {
        let argv = ["/bin/sh", "/tmp/start-agent.sh", "--desktop-profile-id", "profile with spaces", ""]
        var count = Int32(argv.count)
        var bytes = withUnsafeBytes(of: &count) { Array($0) }
        bytes += Array("/bin/sh".utf8) + [0, 0, 0]
        for arg in argv { bytes += Array(arg.utf8) + [0] }
        bytes += Array("PRIVATE_TOKEN=do-not-return".utf8) + [0, 0]
        XCTAssertEqual(try ExistingAgentProcess.decodeArguments(bytes), argv)
        XCTAssertEqual(ExistingAgentProcess.argument("--desktop-profile-id", in: argv), "profile with spaces")
        XCTAssertNil(ExistingAgentProcess.argument("--desktop-profile-id", in: argv + ["--desktop-profile-id=other"]))
        XCTAssertNil(ExistingAgentProcess.argument("--desktop-profile-id", in: ["prefix--desktop-profile-id=profile"]))
        XCTAssertThrowsError(try ExistingAgentProcess.decodeArguments([1, 0, 0, 0, 1]))
    }

    func testArgumentReadRetriesExecWindowButNotPermissionOrExitErrors() throws {
        let argv = ["/bin/bash", "/tmp/start-agent.sh", "--desktop-profile-id", "test-profile"]
        var count = Int32(argv.count)
        var bytes = withUnsafeBytes(of: &count) { Array($0) }
        bytes += Array("/bin/bash".utf8) + [0, 0]
        for arg in argv { bytes += Array(arg.utf8) + [0] }
        var reads = 0, pauses = 0
        let decoded = try ExistingAgentProcess.readArgumentsWithRetry(read: {
            reads += 1
            return reads <= 2 ? .failure(.init(code: EINVAL)) : .success(bytes)
        }, pause: { pauses += 1 })
        XCTAssertEqual(decoded, argv)
        XCTAssertEqual(reads, 3); XCTAssertEqual(pauses, 2)

        for code in [EPERM, ESRCH, ENOMEM] {
            reads = 0; pauses = 0
            XCTAssertThrowsError(try ExistingAgentProcess.readArgumentsWithRetry(read: {
                reads += 1; return .failure(.init(code: code))
            }, pause: { pauses += 1 }))
            XCTAssertEqual(reads, 1); XCTAssertEqual(pauses, 0)
        }
    }

    func testArgumentReadRetryIsBoundedAndMalformedArgumentsFailImmediately() {
        var reads = 0, pauses = 0
        XCTAssertThrowsError(try ExistingAgentProcess.readArgumentsWithRetry(read: {
            reads += 1; return .failure(.init(code: EINVAL))
        }, pause: { pauses += 1 }))
        XCTAssertEqual(reads, 6); XCTAssertEqual(pauses, 5)
        reads = 0; pauses = 0
        XCTAssertThrowsError(try ExistingAgentProcess.readArgumentsWithRetry(read: {
            reads += 1; return .success([1, 0, 0, 0, 1])
        }, pause: { pauses += 1 }))
        XCTAssertEqual(reads, 1); XCTAssertEqual(pauses, 0)
    }
}

private final class Fixture {
    let root: URL
    let profileRoot: URL
    let agentRoot: URL
    let agent: LocalAgent
    let markerURL: URL
    let process = Process()
    let token = String(repeating: "a", count: 32)
    var launchedAt = ""

    init() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("commands-process-" + UUID().uuidString)
        profileRoot = root.appendingPathComponent("profiles/test-profile")
        agentRoot = root.appendingPathComponent("agent")
        markerURL = profileRoot.appendingPathComponent("runtime-marker.json")
        let profileURL = profileRoot.appendingPathComponent("profile.json")
        agent = LocalAgent(id: "existing-device", name: "Synthetic agent", provider: .claude,
                           sourceProfilePath: profileURL.path, usesExistingIdentity: true)
        try NativeFileIO.privateDirectory(profileRoot)
        try NativeFileIO.privateDirectory(agentRoot)
        try NativeFileIO.writeObject(["id": "test-profile", "deviceId": "existing-device", "provider": "claude"], to: profileURL)
    }

    func launch(extraArguments: [String] = [], executableSignature: Bool = true) throws {
        let script = agentRoot.appendingPathComponent(executableSignature ? "start-agent.sh" : "unrelated.sh")
        let launcher = """
        #!/bin/bash
        trap 'exit 0' TERM
        : > "$0.ready" || exit 1
        while :; do /bin/sleep 0.05; done

        """
        try Data(launcher.utf8).write(to: script)
        process.executableURL = URL(fileURLWithPath: "/bin/bash")
        process.arguments = [script.path, "--desktop-runtime-token", token, "--desktop-agent-root", agentRoot.path,
                             "--desktop-profile-id", "test-profile"] + extraArguments
        process.environment = ["PATH": "/bin:/usr/bin"]
        process.standardOutput = FileHandle.nullDevice; process.standardError = FileHandle.nullDevice
        try process.run()
        launchedAt = NativeFileIO.timestamp()
        try writeMarker()
    }

    func waitForLauncherReady() async throws {
        let ready = agentRoot.appendingPathComponent("start-agent.sh.ready")
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        while !FileManager.default.fileExists(atPath: ready.path) {
            guard process.isRunning else { throw CommandsError("Synthetic launcher exited before it was ready.") }
            guard ContinuousClock.now < deadline else { throw CommandsError("Synthetic launcher did not signal readiness.") }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    func writeMarker(overrides: [String: Any] = [:]) throws {
        var marker: [String: Any] = ["profileId": "test-profile", "pid": process.processIdentifier,
                                     "startedAt": launchedAt, "runtimeToken": token, "agentRoot": agentRoot.path]
        marker.merge(overrides) { _, new in new }
        try NativeFileIO.writeObject(marker, to: markerURL)
    }

    func waitForExit() async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        while process.isRunning {
            guard ContinuousClock.now < deadline else { throw CommandsError("Synthetic test launcher did not exit within three seconds.") }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    func remove() async throws {
        defer { try? FileManager.default.removeItem(at: root) }
        if process.isRunning { process.terminate() }
        try await waitForExit()
    }
}
