import Darwin
import XCTest
@testable import CommandsCore

final class AgentResumeStoreTests: XCTestCase {
    private var folder: URL!
    private let gateway = URL(string: "https://api.commands.com")!
    private var url: URL { folder.appendingPathComponent("settings/agent-resume.json") }

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.appendingPathComponent("agent-resume-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: folder)
    }

    func testMissingAndEmptyState() throws {
        let store = AgentResumeStore(fileURL: url)
        XCTAssertEqual(try store.agentIDs(gatewayURL: gateway), [])
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
        try store.clear(gatewayURL: gateway)
        XCTAssertEqual(try AgentResumeStore(fileURL: url).agentIDs(gatewayURL: gateway), [])
    }

    func testRoundTripAcrossInstancesAndExplicitDisable() throws {
        let first = AgentResumeStore(fileURL: url), second = AgentResumeStore(fileURL: url)
        try first.setResumes(true, agentID: "dev_one", gatewayURL: gateway)
        try second.setResumes(true, agentID: "menu-two", gatewayURL: gateway)
        try first.setResumes(true, agentID: "dev_one", gatewayURL: gateway)
        XCTAssertEqual(try second.agentIDs(gatewayURL: gateway), ["dev_one", "menu-two"])
        try second.setResumes(false, agentID: "dev_one", gatewayURL: gateway)
        XCTAssertEqual(try first.agentIDs(gatewayURL: gateway), ["menu-two"])
        try first.setResumes(false, agentID: "menu-two", gatewayURL: gateway)
        XCTAssertEqual(try AgentResumeStore(fileURL: url).agentIDs(gatewayURL: gateway), [])
    }

    func testGatewayIsolationAndTrailingSlashNormalization() throws {
        let store = AgentResumeStore(fileURL: url)
        let base = URL(string: "https://gateway.example:8443/commands%20gateway/v1")!
        let trailing = URL(string: base.absoluteString + "///")!
        let otherPort = URL(string: "https://gateway.example:9443/commands%20gateway/v1")!
        let otherPath = URL(string: "https://gateway.example:8443/commands%20gateway/v2")!
        try store.setResumes(true, agentID: "one", gatewayURL: base)
        try store.setResumes(true, agentID: "two", gatewayURL: trailing)
        try store.setResumes(true, agentID: "other-port", gatewayURL: otherPort)
        try store.setResumes(true, agentID: "other-path", gatewayURL: otherPath)
        try store.setResumes(true, agentID: "public", gatewayURL: gateway)
        XCTAssertEqual(try store.agentIDs(gatewayURL: base), ["one", "two"])
        XCTAssertEqual(try store.agentIDs(gatewayURL: URL(string: gateway.absoluteString + "/")!), ["public"])
        try store.clear(gatewayURL: trailing)
        XCTAssertEqual(try store.agentIDs(gatewayURL: base), [])
        XCTAssertEqual(try store.agentIDs(gatewayURL: otherPort), ["other-port"])
        XCTAssertEqual(try store.agentIDs(gatewayURL: otherPath), ["other-path"])
        XCTAssertEqual(try store.agentIDs(gatewayURL: gateway), ["public"])
    }

    func testCorruptOrUnsupportedFileCannotBeOverwritten() throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        for contents in ["", "{broken", "{}", "{\"version\":2,\"gateways\":{}}", "{\"version\":1,\"gateways\":{\"https://api.commands.com\":[\"\"]}}"] {
            let original = Data(contents.utf8)
            try original.write(to: url)
            let store = AgentResumeStore(fileURL: url)
            XCTAssertThrowsError(try store.agentIDs(gatewayURL: gateway))
            XCTAssertThrowsError(try store.setResumes(true, agentID: "new", gatewayURL: gateway))
            XCTAssertThrowsError(try store.setResumes(false, agentID: "old", gatewayURL: gateway))
            XCTAssertThrowsError(try store.clear(gatewayURL: gateway))
            XCTAssertEqual(try Data(contentsOf: url), original)
        }
    }

    func testWritesOnlyVersionGatewayAndIDsWithPrivatePermissions() throws {
        let store = AgentResumeStore(fileURL: url)
        try store.setResumes(true, agentID: "dev_one", gatewayURL: gateway)
        let document = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        XCTAssertEqual(Set(document.keys), ["version", "gateways"])
        XCTAssertEqual(document["version"] as? Int, 1)
        XCTAssertEqual(document["gateways"] as? [String: [String]], [gateway.absoluteString: ["dev_one"]])
        let directoryMode = try FileManager.default.attributesOfItem(atPath: url.deletingLastPathComponent().path)[.posixPermissions] as? NSNumber
        let fileMode = try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(directoryMode?.intValue, 0o700)
        XCTAssertEqual(fileMode?.intValue, 0o600)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: url.deletingLastPathComponent().path), [url.lastPathComponent])
    }

    func testFailedCommitPreservesPreviousIntentAndLaterUpdates() throws {
        let store = AgentResumeStore(fileURL: url)
        try store.setResumes(true, agentID: "kept", gatewayURL: gateway)
        let before = try Data(contentsOf: url)
        let failing = AgentResumeStore(fileURL: url) { _, _ in
            throw CocoaError(.fileWriteOutOfSpace)
        }
        XCTAssertThrowsError(try failing.setResumes(true, agentID: "unsaved", gatewayURL: gateway))
        XCTAssertThrowsError(try failing.setResumes(false, agentID: "kept", gatewayURL: gateway))
        XCTAssertThrowsError(try failing.clear(gatewayURL: gateway))
        XCTAssertEqual(try Data(contentsOf: url), before)
        XCTAssertEqual(try failing.agentIDs(gatewayURL: gateway), ["kept"])
        try store.setResumes(true, agentID: "later", gatewayURL: gateway)
        XCTAssertEqual(try failing.agentIDs(gatewayURL: gateway), ["kept", "later"])
    }

    func testConcurrentInstancesDoNotLoseUpdates() async throws {
        let first = AgentResumeStore(fileURL: url), second = AgentResumeStore(fileURL: url)
        let targetGateway = gateway
        try await withThrowingTaskGroup(of: Void.self) { group in
            for index in 0..<24 {
                group.addTask {
                    try (index.isMultiple(of: 2) ? first : second).setResumes(true, agentID: "agent-\(index)", gatewayURL: targetGateway)
                }
            }
            try await group.waitForAll()
        }
        XCTAssertEqual(try first.agentIDs(gatewayURL: gateway), Set((0..<24).map { "agent-\($0)" }))
    }

    func testFIFOSettingsRejectReadsAndUpdatesPromptlyWithoutReplacement() async throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        XCTAssertEqual(mkfifo(url.path, 0o600), 0)
        let store = AgentResumeStore(fileURL: url), path = url.path
        let operations: [() throws -> Void] = [
            { _ = try store.agentIDs(gatewayURL: self.gateway) },
            { try store.setResumes(true, agentID: "fixture", gatewayURL: self.gateway) },
            { try store.clear(gatewayURL: self.gateway) }
        ]
        for operation in operations {
            // Rescue an accidentally blocking open so the test fails rather
            // than hanging the entire suite when this guard regresses.
            let rescue = Task.detached {
                do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
                let fd = open(path, O_WRONLY | O_NONBLOCK | O_CLOEXEC)
                if fd >= 0 { close(fd) }
            }
            let start = ContinuousClock.now
            XCTAssertThrowsError(try operation())
            XCTAssertLessThan(start.duration(to: .now), .milliseconds(400))
            rescue.cancel()
            var info = stat()
            XCTAssertEqual(lstat(path, &info), 0)
            XCTAssertEqual(info.st_mode & S_IFMT, S_IFIFO)
        }
    }
}
