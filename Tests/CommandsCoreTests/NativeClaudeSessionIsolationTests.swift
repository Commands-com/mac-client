import Darwin
import Foundation
import XCTest
@testable import CommandsCore

final class NativeClaudeSessionIsolationTests: XCTestCase {
    private let session = "12345678-1234-4567-8123-123456789abc"
    private func directory() throws -> URL {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("commands-session-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }; return root
    }
    private func write(_ text: String, _ url: URL, mode: Int = 0o600) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try Data(text.utf8).write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
    }
    private func project(_ root: URL, cwd: URL) -> URL {
        root.appendingPathComponent(".claude/projects").appendingPathComponent(NativeClaudeSessionIsolation.projectKey(NativePermissionPolicy.normalizePath(cwd.path)))
    }
    private func isolation(_ root: URL, cwd: URL? = nil, resume: String? = nil, environment: [String: String] = [:]) throws -> NativeClaudeSessionIsolation {
        let isolated = try NativeClaudeSessionIsolation(environment: ["HOME": root.path].merging(environment, uniquingKeysWith: { _, new in new }), cwd: (cwd ?? root).path, resumeSessionID: resume)
        addTeardownBlock { isolated.remove() }; return isolated
    }
    func testProjectKeysUseCanonicalUTF16HashAndValidatedOverride() throws {
        XCTAssertEqual(NativeClaudeSessionIsolation.projectKey("/a😀"), "-a--")
        XCTAssertEqual(NativeClaudeSessionIsolation.projectKey(String(repeating: "a", count: 201)), String(repeating: "a", count: 200) + "-rkvsv5")
        XCTAssertEqual(NativeClaudeSessionIsolation.projectOverride("project-1"), "project-1")
        for invalid in ["CON", "lpt1", "../bad", "has.dot", "", String(repeating: "a", count: 65)] { XCTAssertNil(NativeClaudeSessionIsolation.projectOverride(invalid)) }
        let root = try directory(), actual = root.appendingPathComponent("actual"), alias = root.appendingPathComponent("alias")
        try FileManager.default.createDirectory(at: actual, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: actual)
        let original = project(root, cwd: actual).appendingPathComponent(session + ".jsonl")
        try write("{\"uuid\":\"first\"}\n", original)
        let isolated = try isolation(root, cwd: alias, resume: session)
        XCTAssertTrue(FileManager.default.fileExists(atPath: project(isolated.home, cwd: actual).appendingPathComponent(session + ".jsonl").path))
        let custom = try isolation(root, environment: ["CLAUDE_CODE_PROJECT_DIR_NAME": "custom"])
        let customFile = custom.home.appendingPathComponent(".claude/projects/custom/\(session).jsonl")
        try write("{\"uuid\":\"custom\"}\n", customFile)
        try custom.flush(sessionID: session)
        XCTAssertTrue(FileManager.default.fileExists(atPath: root.appendingPathComponent(".claude/projects/custom/\(session).jsonl").path))
    }
    func testResumeMirrorsOnlySelectedTranscriptAndSubagentMetadata() throws {
        let root = try directory(), original = project(root, cwd: root)
        try write("{\"uuid\":\"one\"}\n", original.appendingPathComponent(session + ".jsonl"))
        try write("{\"uuid\":\"agent-one\"}\n", original.appendingPathComponent(session + "/subagents/agent-one.jsonl"))
        try write("{\"toolUseId\":\"tool-1\"}", original.appendingPathComponent(session + "/subagents/agent-one.meta.json"))
        try write("secret tool output", original.appendingPathComponent(session + "/tool-results/tool.txt"))
        try write("{\"hooks\":{}}", root.appendingPathComponent(".claude/settings.json"))
        try write("{\"uuid\":\"unrelated\"}\n", original.appendingPathComponent("87654321-1234-4567-8123-123456789abc.jsonl"))
        let isolated = try isolation(root, resume: session), copied = project(isolated.home, cwd: root)
        XCTAssertEqual(try String(contentsOf: copied.appendingPathComponent(session + ".jsonl")), "{\"uuid\":\"one\"}\n")
        XCTAssertTrue(FileManager.default.fileExists(atPath: copied.appendingPathComponent(session + "/subagents/agent-one.meta.json").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: copied.appendingPathComponent(session + "/tool-results/tool.txt").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: isolated.home.appendingPathComponent(".claude/settings.json").path))
        try write("{\"uuid\":\"one\"}\n{\"uuid\":\"two\"}\n", copied.appendingPathComponent(session + ".jsonl"))
        try write("{\"toolUseId\":\"tool-2\"}", copied.appendingPathComponent(session + "/subagents/agent-one.meta.json"))
        try isolated.flush(sessionID: session); try isolated.flush(sessionID: session)
        XCTAssertEqual(try String(contentsOf: original.appendingPathComponent(session + ".jsonl")), "{\"uuid\":\"one\"}\n{\"uuid\":\"two\"}\n")
        XCTAssertEqual(try String(contentsOf: original.appendingPathComponent(session + "/subagents/agent-one.meta.json")), "{\"toolUseId\":\"tool-2\"}")
    }
    func testGuardedTailRepairPreservesCompleteEntriesAndRejectsInteriorCorruption() throws {
        let root = try directory(), original = project(root, cwd: root).appendingPathComponent(session + ".jsonl")
        try write("{\"uuid\":\"one\"}\n{\"uuid\":", original)
        let isolated = try isolation(root, resume: session), copy = project(isolated.home, cwd: root).appendingPathComponent(session + ".jsonl")
        XCTAssertEqual(try String(contentsOf: copy), "{\"uuid\":\"one\"}\n")
        try write("{\"uuid\":\"one\"}\n{\"uuid\":\"two\"}", copy)
        try isolated.flush(sessionID: session)
        XCTAssertEqual(try String(contentsOf: original), "{\"uuid\":\"one\"}\n{\"uuid\":\"two\"}\n")
        try write("{\"uuid\":\"one\"}\nbroken\n", copy)
        XCTAssertThrowsError(try isolated.flush(sessionID: session))
        XCTAssertEqual(try String(contentsOf: original), "{\"uuid\":\"one\"}\n{\"uuid\":\"two\"}\n")
        try write("broken\n", original)
        XCTAssertThrowsError(try isolation(root, resume: session))
    }
    func testMirrorDoesNotOverwriteConcurrentDestinationOrDivergentSource() throws {
        let root = try directory(), original = project(root, cwd: root).appendingPathComponent(session + ".jsonl")
        try write("{\"uuid\":\"one\"}\n", original)
        let isolated = try isolation(root, resume: session), copy = project(isolated.home, cwd: root).appendingPathComponent(session + ".jsonl")
        try write("{\"uuid\":\"one\"}\n{\"uuid\":\"new\"}\n", copy)
        let owner = "{\"uuid\":\"one\"}\n{\"uuid\":\"owner\"}\n"
        try write(owner, original)
        XCTAssertThrowsError(try isolated.flush(sessionID: session))
        XCTAssertEqual(try String(contentsOf: original), owner)
        let second = try isolation(root, resume: session), secondCopy = project(second.home, cwd: root).appendingPathComponent(session + ".jsonl")
        try write("{\"uuid\":\"forged\"}\n", secondCopy)
        XCTAssertThrowsError(try second.flush(sessionID: session))
        XCTAssertEqual(try String(contentsOf: original), owner)
    }
    func testUnsafeTranscriptAndParentSymlinksPermissionsAndIdentifiersAreRejected() throws {
        let root = try directory(), original = project(root, cwd: root).appendingPathComponent(session + ".jsonl")
        XCTAssertThrowsError(try isolation(root, resume: "../escape"))
        try write("{}\n", original, mode: 0o666)
        XCTAssertThrowsError(try isolation(root, resume: session))
        try FileManager.default.removeItem(at: original)
        let outside = root.appendingPathComponent("outside.jsonl"); try write("{}\n", outside)
        try FileManager.default.createSymbolicLink(at: original, withDestinationURL: outside)
        XCTAssertThrowsError(try isolation(root, resume: session))
        try FileManager.default.removeItem(at: original.deletingLastPathComponent())
        let elsewhere = root.appendingPathComponent("elsewhere"); try write("{}\n", elsewhere.appendingPathComponent(session + ".jsonl"))
        try FileManager.default.createSymbolicLink(at: original.deletingLastPathComponent(), withDestinationURL: elsewhere)
        XCTAssertThrowsError(try isolation(root, resume: session))
        XCTAssertEqual(try String(contentsOf: elsewhere.appendingPathComponent(session + ".jsonl")), "{}\n")
    }
    func testResumeFromHistoricalWorkspaceKeyMirrorsBackToSelectedProject() throws {
        let root = try directory(), historic = root.appendingPathComponent(".claude/projects/-old-symlink")
        let original = historic.appendingPathComponent(session + ".jsonl")
        try write("{\"uuid\":\"old\"}\n", original)
        let isolated = try isolation(root, resume: session)
        try write("{\"uuid\":\"old\"}\n{\"uuid\":\"new\"}\n", project(isolated.home, cwd: root).appendingPathComponent(session + ".jsonl"))
        try isolated.flush(sessionID: session)
        XCTAssertTrue(try String(contentsOf: original).contains("new"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: project(root, cwd: root).appendingPathComponent(session + ".jsonl").path))
    }
    func testUnavailableOrCorruptResumeIsClassifiedForDurableContextRecovery() throws {
        for contents in [nil, "", "broken\n", "{\"uuid\":\"good\"}\nbroken\n"] as [String?] {
            let root = try directory(), original = project(root, cwd: root).appendingPathComponent(session + ".jsonl")
            if let contents { try write(contents, original) }
            XCTAssertThrowsError(try isolation(root, resume: session)) { error in
                XCTAssertEqual((error as? NativeProviderError)?.code, "provider_session_invalid", "Unexpected error: \(error)")
            }
            if let contents { XCTAssertEqual(try String(contentsOf: original), contents, "Resume validation must preserve the original transcript") }
        }
    }
}
