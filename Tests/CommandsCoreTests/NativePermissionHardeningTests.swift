import Foundation
import XCTest
@testable import CommandsCore

final class NativePermissionHardeningTests: XCTestCase {
    private func workspace() throws -> URL {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("commands-path-policy-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }; return root
    }

    func testUnicodeBoundariesTildeAndAbsoluteGlobCannotBypassRoots() throws {
        let root = try workspace(), blocked = root.appendingPathComponent("blocked")
        try FileManager.default.createDirectory(at: blocked, withIntermediateDirectories: true)
        let policy = try NativePermissionPolicy(definition: ["id": "custom", "basedOn": "read-only", "blockedPathRoots": [blocked.path],
            "mcp": ["allowServers": ["fixture"]]], workspace: root.path, provider: .claude)
        for path in ["/\u{0301}/../etc/hosts", "\u{FEFF}/etc/hosts", "~/\u{0301}/../.ssh", "~", "/usr/share/*",
                     blocked.path + "/\u{0301}/../secret", blocked.path + "/\u{0301}secret"] {
            for (tool, key) in [("Read", "file_path"), ("Grep", "path"), ("Glob", "pattern"), ("mcp__fixture__read", "target")] {
                XCTAssertNotNil(policy.toolViolation(name: tool, input: [key: path], cwd: root.path), "\(tool) \(path)")
            }
        }
        let permitted = root.path + "/\u{0301}report.txt"
        XCTAssertNil(policy.toolViolation(name: "Read", input: ["file_path": permitted], cwd: root.path))
        XCTAssertEqual(NativePermissionPolicy.normalizePath("\u{FEFF}" + permitted + "\u{FEFF}"), permitted)
    }

    func testMCPPathArraysAndUnlabelledAbsoluteOperandsAreChecked() throws {
        let root = try workspace()
        let policy = try NativePermissionPolicy(definition: ["id": "custom", "basedOn": "read-only", "mcp": ["allowServers": ["fixture"]]], workspace: root.path, provider: .claude)
        for input: [String: Any] in [["paths": ["/etc/hosts"]], ["files": ["../outside.txt"]], ["payload": ["target": "/etc/hosts"]], ["targets": ["/etc/hosts"]]] {
            XCTAssertNotNil(policy.toolViolation(name: "mcp__fixture__read", input: input, cwd: root.path))
        }
        XCTAssertNil(policy.toolViolation(name: "mcp__fixture__read", input: ["paths": ["./allowed.txt"]], cwd: root.path))
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent("outside"), withDestinationURL: root.deletingLastPathComponent())
        XCTAssertNotNil(policy.toolViolation(name: "mcp__fixture__read", input: ["target": "outside/secret"], cwd: root.path))
        XCTAssertNotNil(policy.toolViolation(name: "mcp__fixture__read", input: ["paths": ["nested": "outside"]], cwd: root.path))
    }

    func testPhysicalParentTraversalAndDanglingSymlinkWritesStayWithinRoots() throws {
        let root = try workspace(), allowed = root.appendingPathComponent("allowed"), outside = root.appendingPathComponent("outside")
        for folder in [allowed, outside.appendingPathComponent("child")] { try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true) }
        try FileManager.default.createSymbolicLink(at: allowed.appendingPathComponent("link"), withDestinationURL: outside.appendingPathComponent("child"))
        try FileManager.default.createSymbolicLink(at: allowed.appendingPathComponent("new.txt"), withDestinationURL: outside.appendingPathComponent("not-created.txt"))
        let policy = try NativePermissionPolicy.load(id: "dev-safe", workspace: allowed.path, provider: .claude)
        XCTAssertNotNil(policy.toolViolation(name: "Bash", input: ["command": "cat ./link/../secret.txt"], cwd: allowed.path))
        XCTAssertNotNil(policy.toolViolation(name: "Read", input: ["file_path": "./link/../secret.txt"], cwd: allowed.path))
        XCTAssertNotNil(policy.toolViolation(name: "Write", input: ["file_path": "./new.txt"], cwd: allowed.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: outside.appendingPathComponent("not-created.txt").path))
        XCTAssertNil(policy.toolViolation(name: "Write", input: ["file_path": "./ordinary-new.txt"], cwd: allowed.path))
    }

    func testInterpretersEnvironmentInjectionAndUnknownReadOnlyToolsFailClosed() throws {
        let root = try workspace(), safe = try NativePermissionPolicy.load(id: "read-only", workspace: root.path, provider: .claude)
        let balanced = try NativePermissionPolicy.load(id: "dev-safe", workspace: root.path, provider: .claude)
        let full = try NativePermissionPolicy.load(id: "full", workspace: root.path, provider: .claude)
        for command in [#"sh -c "cat /etc/hosts""#, #"/bin/bash -c "cat /etc/hosts""#, #"python3 -c "print('code')""#,
                        "GIT_EXTERNAL_DIFF=/tmp/fixture git log -p --ext-diff -1", "env git status", "source ./fixture.sh"] {
            XCTAssertNotNil(balanced.toolViolation(name: "Bash", input: ["command": command], cwd: root.path), command)
            XCTAssertNil(full.toolViolation(name: "Bash", input: ["command": command], cwd: root.path), command)
        }
        XCTAssertNil(balanced.toolViolation(name: "Bash", input: ["command": "git status"], cwd: root.path))
        XCTAssertNotNil(safe.toolViolation(name: "FutureMutatingTool", input: [:], cwd: root.path))
        let custom = try NativePermissionPolicy(definition: ["id": "custom", "basedOn": "read-only", "shell": ["allowPrefixes": [["git"]]]], workspace: root.path, provider: .claude)
        XCTAssertNotNil(custom.toolViolation(name: "Agent", input: [:], cwd: root.path))
        XCTAssertNotNil(custom.toolViolation(name: "mcp__unknown__read", input: [:], cwd: root.path))
        for command in ["ls *.txt", "echo $HOME", "echo $(pwd)"] {
            XCTAssertNotNil(balanced.toolViolation(name: "Bash", input: ["command": command], cwd: root.path))
        }
    }
}
