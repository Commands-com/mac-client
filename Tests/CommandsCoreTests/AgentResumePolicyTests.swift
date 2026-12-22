import XCTest
@testable import CommandsCore

final class AgentResumePolicyTests: XCTestCase {
    func testRequiresSavedIntentLocalProfileAndCurrentOwnership() {
        let locals = [local("owned"), local("shared"), local("missing"), local("unsaved")]
        let devices = [device("owned"), device("shared", role: "collaborator"), device("remote"), device("unsaved")]
        let result = candidates(saved: ["owned", "shared", "missing", "remote"], locals: locals, devices: devices)
        XCTAssertEqual(result.map(\.id), ["owned"])
    }

    func testIncludesBothNativeAndExistingProfilesWithoutChangingConfiguration() {
        var native = local("native", name: "Alpha")
        native.permissionProfileID = "full"
        var existing = local("existing", name: "Bravo")
        existing.usesExistingIdentity = true
        existing.sourceProfilePath = "/fixture/profile.json"
        let result = candidates(saved: ["native", "existing"], locals: [existing, native],
                                devices: [device("native"), device("existing")])
        XCTAssertEqual(result.map(\.id), ["native", "existing"])
        XCTAssertEqual(result[0].permissionProfileID, "full")
        XCTAssertTrue(result[1].usesExistingIdentity)
        XCTAssertEqual(result[1].sourceProfilePath, "/fixture/profile.json")
    }

    func testOnlineAgentRemainsSavedAndBecomesEligibleWhenOffline() {
        for status in ["online", "connected", "starting", "unknown"] {
            XCTAssertTrue(candidates(saved: ["agent"], locals: [local("agent")],
                                     devices: [device("agent", status: status)]).isEmpty)
        }
        XCTAssertEqual(candidates(saved: ["agent"], locals: [local("agent")],
                                  devices: [device("agent")]).map(\.id), ["agent"])
    }

    func testReconnectingManagedAgentAndPendingOperationsAreNotRestarted() {
        let ids: Set<String> = ["reconnecting", "starting", "stopping", "eligible"]
        let result = candidates(saved: ids, locals: ids.map { local($0) }, devices: ids.map { device($0) },
                                managed: ["reconnecting"], pending: ["starting", "stopping"])
        XCTAssertEqual(result.map(\.id), ["eligible"])
    }

    func testExplicitlyRemovedIntentCannotResumeAnOtherwiseEligibleAgent() {
        let agent = local("agent")
        let devices = [device("agent")]
        XCTAssertEqual(candidates(saved: [agent.id], locals: [agent], devices: devices).count, 1)
        XCTAssertTrue(candidates(saved: [], locals: [agent], devices: devices).isEmpty)
    }

    func testDeduplicatesProfilesAndSortsByNameThenID() {
        let locals = [local("z", name: "Bravo"), local("b", name: "Alpha"),
                      local("a", name: "Alpha"), local("b", name: "Duplicate")]
        let result = candidates(saved: ["a", "b", "z"], locals: locals,
                                devices: [device("z"), device("a"), device("b"), device("b")])
        XCTAssertEqual(result.map(\.id), ["a", "b", "z"])
        XCTAssertEqual(result[1].name, "Alpha")
    }

    func testConflictingGatewayRowsFailClosed() {
        for conflict in [device("agent", status: "online"), device("agent", role: "collaborator")] {
            XCTAssertTrue(candidates(saved: ["agent"], locals: [local("agent")],
                                     devices: [device("agent"), conflict]).isEmpty)
        }
    }

    private func local(_ id: String, name: String? = nil) -> LocalAgent {
        LocalAgent(id: id, name: name ?? id, provider: .codex)
    }

    private func device(_ id: String, status: String = "offline", role: String = "owner") -> SharedAgent {
        SharedAgent(id: id, name: id, status: status, role: role)
    }

    private func candidates(saved: Set<String>, locals: [LocalAgent], devices: [SharedAgent],
                            managed: Set<String> = [], pending: Set<String> = []) -> [LocalAgent] {
        AgentResumePolicy.candidates(savedIDs: saved, localAgents: locals, devices: devices,
                                     managedIDs: managed, pendingIDs: pending)
    }
}
