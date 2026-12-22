#if !SWIFT_PACKAGE
import Darwin
import XCTest
@testable import CommandsCore

// Xcode compiles the actual menu AppModel into this unhosted test target.
// The injected services never instantiate GatewayAuth, read real profiles,
// launch providers, or open a listener.
@MainActor
final class AppModelTests: XCTestCase {
    func testEndedSharesAreToldApartFromCurrentOnes() {
        let statuses = ["active", "pending", "suspended", "revoked", "expired", "Revoked", "EXPIRED"]
        XCTAssertEqual(statuses.map { ShareGrant(id: $0, email: "person@example.test", status: $0).hasEnded },
                       [false, false, false, true, true, true, true])
        // A share the gateway reports without a status counts as current.
        XCTAssertFalse(ShareGrant(id: "plain", email: "person@example.test").hasEnded)
    }

    func testNewAgentSetupOpensOnTheProviderChosenInTheStartMenu() async throws {
        let fixture = try makeFixture()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()

        model.showAgentSetup(provider: .gemini)
        let draft = try XCTUnwrap(model.agentSetupTarget)
        XCTAssertEqual(draft.provider, .gemini); XCTAssertNil(draft.agent); XCTAssertFalse(draft.importExisting)
        // Choosing another provider from the menu focuses the open draft instead of discarding it.
        model.showAgentSetup(provider: .codex)
        XCTAssertEqual(model.agentSetupTarget?.id, draft.id); XCTAssertEqual(model.agentSetupTarget?.provider, .gemini)
        XCTAssertNil(model.setupNavigationNotice)

        model.closeAgentSetup(id: draft.id)
        model.showAgentSetup()
        XCTAssertNil(try XCTUnwrap(model.agentSetupTarget).provider, "The plain New agent path keeps the form's own default.")
    }

    func testAgentSetupWindowKeepsItsDraftIdentityAcrossMenuAndAgentActions() async throws {
        let fixture = try makeFixture()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()

        model.showAgentSetup()
        let creating = try XCTUnwrap(model.agentSetupTarget)
        XCTAssertNil(creating.agent)
        XCTAssertFalse(creating.importExisting)
        model.selectAgent(try XCTUnwrap(model.agents.first))
        await model.refresh()
        model.showAgentSetup(importExisting: true)
        model.showAgentConfiguration(id: fixture.agent.id)
        XCTAssertNotNil(model.setupNavigationNotice)
        XCTAssertEqual(model.agentSetupTarget?.id, creating.id, "Reopening setup must retain the form identity that owns its typed draft.")

        model.closeAgentSetup(id: creating.id)
        XCTAssertNil(model.agentSetupTarget)
        model.showAgentSetup(importExisting: true)
        let importing = try XCTUnwrap(model.agentSetupTarget)
        XCTAssertNotEqual(importing.id, creating.id)
        XCTAssertTrue(importing.importExisting)
        model.closeAgentSetup(id: creating.id)
        XCTAssertEqual(model.agentSetupTarget?.id, importing.id, "A disappearing previous form must not clear the new window's setup.")

        model.closeAgentSetup(id: importing.id)
        model.showAgentConfiguration(id: fixture.agent.id)
        let configuring = try XCTUnwrap(model.agentSetupTarget)
        XCTAssertEqual(configuring.agent?.id, fixture.agent.id)
        XCTAssertFalse(configuring.importExisting)
        model.closeAgentSetup(id: configuring.id)
        XCTAssertNil(model.agentSetupTarget)
    }

    func testFailedAgentSetupKeepsWindowAndDraftAvailableForCorrection() async throws {
        let fixture = try makeFixture()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        model.showAgentSetup()
        let target = try XCTUnwrap(model.agentSetupTarget)

        await model.addLocalAgent(name: " ", provider: .codex, model: "", executable: "", workingDirectory: "")

        XCTAssertEqual(model.agentSetupTarget?.id, target.id)
        XCTAssertEqual(model.error, "Enter an agent name.")
        XCTAssertEqual(model.localAgents.count, 1)
    }

    func testInvalidNewOrImportedConfigurationNeverSavesOrStarts() async throws {
        let fixture = try makeFixture()
        let runtime = ModelTestRuntime()
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        model.showAgentSetup()
        let draft = try XCTUnwrap(model.agentSetupTarget)
        let original = try Data(contentsOf: fixture.configURL)
        let config = fixture.root.appendingPathComponent("mcp.json")
        try NativeFileIO.writeObject(["mcpServers": ["fixture": ["command": "fixture-only"]]], to: config)
        for provider in [LocalProvider.codex, .gemini] {
            let id = await model.addLocalAgent(name: "New", provider: provider, model: "", executable: "",
                workingDirectory: fixture.root.path, mcpConfigPath: config.path)
            XCTAssertNil(id)
            XCTAssertTrue(model.error?.contains("does not support profile MCP") == true)
        }
        let missing = await model.addLocalAgent(name: "New", provider: .claude, model: "", executable: "",
            workingDirectory: fixture.root.path, permissionProfileID: "fixture-" + UUID().uuidString)
        XCTAssertNil(missing)
        let profile = fixture.root.appendingPathComponent("profile.json")
        try NativeFileIO.writeObject(["provider": "codex_cli", "workspace": fixture.root.path, "mcpConfigPath": config.path], to: profile)
        let imported = await model.importLocalAgentProfile(path: profile.path)
        XCTAssertNil(imported)
        XCTAssertTrue(model.error?.contains("does not support profile MCP") == true)
        XCTAssertEqual(model.agentSetupTarget?.id, draft.id)
        XCTAssertEqual(try Data(contentsOf: fixture.configURL), original)
        XCTAssertEqual(model.localAgents, [fixture.agent])
        let starts = await runtime.starts
        XCTAssertTrue(starts.isEmpty)
        let events = try await fixture.audit.recent()
        XCTAssertFalse(events.contains { ["agent.added", "agent.imported"].contains($0.kind) })
        let corrected = await model.addLocalAgent(name: "New", provider: .codex, model: "", executable: "", workingDirectory: fixture.root.path)
        XCTAssertNotNil(corrected)
        XCTAssertEqual(model.localAgents.count, 2)
    }

    func testSignOutInvalidatesTheOpenSetupWindow() async throws {
        let fixture = try makeFixture()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        model.showAgentConfiguration(id: fixture.agent.id)
        XCTAssertNotNil(model.agentSetupTarget)

        await model.signOut()

        XCTAssertNil(model.agentSetupTarget, "A setup draft must not survive a change of gateway account.")
        model.showAgentSetup()
        XCTAssertNil(model.agentSetupTarget)
    }

    func testProfileNavigationRequiresDiscardAndCannotSwitchDuringSave() async throws {
        let fixture = try makeFixture()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        var first = fixture.agent
        first.sourceProfilePath = fixture.root.appendingPathComponent("first/profile.json").path
        var second = first; second.id = "dev_second"; second.name = "Second"
        model.localAgents = [first, second]
        model.showSourceProfile(id: first.id)
        let firstTarget = try XCTUnwrap(model.profileTarget)
        model.reportProfileEditingState(targetID: firstTarget.id, hasChanges: true, isSaving: false)
        model.showSourceProfile(id: second.id)
        XCTAssertEqual(model.profileTarget?.agent.id, first.id)
        XCTAssertEqual(model.pendingProfileTarget?.agent.id, second.id)
        model.cancelProfileNavigation()
        XCTAssertEqual(model.profileTarget?.agent.id, first.id)
        XCTAssertNil(model.pendingProfileTarget)

        model.reportProfileEditingState(targetID: firstTarget.id, hasChanges: true, isSaving: true)
        model.showSourceProfile(id: second.id)
        XCTAssertTrue(model.profileNavigationNotice?.contains("Wait for the profile save") == true)
        XCTAssertEqual(model.profileTarget?.agent.id, first.id)
        XCTAssertNil(model.pendingProfileTarget)
        model.reportProfileEditingState(targetID: firstTarget.id, hasChanges: true, isSaving: false)
        model.showSourceProfile(id: second.id)
        model.discardProfileChangesAndNavigate()
        XCTAssertEqual(model.profileTarget?.agent.id, second.id)
        let secondTarget = try XCTUnwrap(model.profileTarget)
        model.reportProfileEditingState(targetID: secondTarget.id, hasChanges: true, isSaving: false)
        model.reportProfileEditingState(targetID: firstTarget.id, hasChanges: false, isSaving: false)
        model.showSourceProfile(id: first.id)
        XCTAssertEqual(model.profileTarget?.agent.id, second.id, "A disappearing old view cannot clear the current draft guard.")
        XCTAssertEqual(model.pendingProfileTarget?.agent.id, first.id)
    }

    func testChatReusesLogicalConversationUntilNewChat() async throws {
        let fixture = try makeFixture(local: false, status: "online")
        await fixture.gateway.setRole("member")
        await fixture.gateway.enableChat()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        model.selectAgent(try XCTUnwrap(model.agents.first))
        model.draft = "First"; await model.send()
        model.draft = "Follow-up"; await model.send()
        model.newChat()
        model.draft = "Separate conversation"; await model.send()
        let contexts = await fixture.gateway.chatContexts
        guard contexts.count == 3 else { return XCTFail("Expected three chat requests; got \(contexts.count)") }
        XCTAssertEqual(contexts[0], contexts[1])
        XCTAssertNotEqual(contexts[0], contexts[2])
        guard case .conversation = contexts[0] else { return XCTFail("The UI must use logical conversations") }
    }

    func testOfflineDraftSurvivesUntilReconnectAndFinalAnswerSupersedesProgress() async throws {
        let fixture = try makeFixture(local: false)
        await fixture.gateway.setRole("member")
        await fixture.gateway.enableChat()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        model.selectAgent(try XCTUnwrap(model.agents.first))
        model.draft = "Queued draft"
        await model.send()
        XCTAssertTrue(model.messages.isEmpty)
        XCTAssertEqual(model.draft, "Queued draft")
        await fixture.gateway.setStatus("online")
        await model.refresh()
        XCTAssertEqual(model.draft, "Queued draft")
        await model.send()
        XCTAssertEqual(model.messages.map(\.content), ["Queued draft", "Fixture answer"])
        XCTAssertTrue(model.draft.isEmpty)
        let events = try await fixture.audit.recent()
        XCTAssertEqual(events.filter { $0.kind == "request.started" }.count, 1)
        XCTAssertTrue(events.contains { $0.kind == "response.replaced" })
        XCTAssertFalse(model.auditEvents.contains { ["response.received", "response.replaced"].contains($0.kind) })
    }

    func testSharingOutcomesAndConfigurationAreVisibleInGatewayAudit() async throws {
        let fixture = try makeFixture()
        await fixture.gateway.enableSharing()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        await model.waitForPendingRestoration()
        let agent = try XCTUnwrap(model.agents.first)
        model.selectAgent(agent)
        await model.createInvite(agent: agent, email: "fixture@example.test")
        await model.revokeGrant(id: "fixture-grant")
        await fixture.gateway.setInviteFailure()
        await model.createInvite(agent: agent, email: "fixture@example.test")
        var updated = fixture.agent; updated.name = "Changed fixture"
        await model.updateLocalAgent(updated)
        let snapshot = try await AgentAuditReader().read(sources: [
            .init(id: "app", title: "App", url: fixture.audit.fileURL, format: .application,
                  gatewayURL: fixture.gateway.baseURL)
        ], agentID: fixture.agent.id)
        let kinds = Set(snapshot.records.map(\.kind))
        XCTAssertTrue(kinds.isSuperset(of: ["share.invite.completed", "share.revoke.completed", "share.invite.failed", "agent.configured"]))
        XCTAssertFalse(snapshot.warnings.contains { $0.contains("excluded") })
    }

    func testInvalidLocalConfigurationPreservesRunningAgentAndSavedSettings() async throws {
        let fixture = try makeFixture(status: "online")
        try fixture.resume.setResumes(true, agentID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id], connectedIDs: [fixture.agent.id]))
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        let before = try Data(contentsOf: fixture.configURL)
        let badMCP = fixture.root.appendingPathComponent("invalid-mcp.json")
        try Data(#"{"mcpServers":{"fixture":{"type":"stdio","args":[]}}}"#.utf8).write(to: badMCP)
        var missingWorkspace = fixture.agent
        missingWorkspace.workingDirectory = fixture.root.appendingPathComponent("missing-workspace").path
        var missingPolicy = fixture.agent
        missingPolicy.permissionProfileID = "missing-" + UUID().uuidString.lowercased()
        var invalidMCP = fixture.agent
        invalidMCP.mcpConfigPath = badMCP.path

        for invalid in [missingWorkspace, missingPolicy, invalidMCP] {
            await model.updateLocalAgent(invalid)
            XCTAssertNotNil(model.error)
            XCTAssertEqual(try Data(contentsOf: fixture.configURL), before)
            XCTAssertEqual(model.localAgents.first?.workingDirectory, fixture.agent.workingDirectory)
            XCTAssertTrue(model.isAgentRunning(id: fixture.agent.id))
            XCTAssertNil(model.localOperations[fixture.agent.id])
        }
        let stops = await runtime.stops, starts = await runtime.starts
        XCTAssertTrue(stops.isEmpty); XCTAssertTrue(starts.isEmpty)
        XCTAssertEqual(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL), [fixture.agent.id])
        let events = try await fixture.audit.recent()
        XCTAssertFalse(events.contains { ["agent.configured", "agent.configuration_update_requested"].contains($0.kind) })
    }

    func testLocalConfigurationCannotCancelAnAlreadyStartingAgent() async throws {
        let fixture = try makeFixture()
        let gate = ModelTestGate(), runtime = ModelTestRuntime(startGate: gate)
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        model.showAgentConfiguration(id: fixture.agent.id)
        let target = try XCTUnwrap(model.agentSetupTarget)
        let before = try Data(contentsOf: fixture.configURL)
        let starting = Task { await model.startAgent(id: fixture.agent.id) }
        try await waitUntil { await gate.entered }
        var edited = fixture.agent; edited.name = "Overlapping edit"

        await model.updateLocalAgent(edited, restartIfRunning: true)

        XCTAssertEqual(model.localOperations[fixture.agent.id], .starting)
        XCTAssertEqual(model.agentSetupTarget?.id, target.id)
        XCTAssertTrue(model.error?.contains("current operation") == true)
        XCTAssertEqual(try Data(contentsOf: fixture.configURL), before)
        let stops = await runtime.stops
        XCTAssertTrue(stops.isEmpty)
        await gate.release(); await starting.value
        XCTAssertTrue(model.isAgentRunning(id: fixture.agent.id))
        XCTAssertEqual(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL), [fixture.agent.id])
    }

    func testLocalConfigurationCannotOverlapAnExplicitStop() async throws {
        let fixture = try makeFixture(status: "online")
        try fixture.resume.setResumes(true, agentID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        let gate = ModelTestGate()
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id], connectedIDs: [fixture.agent.id]), stopGate: gate)
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        model.showAgentConfiguration(id: fixture.agent.id)
        let before = try Data(contentsOf: fixture.configURL)
        let stopping = Task { await model.stopLocalAgent(id: fixture.agent.id) }
        try await waitUntil { await gate.entered }
        var edited = fixture.agent; edited.name = "Overlapping edit"

        await model.updateLocalAgent(edited, restartIfRunning: true)

        XCTAssertEqual(model.localOperations[fixture.agent.id], .stopping)
        XCTAssertTrue(model.error?.contains("current operation") == true)
        XCTAssertEqual(try Data(contentsOf: fixture.configURL), before)
        await gate.release(); await stopping.value
        let stops = await runtime.stops, starts = await runtime.starts
        XCTAssertEqual(stops, [fixture.agent.id]); XCTAssertTrue(starts.isEmpty)
        XCTAssertFalse(model.isAgentRunning(id: fixture.agent.id))
        XCTAssertTrue(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL).isEmpty)
    }

    func testLocalConfigurationOwnsLifecycleThroughRestartAndPreservesResumeIntent() async throws {
        let fixture = try makeFixture(status: "online")
        try fixture.resume.setResumes(true, agentID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        let gate = ModelTestGate()
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]), startGate: gate)
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        var edited = fixture.agent; edited.model = "edited-model"; edited.permissionProfileID = "dev-safe"
        let updating = Task { await model.updateLocalAgent(edited, restartIfRunning: true) }
        try await waitUntil { await gate.entered }

        XCTAssertEqual(model.localOperations[fixture.agent.id], .configuring)
        XCTAssertTrue(model.isBusy)
        await model.startAgent(id: fixture.agent.id)
        await model.stopLocalAgent(id: fixture.agent.id)
        await model.refresh(); await model.waitForPendingRestoration()
        let pendingStarts = await runtime.starts, pendingStops = await runtime.stops
        XCTAssertEqual(pendingStarts, [fixture.agent.id]); XCTAssertEqual(pendingStops, [fixture.agent.id])
        await gate.release(); _ = await updating.value

        XCTAssertTrue(model.isAgentRunning(id: fixture.agent.id))
        XCTAssertNil(model.localOperations[fixture.agent.id]); XCTAssertFalse(model.isBusy); XCTAssertNil(model.error)
        let saved = try JSONDecoder().decode([LocalAgent].self, from: Data(contentsOf: fixture.configURL))
        XCTAssertEqual(saved.first?.model, edited.model)
        XCTAssertEqual(saved.first?.permissionProfileID, edited.permissionProfileID)
        let started = await runtime.startedAgents
        XCTAssertEqual(started.first?.model, edited.model)
        XCTAssertEqual(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL), [fixture.agent.id])
        let events = try await fixture.audit.recent()
        XCTAssertTrue(events.contains { $0.kind == "agent.configured" && $0.metadata["gateway"] == fixture.gateway.baseURL.absoluteString })
    }

    func testLocalConfigurationAuditFailureDoesNotStopOrSaveAndStoppedSaveDoesNotStart() async throws {
        let fixture = try makeFixture(status: "online")
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]))
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        let before = try Data(contentsOf: fixture.configURL)
        var edited = fixture.agent; edited.name = "New name"
        try Data("{broken}\n".utf8).write(to: fixture.audit.fileURL)
        await model.updateLocalAgent(edited, restartIfRunning: true)
        XCTAssertEqual(try Data(contentsOf: fixture.configURL), before)
        XCTAssertTrue(model.isAgentRunning(id: fixture.agent.id))
        let stops = await runtime.stops
        XCTAssertTrue(stops.isEmpty)

        let stoppedFixture = try makeFixture()
        let stoppedRuntime = ModelTestRuntime()
        let stopped = stoppedFixture.makeModel(runtime: stoppedRuntime)
        await stopped.start()
        var stoppedEdit = stoppedFixture.agent; stoppedEdit.name = "Saved while stopped"
        await stopped.updateLocalAgent(stoppedEdit)
        XCTAssertNil(stopped.error)
        XCTAssertEqual(stopped.localAgents.first?.name, stoppedEdit.name)
        let stoppedStarts = await stoppedRuntime.starts, stoppedStops = await stoppedRuntime.stops
        XCTAssertTrue(stoppedStarts.isEmpty); XCTAssertTrue(stoppedStops.isEmpty)
    }

    func testFailedLocalConfigurationRestartReportsSavedSettingsAndDoesNotRestoreInBackground() async throws {
        let fixture = try makeFixture(status: "online")
        try fixture.resume.setResumes(true, agentID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]), startFailure: "Fixture restart unavailable")
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        var edited = fixture.agent; edited.model = "saved-model"
        await model.updateLocalAgent(edited, restartIfRunning: true)
        XCTAssertTrue(model.error?.hasPrefix("Agent configuration saved.") == true)
        XCTAssertTrue(model.error?.contains("Use Start agent") == true)
        XCTAssertFalse(model.isAgentRunning(id: fixture.agent.id))
        let saved = try JSONDecoder().decode([LocalAgent].self, from: Data(contentsOf: fixture.configURL))
        XCTAssertEqual(saved.first?.model, edited.model)
        XCTAssertEqual(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL), [fixture.agent.id])
        await fixture.gateway.setStatus("offline")
        await model.refresh(); await model.waitForPendingRestoration()
        let starts = await runtime.starts
        XCTAssertEqual(starts, [fixture.agent.id])
        let events = try await fixture.audit.recent()
        XCTAssertTrue(events.contains { $0.kind == "agent.configured" })
        XCTAssertFalse(events.contains { $0.kind == "agent.configuration_update_failed" }, "A failed restart must not relabel the saved configuration as failed.")
    }

    func testAcknowledgedInviteKeepsCompletedAuditWhenGrantsRefreshFails() async throws {
        let fixture = try makeFixture()
        await fixture.gateway.enableSharing()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        let agent = try XCTUnwrap(model.agents.first)
        model.selectAgent(agent)
        await fixture.gateway.failNextGrants(deviceID: agent.id)

        await model.createInvite(agent: agent, email: "new-person@example.test")

        let remoteGrants = await fixture.gateway.currentGrants(deviceID: agent.id)
        XCTAssertEqual(remoteGrants.map(\.email), ["new-person@example.test"])
        XCTAssertNotNil(model.inviteURL)
        XCTAssertTrue(model.error?.hasPrefix("Invite created, but the access list could not be refreshed") == true)
        XCTAssertTrue(model.error?.contains("503") == true)
        let events = try await fixture.audit.recent().filter { $0.kind.hasPrefix("share.invite.") }
        XCTAssertEqual(events.map(\.kind), ["share.invite.completed", "share.invite.started"])
        XCTAssertEqual(Set(events.compactMap(\.requestID)).count, 1)
        XCTAssertTrue(events.allSatisfy { $0.agentID == agent.id && $0.metadata["gateway"] == fixture.gateway.baseURL.absoluteString })
    }

    func testAcknowledgedRevokeKeepsCompletedAuditWhenGrantsRefreshFails() async throws {
        let fixture = try makeFixture()
        await fixture.gateway.enableSharing()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        let agent = try XCTUnwrap(model.agents.first)
        model.selectAgent(agent)
        await fixture.gateway.setGrants([ShareGrant(id: "revoked", email: "person@example.test")], deviceID: agent.id)
        await model.loadGrants(agent: agent)
        await fixture.gateway.failNextGrants(deviceID: agent.id)

        await model.revokeGrant(id: "revoked")

        let remoteGrants = await fixture.gateway.currentGrants(deviceID: agent.id)
        XCTAssertTrue(remoteGrants.isEmpty)
        XCTAssertTrue(model.grants.isEmpty, "The acknowledged revocation must remove its active Revoke control even when refreshing fails.")
        XCTAssertTrue(model.error?.hasPrefix("Access revoked, but the access list could not be refreshed") == true)
        XCTAssertTrue(model.error?.contains("503") == true)
        let events = try await fixture.audit.recent().filter { $0.kind.hasPrefix("share.revoke.") }
        XCTAssertEqual(events.map(\.kind), ["share.revoke.completed", "share.revoke.started"])
        XCTAssertEqual(Set(events.compactMap(\.requestID)).count, 1)
    }

    func testRejectedSharingMutationsRemainFailedAndSkipDisplayRefresh() async throws {
        let fixture = try makeFixture()
        await fixture.gateway.enableSharing()
        await fixture.gateway.setInviteFailure()
        await fixture.gateway.setRevokeFailure()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        let agent = try XCTUnwrap(model.agents.first)
        model.selectAgent(agent)

        await model.createInvite(agent: agent, email: "person@example.test")
        XCTAssertNotNil(model.error)
        XCTAssertNil(model.inviteURL)
        await model.revokeGrant(id: "rejected")

        XCTAssertNotNil(model.error)
        let calls = await fixture.gateway.grantsCalls
        XCTAssertEqual(calls, 0)
        let events = try await fixture.audit.recent().filter { $0.kind.hasPrefix("share.") }
        XCTAssertEqual(events.map(\.kind), ["share.revoke.failed", "share.revoke.started", "share.invite.failed", "share.invite.started"])
    }

    func testBrokenSharingAdmissionAuditPreventsRemoteMutations() async throws {
        let fixture = try makeFixture()
        await fixture.gateway.enableSharing()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        let agent = try XCTUnwrap(model.agents.first)
        model.selectAgent(agent)
        try Data("{broken}\n".utf8).write(to: fixture.audit.fileURL)

        await model.createInvite(agent: agent, email: "person@example.test")
        await model.revokeGrant(id: "must-not-revoke")

        let invites = await fixture.gateway.inviteCalls, revocations = await fixture.gateway.revokeCalls
        let refreshes = await fixture.gateway.grantsCalls
        XCTAssertEqual(invites, 0)
        XCTAssertEqual(revocations, 0)
        XCTAssertEqual(refreshes, 0)
        XCTAssertTrue(model.error?.contains("integrity") == true)
    }

    func testFailedCompletionAuditDoesNotRelabelAcknowledgedInviteOrRefreshAccess() async throws {
        let fixture = try makeFixture()
        await fixture.gateway.enableSharing()
        let flush = ModelTestAuditFlush(failOnCall: 2)
        let audit = AuditStore(fileURL: fixture.audit.fileURL, syncJournal: { flush.sync($0) })
        let model = fixture.makeModel(runtime: ModelTestRuntime(), audit: audit)
        await model.start()
        let agent = try XCTUnwrap(model.agents.first)
        model.selectAgent(agent)

        await model.createInvite(agent: agent, email: "person@example.test")

        let remoteGrants = await fixture.gateway.currentGrants(deviceID: agent.id)
        XCTAssertEqual(remoteGrants.map(\.email), ["person@example.test"])
        let refreshes = await fixture.gateway.grantsCalls
        XCTAssertEqual(refreshes, 0, "Post-success display work requires a durable completion audit.")
        XCTAssertNil(model.inviteURL)
        XCTAssertTrue(model.error?.contains("access change succeeded") == true)
        XCTAssertTrue(model.error?.contains("completion audit could not be saved") == true)
        XCTAssertTrue(model.error?.contains("flush") == true)
        let events = try await audit.recent()
        XCTAssertFalse(events.contains { $0.kind == "share.invite.failed" }, "A journal flush failure does not mean the server rejected the invite.")
    }

    func testRevocationRefreshCannotReplaceNewlySelectedAgentsGrants() async throws {
        let fixture = try makeFixture()
        await fixture.gateway.enableSharing()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        let first = try XCTUnwrap(model.agents.first)
        let second = SharedAgent(id: "dev_second", name: "Second agent", role: "owner")
        model.agents.append(second)
        await fixture.gateway.setGrants([ShareGrant(id: "first-grant", email: "first@example.test")], deviceID: first.id)
        await fixture.gateway.setGrants([ShareGrant(id: "second-grant", email: "second@example.test")], deviceID: second.id)
        let gate = ModelTestGate()
        await fixture.gateway.setGrantsGate(gate, deviceID: first.id)
        model.selectAgent(first)

        let revoking = Task { await model.revokeGrant(id: "revoked-first-grant") }
        try await waitUntil { await gate.entered }
        model.selectAgent(second)
        await model.loadGrants(agent: second)
        XCTAssertEqual(model.grants.map(\.id), ["second-grant"])
        await gate.release()
        await revoking.value

        XCTAssertEqual(model.selectedAgentID, second.id)
        XCTAssertEqual(model.grants.map(\.id), ["second-grant"], "A late reply for the previous agent must not expose its Revoke controls in this agent's screen.")
        let events = try await fixture.audit.recent().filter { $0.kind.hasPrefix("share.revoke.") }
        XCTAssertEqual(events.count, 2)
        XCTAssertTrue(events.allSatisfy { $0.agentID == first.id })
    }

    func testPreRevocationRefreshCannotRestoreRevokedGrantAndRefreshDuringMutationWaits() async throws {
        let fixture = try makeFixture()
        await fixture.gateway.enableSharing()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        let agent = try XCTUnwrap(model.agents.first)
        model.selectAgent(agent)
        await fixture.gateway.setGrants([ShareGrant(id: "revoked-grant", email: "person@example.test")], deviceID: agent.id)
        await model.loadGrants(agent: agent)
        let refreshGate = ModelTestGate(), revokeGate = ModelTestGate()
        await fixture.gateway.setGrantsGate(refreshGate, deviceID: agent.id)
        await fixture.gateway.setRevokeGate(revokeGate)

        let oldRefresh = Task { await model.loadGrants(agent: agent) }
        try await waitUntil { await refreshGate.entered }
        let revoking = Task { await model.revokeGrant(id: "revoked-grant") }
        try await waitUntil { await revokeGate.entered }
        let callsBefore = await fixture.gateway.grantsCalls
        await model.loadGrants(agent: agent)
        let callsDuring = await fixture.gateway.grantsCalls
        XCTAssertEqual(callsDuring, callsBefore, "A read while revocation is pending could capture the soon-to-be-revoked grant.")
        await revokeGate.release()
        await revoking.value
        XCTAssertTrue(model.grants.isEmpty)
        await refreshGate.release()
        await oldRefresh.value

        XCTAssertTrue(model.grants.isEmpty, "A pre-revocation response must not resurrect the revoked grant in the UI.")
    }

    func testPreInviteRefreshCannotHideNewGrant() async throws {
        let fixture = try makeFixture()
        await fixture.gateway.enableSharing()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        let agent = try XCTUnwrap(model.agents.first)
        model.selectAgent(agent)
        let gate = ModelTestGate()
        await fixture.gateway.setGrantsGate(gate, deviceID: agent.id)
        let oldRefresh = Task { await model.loadGrants(agent: agent) }
        try await waitUntil { await gate.entered }

        await model.createInvite(agent: agent, email: "new-person@example.test")
        XCTAssertEqual(model.grants.map(\.email), ["new-person@example.test"])
        await gate.release()
        await oldRefresh.value

        XCTAssertEqual(model.grants.map(\.email), ["new-person@example.test"])
    }

    func testLatestAccessRefreshWinsOverOlderResponsesAndErrors() async throws {
        for oldRequestFails in [false, true] {
            let fixture = try makeFixture()
            await fixture.gateway.enableSharing()
            let model = fixture.makeModel(runtime: ModelTestRuntime())
            await model.start()
            let agent = try XCTUnwrap(model.agents.first)
            model.selectAgent(agent)
            let gate = ModelTestGate()
            await fixture.gateway.setGrants([ShareGrant(id: "old", email: "old@example.test")], deviceID: agent.id)
            await fixture.gateway.setGrantsGate(gate, deviceID: agent.id)
            if oldRequestFails { await fixture.gateway.failNextGrants(deviceID: agent.id) }
            let oldRefresh = Task { await model.loadGrants(agent: agent) }
            try await waitUntil { await gate.entered }
            await fixture.gateway.setGrants([ShareGrant(id: "new", email: "new@example.test")], deviceID: agent.id)

            await model.loadGrants(agent: agent)
            XCTAssertEqual(model.grants.map(\.id), ["new"])
            await gate.release()
            await oldRefresh.value

            XCTAssertEqual(model.grants.map(\.id), ["new"])
            XCTAssertNil(model.error, "An obsolete access read must not replace newer state with its error.")
        }
    }

    func testReturningToAgentDoesNotReviveReadFromPreviousSelection() async throws {
        let fixture = try makeFixture()
        await fixture.gateway.enableSharing()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        let first = try XCTUnwrap(model.agents.first)
        let second = SharedAgent(id: "dev_second", name: "Second", role: "owner")
        model.agents.append(second)
        model.selectAgent(first)
        await fixture.gateway.setGrants([ShareGrant(id: "old", email: "old@example.test")], deviceID: first.id)
        let gate = ModelTestGate()
        await fixture.gateway.setGrantsGate(gate, deviceID: first.id)
        let oldRefresh = Task { await model.loadGrants(agent: first) }
        try await waitUntil { await gate.entered }

        model.selectAgent(second)
        model.selectAgent(first)
        await gate.release()
        await oldRefresh.value

        XCTAssertTrue(model.grants.isEmpty, "Returning to the same agent needs a fresh access read.")
    }

    func testSignedOutAccessResponseCannotPopulateNewAccountSelection() async throws {
        let fixture = try makeFixture()
        await fixture.gateway.enableSharing()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        let agent = try XCTUnwrap(model.agents.first)
        model.selectAgent(agent)
        await fixture.gateway.setGrants([ShareGrant(id: "previous-account", email: "old@example.test")], deviceID: agent.id)
        let gate = ModelTestGate()
        await fixture.gateway.setGrantsGate(gate, deviceID: agent.id)
        let oldRefresh = Task { await model.loadGrants(agent: agent) }
        try await waitUntil { await gate.entered }

        await model.signOut()
        model.selectAgent(agent)
        await gate.release()
        await oldRefresh.value

        XCTAssertTrue(model.grants.isEmpty)
    }

    func testLocalActivityRefreshDoesNotNeedAnAvailableGateway() async throws {
        let fixture = try makeFixture()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        await model.waitForPendingRestoration()
        await fixture.gateway.setDevicesFailure()
        let callsBefore = await fixture.gateway.deviceCalls
        try await fixture.audit.append(AuditEvent(id: "offline-event", kind: "fixture.offline", source: .system, detail: "Local event while gateway is unavailable"))

        await model.refreshAudit()

        XCTAssertTrue(model.auditEvents.contains { $0.id == "offline-event" })
        let callsAfter = await fixture.gateway.deviceCalls
        XCTAssertEqual(callsAfter, callsBefore, "The activity refresh must read only the local audit journal.")
    }

    func testReconnectingRuntimeRemainsRunningAndCannotBeStartedAgain() async throws {
        let fixture = try makeFixture()
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]))
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        await model.waitForPendingRestoration()

        XCTAssertEqual(model.localHosting[fixture.agent.id], true)
        XCTAssertTrue(model.isAgentRunning(id: fixture.agent.id))
        XCTAssertTrue(model.isAgentReconnecting(id: fixture.agent.id))
        XCTAssertFalse(model.isHostedElsewhere(id: fixture.agent.id))
        XCTAssertFalse(model.isAgentOnline(id: fixture.agent.id))
        XCTAssertEqual(model.agentStatusTitle(id: fixture.agent.id), "Reconnecting…")
        await model.startAgent(id: fixture.agent.id)
        let starts = await runtime.starts
        XCTAssertTrue(starts.isEmpty, "Start must preserve the existing reconnecting runtime and its work.")
    }

    func testStoppingRemotelyHostedOwnedAgentPreservesResumeIntent() async throws {
        let fixture = try makeFixture(local: false, status: "online")
        try fixture.resume.setResumes(true, agentID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        let runtime = ModelTestRuntime()
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        await model.waitForPendingRestoration()

        XCTAssertTrue(model.isHostedElsewhere(id: fixture.agent.id))
        await model.stopLocalAgent(id: fixture.agent.id)
        XCTAssertTrue(model.error?.contains("another host") == true)
        XCTAssertEqual(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL), [fixture.agent.id])
        let stops = await runtime.stops
        XCTAssertTrue(stops.isEmpty)
    }

    func testDamagedAuditDoesNotHideAccountOrConfigurationAndBlocksRestoration() async throws {
        let fixture = try makeFixture()
        try Data("{broken}\n".utf8).write(to: fixture.audit.fileURL)
        try fixture.resume.setResumes(true, agentID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        let runtime = ModelTestRuntime()
        let model = fixture.makeModel(runtime: runtime)

        await model.start()
        await model.waitForPendingRestoration()
        XCTAssertTrue(model.signedIn)
        XCTAssertEqual(model.localAgents.map(\.id), [fixture.agent.id])
        XCTAssertEqual(model.agents.map(\.id), [fixture.agent.id])
        XCTAssertTrue(model.error?.contains("integrity") == true)
        XCTAssertFalse(model.bridgeRunning)
        let starts = await runtime.starts
        XCTAssertTrue(starts.isEmpty)
        XCTAssertEqual(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL), [fixture.agent.id])
    }

    func testConcurrentRefreshKeepsStartingLabelWhenPresenceBecomesOnline() async throws {
        let fixture = try makeFixture()
        let gate = ModelTestGate()
        let runtime = ModelTestRuntime(startGate: gate)
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        await model.waitForPendingRestoration()

        let starting = Task { await model.startLocalAgent(id: fixture.agent.id) }
        try await waitUntil { await gate.entered }
        await fixture.gateway.setStatus("online")
        await runtime.setState(.init(managedIDs: [fixture.agent.id], connectedIDs: [fixture.agent.id]))
        await model.refresh()
        XCTAssertTrue(model.isAgentOnline(id: fixture.agent.id))
        XCTAssertEqual(model.localOperations[fixture.agent.id], .starting)
        XCTAssertEqual(model.agentStatusTitle(id: fixture.agent.id), "Starting…")

        await gate.release()
        await starting.value
        await model.waitForPendingRestoration()
        XCTAssertNil(model.localOperations[fixture.agent.id])
        XCTAssertEqual(model.agentStatusTitle(id: fixture.agent.id), "Online")
        let starts = await runtime.starts
        XCTAssertEqual(starts, [fixture.agent.id])
    }

    func testRestorationIsSilentButManualStartMayAuthorizeCredentials() async throws {
        let fixture = try makeFixture()
        try fixture.resume.setResumes(true, agentID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        let runtime = ModelTestRuntime(), model = fixture.makeModel(runtime: runtime)
        await model.start(); await model.waitForPendingRestoration()
        let automaticPolicies = await runtime.credentialInteractionPolicies
        XCTAssertEqual(automaticPolicies, [false])
        await model.stopLocalAgent(id: fixture.agent.id)
        await model.startAgent(id: fixture.agent.id)
        let policies = await runtime.credentialInteractionPolicies
        XCTAssertEqual(policies, [false, true])
    }

    func testStartQuitRestoreAndExplicitStopPersistTheUsersIntent() async throws {
        let fixture = try makeFixture()
        let originalRuntime = ModelTestRuntime()
        let original = fixture.makeModel(runtime: originalRuntime)
        await original.start()
        await original.waitForPendingRestoration()
        await original.startLocalAgent(id: fixture.agent.id)
        await original.waitForPendingRestoration()
        XCTAssertEqual(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL), [fixture.agent.id])

        await original.shutdown()
        XCTAssertEqual(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL), [fixture.agent.id])
        let restoredRuntime = ModelTestRuntime()
        let restored = fixture.makeModel(runtime: restoredRuntime)
        await restored.start()
        await restored.waitForPendingRestoration()
        let restoredStarts = await restoredRuntime.starts
        XCTAssertEqual(restoredStarts, [fixture.agent.id])
        XCTAssertTrue(restored.isAgentRunning(id: fixture.agent.id))
        let events = try await fixture.audit.recent()
        XCTAssertEqual(events.filter { $0.kind == "agent.restoring" && $0.agentID == fixture.agent.id }.count, 1)

        await restored.stopLocalAgent(id: fixture.agent.id)
        await restored.waitForPendingRestoration()
        await restored.refresh()
        await restored.waitForPendingRestoration()
        XCTAssertTrue(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL).isEmpty)
        XCTAssertFalse(restored.isAgentRunning(id: fixture.agent.id))
        let startsAfterStop = await restoredRuntime.starts
        XCTAssertEqual(startsAfterStop, [fixture.agent.id])
        let stops = await restoredRuntime.stops
        XCTAssertEqual(stops, [fixture.agent.id])
    }

    func testFailedResumeSaveStillStopsAndSuppressesRestorationForThisLaunch() async throws {
        let fixture = try makeFixture()
        try fixture.resume.setResumes(true, agentID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        let failing = AgentResumeStore(fileURL: fixture.resume.fileURL) { _, _ in throw CocoaError(.fileWriteOutOfSpace) }
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id], connectedIDs: [fixture.agent.id]))
        let model = fixture.makeModel(runtime: runtime, resume: failing)
        await model.start()
        await model.waitForPendingRestoration()

        await model.stopLocalAgent(id: fixture.agent.id)
        await model.waitForPendingRestoration()
        XCTAssertFalse(model.isAgentRunning(id: fixture.agent.id))
        XCTAssertTrue(model.error?.contains("Agent stopped, but its restart setting could not be saved") == true)
        XCTAssertEqual(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL), [fixture.agent.id])
        await model.refresh()
        await model.waitForPendingRestoration()
        let stops = await runtime.stops, starts = await runtime.starts
        XCTAssertEqual(stops, [fixture.agent.id])
        XCTAssertTrue(starts.isEmpty, "An unsuccessful settings write must not undo an explicit Stop during this launch.")
    }

    func testRepeatedRestoreSkipIsAuditedOnlyOncePerReason() async throws {
        let fixture = try makeFixture(local: false, status: "online")
        try fixture.resume.setResumes(true, agentID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        await model.waitForPendingRestoration()
        await model.refresh()
        await model.waitForPendingRestoration()
        let first = try await fixture.audit.recent().filter { $0.kind == "agent.restore_skipped" }
        XCTAssertEqual(first.count, 1)
        XCTAssertEqual(first.first?.detail, "Agent is online or its status is uncertain")

        await fixture.gateway.setStatus("offline")
        await model.refresh()
        await model.waitForPendingRestoration()
        await model.refresh()
        await model.waitForPendingRestoration()
        let changed = try await fixture.audit.recent().filter { $0.kind == "agent.restore_skipped" }
        XCTAssertEqual(changed.count, 2)
        XCTAssertEqual(changed.first?.detail, "Local profile is unavailable")
    }

    func testSignOutBlocksGatewaySwitchUntilAccountTeardownFinishes() async throws {
        let fixture = try makeFixture(local: false)
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        await model.waitForPendingRestoration()
        let gate = ModelTestGate()
        await fixture.gateway.setSignOutGate(gate)

        let signingOut = Task { await model.signOut() }
        try await waitUntil { await gate.entered }
        XCTAssertTrue(model.isBusy)
        model.gatewayURL = "https://other-gateway.invalid"
        await model.applyGateway()
        XCTAssertEqual(model.connectedGatewayURL, fixture.gateway.baseURL.absoluteString)

        await gate.release()
        await signingOut.value
        XCTAssertFalse(model.signedIn)
        XCTAssertFalse(model.isBusy)
        let signOuts = await fixture.gateway.signOuts
        XCTAssertEqual(signOuts, 1)
    }

    func testOriginalProfileEditSavesAndAuditsWithoutStartingStoppedAgent() async throws {
        let fixture = try makeFixture(original: true)
        let runtime = ModelTestRuntime()
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: fixture.gateway.baseURL)
        var draft = session.draft; draft.name = "Renamed agent"; draft.permissionProfileID = "dev-safe"
        draft.permissionRules = session.permissionOptions.first { $0.id == "dev-safe" }?.rules
        let message = try await model.saveSourceProfile(session: session, draft: draft, restartIfRunning: false)
        XCTAssertTrue(message?.contains("next time") == true)
        XCTAssertEqual(model.availableLocalAgents.first?.name, "Renamed agent", "Gateway display metadata must not overwrite the edited original name.")
        let saved = try ExistingAgentProfiles.bind(path: fixture.agent.sourceProfilePath, deviceID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        XCTAssertEqual(saved.permissionProfileID, "dev-safe")
        XCTAssertEqual(saved.name, "Renamed agent")
        let starts = await runtime.starts, stops = await runtime.stops
        XCTAssertTrue(starts.isEmpty); XCTAssertTrue(stops.isEmpty)
        XCTAssertTrue(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL).isEmpty)
        let events = try await fixture.audit.recent()
        XCTAssertEqual(events.filter { $0.kind == "agent.profile_updated" }.count, 1)
        XCTAssertEqual(events.first { $0.kind == "agent.profile_updated" }?.metadata["gateway"], fixture.gateway.baseURL.absoluteString)
    }

    func testEditingRunningProfileRestartsWithNewSettingsAndPreservesResume() async throws {
        let fixture = try makeFixture(status: "online", original: true)
        try fixture.resume.setResumes(true, agentID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]))
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: fixture.gateway.baseURL)
        var draft = session.draft; draft.name = "New profile name"; draft.model = "new-fixture-model"
        XCTAssertTrue(model.profileRequiresRestart(id: fixture.agent.id), "Reconnecting agents require restart too.")
        let message = try await model.saveSourceProfile(session: session, draft: draft, restartIfRunning: true)
        XCTAssertEqual(message, "Profile saved and agent restarted.")
        let started = await runtime.startedAgents, stops = await runtime.stops
        XCTAssertEqual(stops, [fixture.agent.id])
        XCTAssertEqual(started.map(\.model), ["new-fixture-model"])
        XCTAssertEqual(started.map(\.name), ["New profile name"])
        XCTAssertTrue(model.profileRequiresRestart(id: fixture.agent.id))
        XCTAssertEqual(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL), [fixture.agent.id])
        XCTAssertNil(model.localOperations[fixture.agent.id])
    }

    func testInvalidOrStaleProfileDraftDoesNotStopRunningAgent() async throws {
        let fixture = try makeFixture(status: "online", original: true)
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]))
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: fixture.gateway.baseURL)
        var draft = session.draft; draft.name = ""
        do {
            _ = try await model.saveSourceProfile(session: session, draft: draft, restartIfRunning: true)
            XCTFail("An invalid name must fail before stopping.")
        } catch {}
        let url = URL(fileURLWithPath: fixture.agent.sourceProfilePath)
        var object = try NativeFileIO.readObject(url); object["name"] = "Original-app edit"
        try NativeFileIO.writeObject(object, to: url)
        draft.name = "Stale window edit"
        do {
            _ = try await model.saveSourceProfile(session: session, draft: draft, restartIfRunning: true)
            XCTFail("A stale draft must fail before stopping.")
        } catch {}
        XCTAssertEqual(try NativeFileIO.readObject(url)["name"] as? String, "Original-app edit")
        let stops = await runtime.stops
        XCTAssertTrue(stops.isEmpty)
        XCTAssertTrue(model.profileRequiresRestart(id: fixture.agent.id))
    }

    func testProfileSaveRequiresRestartConsentAndWorkingAuditBeforeMutation() async throws {
        let fixture = try makeFixture(status: "online", original: true)
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]))
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: fixture.gateway.baseURL)
        var draft = session.draft; draft.model = "edited-model"
        let profileURL = URL(fileURLWithPath: fixture.agent.sourceProfilePath)
        let before = try Data(contentsOf: profileURL)
        do {
            _ = try await model.saveSourceProfile(session: session, draft: draft, restartIfRunning: false)
            XCTFail("A running agent cannot be interrupted by a plain Save.")
        } catch { XCTAssertTrue(error.localizedDescription.contains("Save & restart")) }
        try Data("{broken}\n".utf8).write(to: fixture.audit.fileURL)
        do {
            _ = try await model.saveSourceProfile(session: session, draft: draft, restartIfRunning: true)
            XCTFail("The audit gate must block profile writes.")
        } catch {}
        XCTAssertEqual(try Data(contentsOf: profileURL), before)
        let stops = await runtime.stops
        XCTAssertTrue(stops.isEmpty)
    }

    func testRestartFailureReportsSavedProfileAndPreservesResumeIntent() async throws {
        let fixture = try makeFixture(status: "online", original: true)
        try fixture.resume.setResumes(true, agentID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]), startFailure: "Fixture restart unavailable")
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: fixture.gateway.baseURL)
        var draft = session.draft; draft.model = "saved-model"
        let message = try await model.saveSourceProfile(session: session, draft: draft, restartIfRunning: true)
        XCTAssertTrue(message?.hasPrefix("Profile saved.") == true)
        XCTAssertTrue(message?.contains("Use Start agent to retry") == true)
        XCTAssertEqual(try NativeFileIO.readObject(URL(fileURLWithPath: fixture.agent.sourceProfilePath))["model"] as? String, "saved-model")
        XCTAssertFalse(model.profileRequiresRestart(id: fixture.agent.id))
        XCTAssertEqual(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL), [fixture.agent.id])
        await model.refresh(); await model.waitForPendingRestoration()
        let starts = await runtime.starts
        XCTAssertEqual(starts, [fixture.agent.id], "Failed maintenance restart must not loop during this launch.")
    }

    func testProfileSaveRechecksOwnershipAfterEditorWasOpened() async throws {
        let fixture = try makeFixture(original: true)
        let runtime = ModelTestRuntime()
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: fixture.gateway.baseURL)
        var draft = session.draft; draft.name = "Unowned edit"
        await fixture.gateway.setRole("member")
        do {
            _ = try await model.saveSourceProfile(session: session, draft: draft, restartIfRunning: false)
            XCTFail("Cached ownership must not authorize saving after access changes.")
        } catch { XCTAssertTrue(error.localizedDescription.contains("must own")) }
        XCTAssertEqual(try NativeFileIO.readObject(URL(fileURLWithPath: fixture.agent.sourceProfilePath))["name"] as? String, fixture.agent.name)
        let starts = await runtime.starts, stops = await runtime.stops
        XCTAssertTrue(starts.isEmpty); XCTAssertTrue(stops.isEmpty)
    }

    func testProfileRestartReportsResumeWriteFailureWithoutClaimingRuntimeStopped() async throws {
        let fixture = try makeFixture(status: "online", original: true)
        try fixture.resume.setResumes(true, agentID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        let failing = AgentResumeStore(fileURL: fixture.resume.fileURL) { _, _ in throw CocoaError(.fileWriteOutOfSpace) }
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]))
        let model = fixture.makeModel(runtime: runtime, resume: failing)
        await model.start()
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: fixture.gateway.baseURL)
        var draft = session.draft; draft.model = "saved-model"
        let message = try await model.saveSourceProfile(session: session, draft: draft, restartIfRunning: true)
        XCTAssertTrue(message?.contains("agent restarted, but its relaunch setting") == true)
        XCTAssertFalse(message?.contains("Use Start agent") == true)
        XCTAssertTrue(model.isAgentRunning(id: fixture.agent.id))
        XCTAssertEqual(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL), [fixture.agent.id])
    }

    func testMalformedSavedAgentSettingsArePreservedAndBlockNewWrites() async throws {
        for corrupt in [Data("{broken".utf8), Data(#"[{"id":"future","name":"Future agent","provider":"future-provider"}]"#.utf8)] {
            let fixture = try makeFixture()
            try corrupt.write(to: fixture.configURL)
            let runtime = ModelTestRuntime(), model = fixture.makeModel(runtime: runtime)
            await model.start()
            let created = await model.addLocalAgent(name: "Replacement", provider: .codex, model: "", executable: "", workingDirectory: fixture.root.path)
            XCTAssertNil(created)
            XCTAssertEqual(try Data(contentsOf: fixture.configURL), corrupt)
            XCTAssertTrue(model.error?.contains("not overwritten") == true)
            XCTAssertTrue(model.localAgents.isEmpty)
            let starts = await runtime.starts
            XCTAssertTrue(starts.isEmpty)
        }
    }

    func testEquivalentGatewaySpellingDoesNotDisconnectOrStopAgents() async throws {
        let fixture = try makeFixture(status: "online")
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]))
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        model.gatewayURL = "HTTPS://FIXTURE-GATEWAY.INVALID:443/base/"
        await model.applyGateway()
        XCTAssertEqual(model.gatewayURL, fixture.gateway.baseURL.absoluteString)
        XCTAssertEqual(model.connectedGatewayURL, fixture.gateway.baseURL.absoluteString)
        XCTAssertTrue(model.isAgentRunning(id: fixture.agent.id))
        let disconnects = await fixture.gateway.disconnects, stops = await runtime.stopAlls
        XCTAssertEqual(disconnects, 0); XCTAssertEqual(stops, 0)
        let events = try await fixture.audit.recent()
        XCTAssertFalse(events.contains { $0.kind == "gateway.changed" })
    }

    func testPendingSignInCanBeCancelledWithoutSigningOutSavedAccount() async throws {
        let fixture = try makeFixture(local: false)
        await fixture.gateway.setSignedIn(false)
        let gate = ModelTestGate()
        await fixture.gateway.setSignInGate(gate)
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        let signingIn = Task { await model.signIn() }
        try await waitUntil { await gate.entered }
        XCTAssertTrue(model.isSigningIn); XCTAssertTrue(model.isBusy)
        await model.cancelSignIn(); await signingIn.value
        XCTAssertFalse(model.isSigningIn); XCTAssertFalse(model.isBusy); XCTAssertFalse(model.signedIn)
        let cancels = await fixture.gateway.signInCancels, signOuts = await fixture.gateway.signOuts
        XCTAssertEqual(cancels, 1); XCTAssertEqual(signOuts, 0)
    }

    func testRefreshUpdatesHostingDuringNetworkFailureAndClearsRecoveredError() async throws {
        let fixture = try makeFixture()
        let runtime = ModelTestRuntime(), model = fixture.makeModel(runtime: runtime)
        await model.start()
        await fixture.gateway.setDevicesFailure()
        await runtime.setState(.init(managedIDs: [fixture.agent.id], connectedIDs: [fixture.agent.id]))
        await model.refresh()
        XCTAssertTrue(model.isAgentRunning(id: fixture.agent.id))
        XCTAssertTrue(model.error?.contains("gateway unavailable") == true)
        await fixture.gateway.setDevicesFailure(false)
        await model.refresh()
        XCTAssertNil(model.error)
        model.error = "Another operation failed"
        await model.refresh()
        XCTAssertEqual(model.error, "Another operation failed")
    }

    func testTerminalAuthenticationLossClearsAccountAndStopsServicesWithoutLosingResumeIntent() async throws {
        let fixture = try makeFixture(status: "online")
        try fixture.resume.setResumes(true, agentID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id], connectedIDs: [fixture.agent.id]))
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        model.selectAgent(try XCTUnwrap(model.agents.first))
        model.draft = "Account-specific draft"
        model.showAgentConfiguration(id: fixture.agent.id)
        model.bridgeRunning = true // Model-only state; the fixture never opens a listener.
        await fixture.gateway.setSignedIn(false)
        await fixture.gateway.setDevicesFailure()

        await model.refresh(); await model.waitForPendingRestoration()

        XCTAssertFalse(model.signedIn); XCTAssertFalse(model.bridgeRunning); XCTAssertFalse(model.isBusy)
        XCTAssertTrue(model.agents.isEmpty); XCTAssertNil(model.selectedAgentID); XCTAssertTrue(model.draft.isEmpty)
        XCTAssertNil(model.agentSetupTarget); XCTAssertFalse(model.isAgentRunning(id: fixture.agent.id))
        XCTAssertEqual(model.localAgents.map(\.id), [fixture.agent.id])
        XCTAssertEqual(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL), [fixture.agent.id])
        XCTAssertTrue(model.error?.contains("Sign in again") == true)
        let stops = await runtime.stopAlls, disconnects = await fixture.gateway.disconnects, signOuts = await fixture.gateway.signOuts
        XCTAssertEqual(stops, 1); XCTAssertEqual(disconnects, 1); XCTAssertEqual(signOuts, 0)
    }

    func testConfigurationNoOpAndMissingRestartConsentDoNotInterruptAgent() async throws {
        let fixture = try makeFixture(status: "online")
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]))
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        let original = try Data(contentsOf: fixture.configURL)
        let unchanged = await model.updateLocalAgent(fixture.agent)
        XCTAssertTrue(unchanged)
        var edited = fixture.agent; edited.name = "Needs restart"
        let saved = await model.updateLocalAgent(edited)
        XCTAssertFalse(saved); XCTAssertTrue(model.error?.contains("Save & restart") == true)
        XCTAssertEqual(try Data(contentsOf: fixture.configURL), original)
        let stops = await runtime.stops, starts = await runtime.starts
        XCTAssertTrue(stops.isEmpty); XCTAssertTrue(starts.isEmpty)
        let events = try await fixture.audit.recent()
        XCTAssertFalse(events.contains { $0.kind == "agent.configured" || $0.kind == "agent.configuration_update_requested" })
    }

    func testOriginalProfileNativePreflightPreventsStopForUnchangedUnsupportedConfiguration() async throws {
        for invalid: [String: Any] in [["provider": "custom-plugin"], ["workspace": "/private/tmp/missing-" + UUID().uuidString]] {
            let fixture = try makeFixture(status: "online", original: true)
            let url = URL(fileURLWithPath: fixture.agent.sourceProfilePath)
            var profile = try NativeFileIO.readObject(url); profile.merge(invalid) { _, new in new }
            try NativeFileIO.writeObject(profile, to: url)
            let original = try Data(contentsOf: url)
            let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]))
            let model = fixture.makeModel(runtime: runtime)
            await model.start()
            let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: fixture.gateway.baseURL)
            var draft = session.draft; draft.name = "Harmless rename"
            do {
                _ = try await model.saveSourceProfile(session: session, draft: draft, restartIfRunning: true)
                XCTFail("Native preflight must fail before stopping the current runtime")
            } catch {}
            XCTAssertEqual(try Data(contentsOf: url), original)
            let stops = await runtime.stops
            XCTAssertTrue(stops.isEmpty); XCTAssertTrue(model.isAgentRunning(id: fixture.agent.id))
        }
    }

    func testProfileSaveLockSurvivesDisappearingEditorAndRefusesWindowClose() async throws {
        let fixture = try makeFixture(status: "online", original: true)
        let gate = ModelTestGate()
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]), stopGate: gate)
        let model = fixture.makeModel(runtime: runtime)
        await model.start(); model.showSourceProfile(id: fixture.agent.id)
        let target = try XCTUnwrap(model.profileTarget)
        model.reportProfileEditingState(targetID: target.id, hasChanges: true, isSaving: false)
        XCTAssertFalse(model.closeProfile())
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: fixture.gateway.baseURL)
        var draft = session.draft; draft.name = "Saved with window retained"
        let saving = Task { try await model.saveSourceProfile(session: session, draft: draft, restartIfRunning: true) }
        try await waitUntil { await gate.entered }
        model.reportProfileEditingState(targetID: target.id, hasChanges: false, isSaving: false)
        XCTAssertTrue(model.isSavingProfile)
        XCTAssertFalse(model.closeProfile(discardChanges: true))
        XCTAssertEqual(model.profileTarget?.id, target.id)
        await gate.release(); _ = try await saving.value
        XCTAssertFalse(model.isSavingProfile)
        XCTAssertEqual(model.profileTarget?.agent.name, draft.name)
        XCTAssertTrue(model.closeProfile(discardChanges: true))
    }

    func testCosmeticDesktopIndexFailureDoesNotLeaveProfileStopped() async throws {
        let fixture = try makeFixture(status: "online", original: true)
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]))
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        let index = URL(fileURLWithPath: fixture.agent.sourceProfilePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("profiles.json")
        try Data("invalid index".utf8).write(to: index)
        let session = try await AgentProfileEditor.load(agent: fixture.agent, gatewayURL: fixture.gateway.baseURL)
        var draft = session.draft; draft.name = "Renamed despite index"
        let result = try await model.saveSourceProfile(session: session, draft: draft, restartIfRunning: true)
        XCTAssertTrue(model.isAgentRunning(id: fixture.agent.id))
        let starts = await runtime.starts
        XCTAssertEqual(starts, [fixture.agent.id])
        XCTAssertTrue(result?.contains("desktop profile list") == true)
    }

    func testManualStartAlreadyAwaitingOwnershipSurvivesAnotherAgentConfiguration() async throws {
        let fixture = try makeFixture(original: true)
        let gate = ModelTestGate(), stopGate = ModelTestGate()
        let other = LocalAgent(id: "dev_other", name: "Other", provider: .codex, workingDirectory: fixture.root.path)
        let runtime = ModelTestRuntime(state: .init(managedIDs: [other.id]), stopGate: stopGate)
        let model = fixture.makeModel(runtime: runtime)
        await model.start(); model.localAgents.append(other)
        await fixture.gateway.setDevicesGate(gate)
        let starting = Task { await model.startLocalAgent(id: fixture.agent.id) }
        try await waitUntil { await gate.entered }
        var edited = other; edited.model = "new-model"
        let updating = Task { await model.updateLocalAgent(edited, restartIfRunning: true) }
        try await waitUntil { await stopGate.entered }
        await gate.release(); await starting.value
        XCTAssertTrue(model.isAgentRunning(id: fixture.agent.id))
        await stopGate.release(); _ = await updating.value
        let starts = await runtime.starts
        XCTAssertTrue(starts.contains(fixture.agent.id))
    }

    func testFailedSignOutRestoresSignedInStateAndResumeDiscovery() async throws {
        let fixture = try makeFixture()
        try fixture.resume.setResumes(true, agentID: fixture.agent.id, gatewayURL: fixture.gateway.baseURL)
        let runtime = ModelTestRuntime(state: .init(managedIDs: [fixture.agent.id]))
        let model = fixture.makeModel(runtime: runtime)
        await model.start()
        await fixture.gateway.setSignOutFailure()
        await model.signOut(); await model.waitForPendingRestoration()
        XCTAssertTrue(model.signedIn)
        XCTAssertFalse(model.isBusy)
        XCTAssertTrue(model.isAgentRunning(id: fixture.agent.id))
        XCTAssertEqual(try fixture.resume.agentIDs(gatewayURL: fixture.gateway.baseURL), [fixture.agent.id])
    }

    func testPerAgentDraftsAndAuditReopenTargetsRemainCurrent() async throws {
        let fixture = try makeFixture()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        let first = try XCTUnwrap(model.agents.first)
        let second = SharedAgent(id: "second", name: "Second", status: "online")
        model.selectAgent(first); model.draft = "First draft"
        model.selectAgent(second); model.draft = "Second draft"
        model.selectAgent(first); XCTAssertEqual(model.draft, "First draft")
        model.selectAgent(second); XCTAssertEqual(model.draft, "Second draft")
        model.showAgentAudit(id: first.id)
        let initial = try XCTUnwrap(model.auditTarget)
        model.showAgentAudit(id: first.id)
        XCTAssertNotEqual(model.auditTarget?.id, initial.id, "Reopening must recreate the audit model with freshly discovered sources.")
    }

    func testFailedShareLoadAndInviteDoNotPresentEmptySuccessOrOldInvite() async throws {
        let fixture = try makeFixture()
        await fixture.gateway.enableSharing()
        let model = fixture.makeModel(runtime: ModelTestRuntime())
        await model.start()
        let agent = try XCTUnwrap(model.agents.first)
        model.selectAgent(agent)
        await fixture.gateway.failNextGrants(deviceID: agent.id)
        await model.loadGrants(agent: agent)
        XCTAssertFalse(model.grantsLoaded); XCTAssertNotNil(model.grantsLoadError)
        await model.createInvite(agent: agent, email: "one@example.test")
        XCTAssertNotNil(model.inviteURL); XCTAssertTrue(model.grantsLoaded)
        await fixture.gateway.setInviteFailure()
        await model.createInvite(agent: agent, email: "two@example.test")
        XCTAssertNil(model.inviteURL)
    }

    private func makeFixture(local: Bool = true, status: String = "offline", original: Bool = false) throws -> ModelTestFixture {
        let fixture = try ModelTestFixture(local: local, status: status, original: original)
        addTeardownBlock { await fixture.cleanUp() }
        return fixture
    }

    private func waitUntil(_ predicate: () async -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        while !(await predicate()) {
            guard ContinuousClock.now < deadline else { throw CommandsError("Timed out waiting for the mock lifecycle operation.") }
            try await Task.sleep(for: .milliseconds(5))
        }
    }
}

@MainActor
private final class ModelTestFixture {
    let root: URL
    let configURL: URL
    let agent: LocalAgent
    let gateway: ModelTestGateway
    let audit: AuditStore
    let resume: AgentResumeStore
    private var models: [AppModel] = []
    private var runtimes: [ModelTestRuntime] = []

    init(local: Bool, status: String, original: Bool = false) throws {
        let directory = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("app-model-tests-\(UUID().uuidString)")
        let profile = directory.appendingPathComponent("workspace/profiles/fixture/profile.json")
        let fixtureAgent = LocalAgent(id: "dev_fixture", name: "Fixture agent", provider: .codex,
            workingDirectory: directory.path,
            sourceProfilePath: original ? profile.path : "", usesExistingIdentity: original)
        let configuration = directory.appendingPathComponent("agents.json")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        root = directory; configURL = configuration; agent = fixtureAgent
        audit = AuditStore(fileURL: directory.appendingPathComponent("audit.jsonl"))
        resume = AgentResumeStore(fileURL: directory.appendingPathComponent("agent-resume.json"))
        gateway = ModelTestGateway(rows: [SharedAgent(id: fixtureAgent.id, name: fixtureAgent.name, status: status, role: "owner")])
        if original {
            try NativeFileIO.writeObject(["id": "fixture", "deviceId": fixtureAgent.id, "name": fixtureAgent.name,
                "gatewayUrl": gateway.baseURL.absoluteString, "provider": "codex_cli", "model": "fixture-model",
                "workspace": directory.path, "permissions": "read-only"], to: profile)
        }
        try JSONEncoder().encode(local ? [fixtureAgent] : []).write(to: configuration)
    }

    func makeModel(runtime: ModelTestRuntime, resume: AgentResumeStore? = nil, audit: AuditStore? = nil) -> AppModel {
        let model = AppModel(gateway: gateway, host: runtime, audit: audit ?? self.audit, configURL: configURL,
                             resumeStore: resume ?? self.resume, preview: false, automaticRefresh: false,
                             discoverProfiles: { [agent] url in
                                 guard agent.usesExistingIdentity else { return [] }
                                 return [try ExistingAgentProfiles.bind(path: agent.sourceProfilePath, deviceID: agent.id, gatewayURL: url)]
                             })
        model.port = 1 // Reject before binding; tests never touch the local API or UserDefaults.
        models.append(model); runtimes.append(runtime)
        return model
    }

    func cleanUp() async {
        await gateway.releaseSignOut()
        await gateway.cancelSignIn()
        await gateway.releaseDevices()
        await gateway.releaseGrants()
        await gateway.releaseRevoke()
        for runtime in runtimes { await runtime.releaseStart(); await runtime.releaseStop() }
        for model in models { await model.shutdown() }
        try? FileManager.default.removeItem(at: root)
    }
}

private actor ModelTestGate {
    private(set) var entered = false
    private var opened = false
    private var waiter: CheckedContinuation<Void, Never>?
    func wait() async {
        entered = true
        guard !opened else { return }
        await withCheckedContinuation { waiter = $0 }
    }
    func release() { opened = true; waiter?.resume(); waiter = nil }
}

private final class ModelTestAuditFlush: @unchecked Sendable {
    private let lock = NSLock()
    private let failOnCall: Int
    private var calls = 0
    init(failOnCall: Int) { self.failOnCall = failOnCall }
    func sync(_ fd: Int32) -> Int32 {
        lock.lock(); calls += 1
        let fails = calls == failOnCall
        lock.unlock()
        if fails { errno = EIO; return -1 }
        return Darwin.fsync(fd)
    }
}

private actor ModelTestRuntime: MenuRuntime {
    private var state: RuntimeHostingState
    private let startGate: ModelTestGate?
    private let stopGate: ModelTestGate?
    private let startFailure: String?
    private(set) var starts: [String] = []
    private(set) var startedAgents: [LocalAgent] = []
    private(set) var credentialInteractionPolicies: [Bool] = []
    private(set) var stops: [String] = []
    private(set) var stopAlls = 0
    init(state: RuntimeHostingState = .init(), startGate: ModelTestGate? = nil,
         stopGate: ModelTestGate? = nil, startFailure: String? = nil) {
        self.state = state; self.startGate = startGate; self.stopGate = stopGate; self.startFailure = startFailure
    }
    nonisolated func runtimeAuditURL(agentID: String) -> URL { URL(fileURLWithPath: "/unused-fixture-audit") }
    func hostingState() -> RuntimeHostingState { state }
    func setState(_ value: RuntimeHostingState) { state = value }
    func start(agent: LocalAgent, allowCredentialInteraction: Bool) async throws {
        credentialInteractionPolicies.append(allowCredentialInteraction)
        try await start(agent: agent)
    }
    func start(agent: LocalAgent) async throws {
        starts.append(agent.id)
        startedAgents.append(agent)
        await startGate?.wait()
        if let startFailure { throw CommandsError(startFailure) }
        state.managedIDs.insert(agent.id); state.connectedIDs.insert(agent.id)
    }
    func stop(id: String) async -> Bool {
        stops.append(id)
        await stopGate?.wait()
        state.connectedIDs.remove(id)
        return state.managedIDs.remove(id) != nil
    }
    func stopAll() { stopAlls += 1; state = .init() }
    func releaseStart() async { await startGate?.release() }
    func releaseStop() async { await stopGate?.release() }
}

private actor ModelTestGateway: MenuGateway {
    nonisolated let baseURL = URL(string: "https://fixture-gateway.invalid/base")!
    private var rows: [SharedAgent]
    private var signedIn = true
    private var signOutGate: ModelTestGate?
    private var signInGate: ModelTestGate?
    private var devicesGate: ModelTestGate?
    private var allDevicesGates: [ModelTestGate] = []
    private var signOutFails = false
    private(set) var signInCancels = 0
    private(set) var disconnects = 0
    private(set) var signOuts = 0
    private var chatEnabled = false
    private var sharingEnabled = false
    private var inviteFails = false
    private var revokeFails = false
    private var devicesFail = false
    private var grantRows: [String: [ShareGrant]] = [:]
    private var grantsGates: [String: ModelTestGate] = [:]
    private var allGrantsGates: [ModelTestGate] = []
    private var failingGrantReads: Set<String> = []
    private var revokeGate: ModelTestGate?
    private(set) var grantsCalls = 0
    private(set) var inviteCalls = 0
    private(set) var revokeCalls = 0
    private(set) var deviceCalls = 0
    private(set) var chatContexts: [ChatContext] = []
    init(rows: [SharedAgent]) { self.rows = rows }
    func isSignedIn() -> Bool { signedIn }
    func devices() async throws -> [SharedAgent] {
        deviceCalls += 1
        let gate = devicesGate; devicesGate = nil
        await gate?.wait()
        if devicesFail { throw CommandsError("Fixture gateway unavailable.") }
        return rows
    }
    func setStatus(_ status: String) { for index in rows.indices { rows[index].status = status } }
    func setRole(_ role: String) { for index in rows.indices { rows[index].role = role } }
    func enableChat() { chatEnabled = true }
    func enableSharing() { sharingEnabled = true }
    func setInviteFailure() { inviteFails = true }
    func setRevokeFailure() { revokeFails = true }
    func setDevicesFailure(_ fails: Bool = true) { devicesFail = fails }
    func setDevicesGate(_ gate: ModelTestGate) { devicesGate = gate; allDevicesGates.append(gate) }
    func releaseDevices() async { for gate in allDevicesGates { await gate.release() } }
    func setSignedIn(_ value: Bool) { signedIn = value }
    func setSignInGate(_ gate: ModelTestGate) { signInGate = gate }
    func setSignOutFailure() { signOutFails = true }
    func setGrants(_ grants: [ShareGrant], deviceID: String) { grantRows[deviceID] = grants }
    func currentGrants(deviceID: String) -> [ShareGrant] { grantRows[deviceID] ?? [] }
    func setGrantsGate(_ gate: ModelTestGate, deviceID: String) {
        grantsGates[deviceID] = gate; allGrantsGates.append(gate)
    }
    func failNextGrants(deviceID: String) { failingGrantReads.insert(deviceID) }
    func releaseGrants() async { for gate in allGrantsGates { await gate.release() } }
    func setRevokeGate(_ gate: ModelTestGate) { revokeGate = gate }
    func releaseRevoke() async { await revokeGate?.release() }
    func setSignOutGate(_ gate: ModelTestGate) { signOutGate = gate }
    func releaseSignOut() async { await signOutGate?.release() }
    func signOut() async throws {
        signOuts += 1; await signOutGate?.wait()
        if signOutFails { throw CommandsError("Fixture sign-out persistence failed") }
        signedIn = false
    }
    func disconnect() { disconnects += 1 }
    func signIn(openURL: @escaping @Sendable (URL) async -> Void) async throws {
        guard let signInGate else { throw unexpected() }
        await signInGate.wait(); try Task.checkCancellation(); signedIn = true
    }
    func cancelSignIn() async { signInCancels += 1; await signInGate?.release() }
    func chatUpdates(agent: SharedAgent, messages: [ChatMessage], context: ChatContext, onUpdate: @escaping @Sendable (ChatResponseUpdate) async throws -> Void) async throws {
        guard chatEnabled else { throw unexpected() }
        chatContexts.append(context)
        try await onUpdate(.delta("Working…"))
        try await onUpdate(.replace("Fixture answer"))
    }
    func createInvite(deviceID: String, email: String) async throws -> URL {
        inviteCalls += 1
        guard sharingEnabled, !inviteFails else { throw unexpected() }
        grantRows[deviceID, default: []].append(ShareGrant(id: "invited-" + email, email: email))
        return URL(string: "https://fixture.example.test/invite")!
    }
    func grants(deviceID: String) async throws -> [ShareGrant] {
        guard sharingEnabled else { throw unexpected() }
        grantsCalls += 1
        let result = grantRows[deviceID] ?? []
        let fails = failingGrantReads.remove(deviceID) != nil
        let gate = grantsGates.removeValue(forKey: deviceID)
        await gate?.wait()
        if fails { throw CommandsError("Fixture grants request failed (503).") }
        return result
    }
    func acceptInvite(token: String) async throws { throw unexpected() }
    func revokeGrant(id: String) async throws {
        revokeCalls += 1
        guard sharingEnabled, !revokeFails else { throw unexpected() }
        await revokeGate?.wait()
        for deviceID in Array(grantRows.keys) { grantRows[deviceID]?.removeAll { $0.id == id } }
    }
    private func unexpected() -> CommandsError { CommandsError("Unexpected gateway operation in AppModel test.") }
}
#endif
