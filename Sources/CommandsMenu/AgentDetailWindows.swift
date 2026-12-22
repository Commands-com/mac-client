import AppKit
import SwiftUI

struct AgentSetupWindow: View {
    @ObservedObject var app: AppModel
    @Environment(\.dismissWindow) private var dismissWindow

    var body: some View {
        Group {
            if let target = app.agentSetupTarget {
                AddLocalAgentView(model: app, editingAgent: target.agent, importExisting: target.importExisting,
                                  initialProvider: target.provider) {
                    guard app.agentSetupTarget?.id == target.id else { return }
                    app.closeAgentSetup(id: target.id)
                    dismissWindow(id: "agent-setup")
                }
                .id(target.id)
                .onDisappear { app.closeAgentSetup(id: target.id) }
            } else {
                ContentUnavailableView("Choose an agent setup", systemImage: "plus",
                    description: Text("Use Start an agent from the menu bar or agent list."))
                    .frame(width: AddLocalAgentView.width, height: 300)
            }
        }
        .onChange(of: app.agentSetupTarget?.id) { _, targetID in
            if targetID == nil, app.agentSetupTarget == nil { dismissWindow(id: "agent-setup") }
        }
    }
}

struct AgentAuditWindow: View {
    @ObservedObject var app: AppModel
    var body: some View {
        Group {
            if let target = app.auditTarget {
                AgentAuditWindowContent(target: target).id(target.id)
            } else {
                ContentUnavailableView("Select an agent", systemImage: "clock.arrow.circlepath",
                                       description: Text("Open Audit trail from an agent’s menu."))
            }
        }.frame(minWidth: 960, minHeight: 580)
    }
}

private struct AgentAuditWindowContent: View {
    @StateObject private var model: AgentAuditViewModel
    init(target: AgentAuditTarget) {
        _model = StateObject(wrappedValue: AgentAuditViewModel(agentID: target.agentID, agentName: target.name,
            gatewayLabel: target.gateway.host ?? target.gateway.absoluteString, sources: target.sources))
    }
    var body: some View { AgentAuditView(model: model) }
}

struct AgentProfileWindow: View {
    @ObservedObject var app: AppModel
    var body: some View {
        Group {
            if let target = app.profileTarget {
                AgentProfileView(agent: target.agent, gatewayURL: target.gateway,
                    isRunning: app.profileRequiresRestart(id: target.agent.id),
                    onEditingStateChange: { changed, saving in
                        app.reportProfileEditingState(targetID: target.id, hasChanges: changed, isSaving: saving)
                    }) { session, draft, restart in
                        try await app.saveSourceProfile(session: session, draft: draft, restartIfRunning: restart)
                    }.id(target.id)
            } else {
                ContentUnavailableView("Select an agent", systemImage: "doc.text",
                                       description: Text("Open Original profile from an agent’s menu."))
            }
        }.frame(minWidth: 800, minHeight: 560)
        .background(ProfileWindowCloseGuard(app: app))
        .overlay(alignment: .top) {
            if let notice = app.profileNavigationNotice {
                Label(notice, systemImage: "info.circle").font(.system(size: 12))
                    .padding(12).background(CommandsStyle.sidebar, in: RoundedRectangle(cornerRadius: 8))
                    .padding(.top, 8)
            }
        }
        .confirmationDialog("Discard changes and open \(app.pendingProfileTarget?.agent.name ?? "another profile")?",
            isPresented: Binding(get: { app.pendingProfileTarget != nil }, set: { if !$0 { app.cancelProfileNavigation() } }),
            titleVisibility: .visible, presenting: app.pendingProfileTarget) { target in
                Button("Discard changes", role: .destructive) { app.discardProfileChangesAndNavigate(to: target) }
                Button("Keep editing", role: .cancel) { app.cancelProfileNavigation() }
            } message: { _ in
                Text("The current profile has unsaved changes.")
            }
    }
}

/// Window scenes do not honor interactiveDismissDisabled. Keep SwiftUI's
/// existing window delegate and intercept only close requests that lose edits.
private struct ProfileWindowCloseGuard: NSViewRepresentable {
    @ObservedObject var app: AppModel
    func makeCoordinator() -> Coordinator { Coordinator(app: app) }
    func makeNSView(context: Context) -> GuardView {
        let view = GuardView()
        view.didAttach = { [weak coordinator = context.coordinator] window in coordinator?.attach(window) }
        return view
    }
    func updateNSView(_ view: GuardView, context: Context) { context.coordinator.app = app; context.coordinator.attach(view.window) }
    static func dismantleNSView(_ view: GuardView, coordinator: Coordinator) { coordinator.detach() }

    final class GuardView: NSView {
        var didAttach: ((NSWindow?) -> Void)?
        override func viewDidMoveToWindow() { super.viewDidMoveToWindow(); didAttach?(window) }
    }
    final class Coordinator: NSObject, NSWindowDelegate {
        var app: AppModel
        weak var window: NSWindow?
        weak var previous: (any NSWindowDelegate)?
        private var asking = false
        init(app: AppModel) { self.app = app }
        func attach(_ candidate: NSWindow?) {
            guard let candidate, candidate.delegate !== self else { return }
            detach(); window = candidate; previous = candidate.delegate; candidate.delegate = self
        }
        func detach() {
            if window?.delegate === self { window?.delegate = previous }
            window = nil; previous = nil
        }
        override func responds(to selector: Selector!) -> Bool { super.responds(to: selector) || previous?.responds(to: selector) == true }
        override func forwardingTarget(for selector: Selector!) -> Any? { previous }
        func windowShouldClose(_ sender: NSWindow) -> Bool {
            guard !asking else { return false }
            if app.isSavingProfile {
                let alert = NSAlert(); alert.messageText = "Wait for the profile save to finish."
                alert.informativeText = "The profile window will stay open while its configuration is being saved."
                alert.beginSheetModal(for: sender)
                return false
            }
            if app.hasUnsavedProfileChanges {
                asking = true
                let alert = NSAlert(); alert.messageText = "Discard unsaved profile changes?"
                alert.informativeText = "Your profile edits have not been saved."
                alert.addButton(withTitle: "Keep editing"); alert.addButton(withTitle: "Discard changes")
                alert.beginSheetModal(for: sender) { [weak self, weak sender] response in
                    guard let self else { return }; self.asking = false
                    if response == .alertSecondButtonReturn, self.app.closeProfile(discardChanges: true) { sender?.performClose(nil) }
                }
                return false
            }
            guard previous?.windowShouldClose?(sender) ?? true else { return false }
            return app.closeProfile()
        }
    }
}
