import AppKit
import Darwin
import SwiftUI

@main
struct CommandsMenuApp: App {
    @NSApplicationDelegateAdaptor(CommandsAppDelegate.self) private var delegate
    @StateObject private var model: AppModel

    init() {
        let model = AppModel()
        _model = StateObject(wrappedValue: model)
        CommandsAppDelegate.model = model
        Task { @MainActor in await model.start() }
    }

    var body: some Scene {
        MenuBarExtra {
            MenuPanel(model: model)
                .tint(CommandsStyle.accent)
        } label: {
            CommandsMenuIcon()
        }
        .menuBarExtraStyle(.window)

        Window("Commands.com", id: "chat") {
            WorkspaceView(model: model)
                .tint(CommandsStyle.accent)
        }
        .defaultSize(width: 930, height: 660)
        .windowResizability(.contentMinSize)
        .windowStyle(.hiddenTitleBar)

        Window("Commands.com Settings", id: "settings") {
            SettingsView(model: model)
                .tint(CommandsStyle.accent)
        }
        .defaultSize(width: SettingsView.width, height: SettingsView.height)
        .windowResizability(.contentSize)

        // The form sets its own height, so the window always opens tall enough
        // to show it and grows when Advanced is expanded.
        Window("Commands.com Agent Setup", id: "agent-setup") {
            AgentSetupWindow(app: model).tint(CommandsStyle.accent)
        }
        .defaultSize(width: AddLocalAgentView.width, height: 640)
        .windowResizability(.contentSize)

        Window("Agent audit trail", id: "agent-audit") {
            AgentAuditWindow(app: model).tint(CommandsStyle.accent)
        }
        .defaultSize(width: 1180, height: 760)
        .windowResizability(.contentMinSize)
        .windowStyle(.hiddenTitleBar)

        Window("Agent profile", id: "agent-profile") {
            AgentProfileWindow(app: model).tint(CommandsStyle.accent)
        }
        .defaultSize(width: 980, height: 720)
        .windowResizability(.contentMinSize)
        .windowStyle(.hiddenTitleBar)
    }
}

private struct CommandsMenuIcon: View {
    @Environment(\.openWindow) private var openWindow
    @State private var didOpenPreview = false

    var body: some View {
        Image(nsImage: BrandMark.menuBarImage)
            .renderingMode(.original)
            .accessibilityLabel("Commands.com agents")
            .task {
                guard ProcessInfo.processInfo.arguments.contains("--preview"), !didOpenPreview else { return }
                didOpenPreview = true
                try? await Task.sleep(for: .milliseconds(300))
                openWindow(id: "chat")
                NSApp.activate(ignoringOtherApps: true)
            }
    }
}

@MainActor
final class CommandsAppDelegate: NSObject, NSApplicationDelegate {
    static weak var model: AppModel?
    private var isTerminating = false
    private var terminationDeadline: DispatchWorkItem?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard !isTerminating else { return .terminateLater }
        guard let model = Self.model else { return .terminateNow }
        if model.isSavingProfile {
            let alert = NSAlert(); alert.messageText = "Wait for the profile save to finish before quitting."
            alert.runModal()
            return .terminateCancel
        }
        if model.hasUnsavedProfileChanges {
            let alert = NSAlert(); alert.messageText = "Discard profile changes and quit?"
            alert.informativeText = "Your unsaved profile edits will be lost."
            alert.addButton(withTitle: "Keep editing"); alert.addButton(withTitle: "Discard and quit")
            guard alert.runModal() == .alertSecondButtonReturn, model.closeProfile(discardChanges: true) else { return .terminateCancel }
        }
        isTerminating = true
        // Match the desktop app's bounded quit: provider cancellation starts
        // immediately, but an unresponsive subsystem must not hang Quit forever.
        let deadline = DispatchWorkItem { Darwin._exit(0) }
        terminationDeadline = deadline
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 30, execute: deadline)
        Task { @MainActor in
            await model.shutdown()
            self.terminationDeadline?.cancel(); self.terminationDeadline = nil
            sender.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }
}
