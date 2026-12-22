import SwiftUI
import CommandsCore

typealias AgentProfileSaveAction = @MainActor (AgentProfileEditSession, AgentProfileDraft, Bool) async throws -> String?

/// Viewing uses a redacted document; editing uses the backend's limited draft,
/// never a round-trip through the displayed JSON or credential values.
struct AgentProfileView: View {
    private let agent: LocalAgent?
    private let gatewayURL: URL?
    private let isRunning: Bool
    private let onSave: AgentProfileSaveAction?
    private let onEditingStateChange: ((Bool, Bool) -> Void)?
    @State private var document: AgentProfileDocument?
    @State private var selectedSection = "overview"
    @State private var failure: String?
    @State private var isLoading = false
    @State private var showsJSON = false
    @State private var editSession: AgentProfileEditSession?
    @State private var draft: AgentProfileDraft?
    @State private var customPermissions = false
    @State private var isSaving = false
    @State private var confirmDiscard = false
    @State private var successMessage: String?
    @State private var editLoadTask: Task<Void, Never>?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(agent: LocalAgent, gatewayURL: URL, isRunning: Bool = false,
         onEditingStateChange: ((Bool, Bool) -> Void)? = nil, onSave: AgentProfileSaveAction? = nil) {
        self.agent = agent; self.gatewayURL = gatewayURL
        self.isRunning = isRunning; self.onSave = onSave
        self.onEditingStateChange = onEditingStateChange
    }

    init(previewDocument: AgentProfileDocument) {
        agent = nil; gatewayURL = nil
        isRunning = false; onSave = nil
        onEditingStateChange = nil
        _document = State(initialValue: previewDocument)
    }

    init(previewDocument: AgentProfileDocument, editingSession: AgentProfileEditSession,
         editingDraft: AgentProfileDraft? = nil, section: String = "access", isRunning: Bool = false) {
        agent = nil; gatewayURL = nil; self.isRunning = isRunning
        onSave = { _, _, _ in throw CommandsError("This preview does not change profile files.") }
        onEditingStateChange = nil
        _document = State(initialValue: previewDocument)
        _editSession = State(initialValue: editingSession)
        _draft = State(initialValue: editingDraft ?? editingSession.draft)
        _selectedSection = State(initialValue: section)
        _customPermissions = State(initialValue: editingDraft?.permissionRules != editingSession.draft.permissionRules
                                  || editingSession.permissionOptions.first { $0.id == editingSession.draft.permissionProfileID }?.builtIn == false)
    }

    private var isEditing: Bool { draft != nil && editSession != nil }
    private var hasChanges: Bool { if let draft, let editSession { return draft != editSession.draft }; return false }
    private var canEdit: Bool { onSave != nil && agent?.usesExistingIdentity == true }

    var body: some View {
        Group {
            if let document { profile(document) }
            else if let failure {
                ContentUnavailableView {
                    Label("Profile unavailable", systemImage: "doc.questionmark")
                } description: {
                    Text(failure).textSelection(.enabled)
                } actions: {
                    Button("Try again") { Task { await load() } }
                        .disabled(isLoading)
                }
            } else {
                VStack(spacing: 14) {
                    ProgressView().controlSize(.small)
                    Text("Opening agent profile…").foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .frame(minWidth: 760, minHeight: 540)
        .background(CommandsStyle.surface)
        .tint(CommandsStyle.accent)
        .task { if document == nil { await load() } }
        .interactiveDismissDisabled(hasChanges || isSaving)
        .onChange(of: hasChanges, initial: true) { _, _ in onEditingStateChange?(hasChanges, isSaving) }
        .onChange(of: isSaving) { _, _ in onEditingStateChange?(hasChanges, isSaving) }
        .confirmationDialog("Discard profile changes?", isPresented: $confirmDiscard, titleVisibility: .visible) {
            Button("Discard changes", role: .destructive) { discardEditing() }
            Button("Keep editing", role: .cancel) { }
        } message: { Text("Your unsaved profile changes will be lost.") }
        .onDisappear {
            editLoadTask?.cancel()
            onEditingStateChange?(false, false)
            if let editSession, !isSaving { Task { await AgentProfileEditor.discard(session: editSession) } }
        }
        .toolbar {
            ToolbarItem(placement: .automatic) {
                if agent != nil {
                    Button { Task { await load() } } label: {
                        Label("Refresh profile", systemImage: "arrow.clockwise")
                    }.disabled(isLoading || isEditing || isSaving).help("Read the original profile again")
                }
            }
        }
    }

    private func profile(_ document: AgentProfileDocument) -> some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 10) {
                    BrandMark(size: 26)
                    Text("Commands.com").font(CommandsStyle.wordmark(size: 16))
                }.padding(.horizontal, 20).padding(.top, 28).padding(.bottom, 32)
                Text("AGENT PROFILE")
                    .font(.system(size: 10, weight: .semibold)).tracking(1.2)
                    .foregroundStyle(.secondary).padding(.horizontal, 21).padding(.bottom, 12)
                VStack(spacing: 4) {
                    ForEach(document.sections) { section in
                        Button {
                            withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.15)) {
                                selectedSection = section.id; showsJSON = false
                            }
                        } label: {
                            HStack(spacing: 10) {
                                Image(systemName: section.symbol).frame(width: 18)
                                Text(section.title).font(.system(size: 12, weight: selectedSection == section.id ? .semibold : .regular))
                                Spacer(minLength: 0)
                            }
                            .foregroundStyle(selectedSection == section.id ? CommandsStyle.accent : .primary)
                            .padding(.horizontal, 12).padding(.vertical, 10)
                            .background(selectedSection == section.id ? CommandsStyle.accent.opacity(0.09) : .clear,
                                        in: RoundedRectangle(cornerRadius: 7))
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain).disabled(isSaving)
                        .accessibilityAddTraits(selectedSection == section.id ? [.isSelected] : [])
                    }
                }.padding(.horizontal, 10)
                Spacer()
                Label(isEditing ? "Editing profile" : "Local profile", systemImage: isEditing ? "pencil" : "doc.text")
                    .font(.system(size: 11)).foregroundStyle(.secondary)
                    .padding(.horizontal, 21).padding(.bottom, 24)
            }
            .frame(width: 208)
            .background(CommandsStyle.sidebar)
            Divider()
            VStack(alignment: .leading, spacing: 0) {
                HStack(alignment: .center, spacing: 14) {
                    Image(systemName: "person.crop.square")
                        .font(.system(size: 28, weight: .light)).foregroundStyle(CommandsStyle.accent)
                        .frame(width: 46, height: 46).background(CommandsStyle.accent.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
                    VStack(alignment: .leading, spacing: 4) {
                        Text(document.title).font(.system(size: 24, weight: .semibold)).lineLimit(2).textSelection(.enabled)
                        Text(document.subtitle).font(.system(size: 12)).foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 0)
                    if isLoading { ProgressView().controlSize(.small) }
                    else if isEditing {
                        Text(hasChanges ? "Unsaved changes" : "Editing")
                            .font(.system(size: 10, weight: .medium)).foregroundStyle(CommandsStyle.accent)
                    } else if canEdit {
                        Button {
                            editLoadTask = Task { await beginEditing() }
                        } label: { Label("Edit", systemImage: "pencil") }
                            .buttonStyle(.bordered).controlSize(.regular)
                    }
                }.padding(.horizontal, 30).padding(.top, 27).padding(.bottom, 24)
                Divider().padding(.horizontal, 30)
                ScrollView {
                    VStack(alignment: .leading, spacing: 22) {
                        if let failure, !isEditing { notice(failure, symbol: "exclamationmark.triangle") }
                        if let successMessage, !isEditing { notice(successMessage, symbol: "checkmark.circle") }
                        ForEach(document.warnings, id: \.self) { notice($0, symbol: "exclamationmark.triangle") }
                        if let section = document.sections.first(where: { $0.id == selectedSection }) ?? document.sections.first {
                            Text(section.title).font(.system(size: 18, weight: .semibold))
                            if let draft, let editSession {
                                ForEach(editSession.warnings, id: \.self) { notice($0, symbol: "info.circle") }
                                AgentProfileEditorForm(draft: Binding(get: { self.draft ?? draft }, set: { self.draft = $0 }),
                                    customPermissions: $customPermissions, session: editSession, section: section.id)
                                    .disabled(isSaving)
                            } else {
                            VStack(alignment: .leading, spacing: 0) {
                                ForEach(section.fields) { field in
                                    fieldRow(field, longForm: section.id == "instructions")
                                    if field.id != section.fields.last?.id { Divider().padding(.vertical, 17) }
                                }
                            }
                            if section.id == "configuration", !document.redactedJSON.isEmpty {
                                Divider()
                                DisclosureGroup(isExpanded: $showsJSON) {
                                    Text(document.redactedJSON)
                                        .font(.system(size: 11, design: .monospaced))
                                        .textSelection(.enabled)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .padding(.top, 12)
                                } label: { Text("Redacted source JSON").font(.system(size: 12, weight: .medium)) }
                                .animation(reduceMotion ? nil : .easeInOut(duration: 0.15), value: showsJSON)
                            }
                            }
                        }
                        Label(isEditing ? "Credentials and unlisted settings are preserved." : "Credential and environment values are hidden.", systemImage: "eye.slash")
                            .font(.system(size: 11)).foregroundStyle(.secondary).padding(.top, 8)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(30)
                    .id(selectedSection)
                }
                if isEditing { editorFooter }
            }
        }
    }

    private var editorFooter: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let failure {
                Label(failure, systemImage: "exclamationmark.triangle")
                    .font(.system(size: 11)).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
            HStack(alignment: .center, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(isSaving ? "Saving profile…" : (hasChanges ? "Unsaved changes" : "No changes yet"))
                        .font(.system(size: 11, weight: .medium))
                    Text(isRunning ? "Saving restarts this agent to apply your changes." : "Changes apply the next time this agent starts here.")
                        .font(.system(size: 10)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
                if isSaving { ProgressView().controlSize(.small) }
                Button("Cancel") { if hasChanges { confirmDiscard = true } else { discardEditing() } }
                    .disabled(isSaving).keyboardShortcut(.cancelAction)
                Button(isRunning ? "Save & restart" : "Save") {
                    let restartConsent = isRunning
                    Task { await saveEditing(restartIfRunning: restartConsent) }
                }.buttonStyle(.borderedProminent).disabled(!hasChanges || isSaving)
                    .keyboardShortcut("s", modifiers: .command)
            }
        }.padding(.horizontal, 24).padding(.vertical, 14)
            .background(CommandsStyle.sidebar).overlay(alignment: .top) { Divider() }
    }

    @ViewBuilder private func fieldRow(_ field: AgentProfileField, longForm: Bool) -> some View {
        if longForm || field.value.contains("\n") || field.value.count > 110 {
            VStack(alignment: .leading, spacing: 9) {
                Text(field.label).font(.system(size: 12, weight: .medium)).foregroundStyle(.secondary)
                fieldValue(field).lineSpacing(longForm ? 5 : 2)
            }.frame(maxWidth: .infinity, alignment: .leading)
        } else {
            HStack(alignment: .firstTextBaseline, spacing: 20) {
                Text(field.label).font(.system(size: 12)).foregroundStyle(.secondary).frame(width: 140, alignment: .leading)
                fieldValue(field).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private func fieldValue(_ field: AgentProfileField) -> some View {
        Text(field.value)
            .font(.system(size: field.monospaced ? 12 : 13, design: field.monospaced ? .monospaced : .default))
            .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
    }

    private func notice(_ text: String, symbol: String) -> some View {
        Label(text, systemImage: symbol).font(.system(size: 12)).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }

    @MainActor private func load() async {
        guard !isLoading, let agent, let gatewayURL else { return }
        isLoading = true; failure = nil
        defer { isLoading = false }
        do {
            let loaded = try await AgentProfileDocument.read(agent: agent, gatewayURL: gatewayURL)
            guard !Task.isCancelled else { return }
            document = loaded
        } catch {
            guard !Task.isCancelled else { return }
            failure = error.localizedDescription
        }
    }

    @MainActor private func beginEditing() async {
        guard !isLoading, !isEditing, let agent, let gatewayURL else { return }
        isLoading = true; failure = nil; successMessage = nil
        defer { isLoading = false }
        do {
            let session = try await AgentProfileEditor.load(agent: agent, gatewayURL: gatewayURL)
            guard !Task.isCancelled else { await AgentProfileEditor.discard(session: session); return }
            withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.15)) {
                editSession = session; draft = session.draft; showsJSON = false
                customPermissions = session.permissionOptions.first { $0.id == session.draft.permissionProfileID }?.builtIn == false
            }
        } catch { if !Task.isCancelled { failure = error.localizedDescription } }
    }

    @MainActor private func discardEditing() {
        let previous = editSession
        withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.15)) {
            editSession = nil; draft = nil; failure = nil; customPermissions = false
        }
        if let previous { Task { await AgentProfileEditor.discard(session: previous) } }
    }

    @MainActor private func saveEditing(restartIfRunning: Bool) async {
        guard !isSaving, let session = editSession, let draft, let onSave else { return }
        isSaving = true; failure = nil
        defer { isSaving = false }
        do {
            let message = try await onSave(session, draft, restartIfRunning)
            // A returned message may include a restart failure after a successful
            // save. Only thrown errors leave the draft open as unsaved.
            withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.15)) {
                self.draft = nil; editSession = nil; customPermissions = false
            }
            await AgentProfileEditor.discard(session: session)
            successMessage = message ?? "Profile saved."
            await load()
        } catch { failure = error.localizedDescription }
    }
}
