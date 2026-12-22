import AppKit
import SwiftUI
import CommandsCore

/// A native workspace for following one agent's requests, people, and history.
struct AgentAuditView: View {
    @ObservedObject var model: AgentAuditViewModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @FocusState private var searchFocused: Bool
    @State private var showingWarnings = false
    @State private var showingTimeRanges = false

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            if model.error != nil || model.truncated || !model.warnings.isEmpty { notice }
            HSplitView {
                sidebar.frame(minWidth: 190, idealWidth: 210, maxWidth: 210)
                timeline.frame(minWidth: 360, maxWidth: .infinity)
                inspector.frame(minWidth: 270, idealWidth: 310, maxWidth: 330)
            }
            Divider()
            footer
        }
        .background(CommandsStyle.surface)
        .tint(CommandsStyle.accent)
        .frame(minWidth: 960, minHeight: 580)
        .background {
            Button("Find in audit trail") { searchFocused = true }
                .keyboardShortcut("f", modifiers: .command)
                .frame(width: 0, height: 0).opacity(0).accessibilityHidden(true)
        }
        .task { await model.refresh() }
        .task(id: model.autoRefresh) {
            guard model.autoRefresh else { return }
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(10)) } catch { return }
                guard !Task.isCancelled else { return }
                await model.refresh()
            }
        }
    }

    private var header: some View {
        HStack(alignment: .center, spacing: 15) {
            BrandMark(size: 38)
            VStack(alignment: .leading, spacing: 4) {
                Text("CONVERSATION").font(.system(size: 10, weight: .semibold)).tracking(1.3).foregroundStyle(.secondary)
                Text(model.agentName).font(.system(size: 24, weight: .semibold)).lineLimit(1)
                    .textSelection(.enabled).accessibilityAddTraits(.isHeader)
                HStack(spacing: 7) {
                    Text(model.totalCount == 1 ? "1 message" : "\(model.totalCount.formatted()) messages")
                    Text("·")
                    Text(model.conversationCount == 1 ? "1 conversation" : "\(model.conversationCount.formatted()) conversations")
                    Text("·")
                    Text(model.peopleCountLabel)
                }.font(.system(size: 11)).foregroundStyle(.secondary)
            }
            Spacer(minLength: 20)
            VStack(alignment: .trailing, spacing: 8) {
                Button { Task { await model.refresh() } } label: {
                    HStack(spacing: 6) {
                        if model.isLoading { ProgressView().controlSize(.small).frame(width: 13, height: 13) }
                        else { Image(systemName: "arrow.clockwise").font(.system(size: 11, weight: .medium)) }
                        Text(model.isLoading ? "Refreshing…" : "Refresh")
                    }.frame(minWidth: 78)
                }.controlSize(.regular).disabled(model.isLoading)
                    .keyboardShortcut("r", modifiers: .command)
                    .help("Refresh audit files (⌘R)")
                Label(model.gatewayLabel, systemImage: "network")
                    .font(.system(size: 10)).foregroundStyle(.secondary).lineLimit(1)
                    .truncationMode(.middle).frame(maxWidth: 260, alignment: .trailing)
            }
        }.padding(.horizontal, 22).padding(.vertical, 18)
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            Picker("Browse conversations", selection: $model.browseMode) {
                ForEach(AuditBrowseMode.allCases) { mode in Text(mode.rawValue).tag(mode) }
            }.pickerStyle(.segmented).labelsHidden().padding(12)
            List(selection: facetSelection) {
                Label {
                    HStack {
                        Text("All messages").font(.system(size: 12, weight: .medium)).foregroundStyle(.primary)
                        Spacer()
                        Text(model.totalCount.formatted()).font(.system(size: 10).monospacedDigit()).foregroundStyle(.secondary)
                    }
                } icon: { Image(systemName: "list.bullet.rectangle").font(.system(size: 13)) }
                    .padding(.vertical, 4).tag("__all_messages__")
                Section {
                    ForEach(activeFacets) { facet in
                        AuditFacetRow(facet: facet, mode: model.browseMode).tag(facet.id)
                    }
                } header: {
                    Text(model.browseMode.rawValue.uppercased())
                        .font(.system(size: 9, weight: .semibold)).tracking(0.9).padding(.top, 9)
                }
                if activeFacets.isEmpty {
                    Text(model.browseMode == .conversations ? "No conversations in this view" : "No people in this view")
                        .font(.system(size: 11)).foregroundStyle(.secondary).padding(.vertical, 10)
                        .listRowSeparator(.hidden)
                }
            }.listStyle(.sidebar).scrollContentBackground(.hidden)
                .accessibilityLabel(model.browseMode == .conversations ? "Audit conversations" : "People in the audit trail")
        }.background(CommandsStyle.sidebar)
    }

    private var activeFacets: [AuditFacet] { model.browseMode == .conversations ? model.conversationFacets : model.peopleFacets }

    private var facetSelection: Binding<String?> {
        Binding(get: {
            if model.selectedConversationID == nil && model.selectedPersonID == nil { return "__all_messages__" }
            return model.browseMode == .conversations ? model.selectedConversationID : model.selectedPersonID
        }, set: { value in
            guard let value else { return }
            if value == "__all_messages__" {
                model.selectConversation(nil); model.selectPerson(nil)
            } else if model.browseMode == .conversations { model.selectConversation(value) }
            else { model.selectPerson(value) }
        })
    }

    private var timeline: some View {
        VStack(spacing: 0) {
            timelineControls
            Divider()
            if model.isLoading && model.totalCount == 0 {
                AuditEmptyState(symbol: "clock.arrow.circlepath", title: "Loading messages", detail: "Reading this agent's audit trail.")
            } else if model.filteredRecords.isEmpty {
                VStack(spacing: 12) {
                AuditEmptyState(symbol: model.hasActiveFilters ? "magnifyingglass" : "doc.text",
                        title: model.hasActiveFilters ? "No matching messages" : "No messages yet",
                        detail: model.hasActiveFilters ? "Try another search or clear the filters." : "Conversation prompts, replies, and failed or cancelled turns appear here.")
                    if model.hasActiveFilters { Button("Clear filters") { model.clearFilters() }.padding(.bottom, 36) }
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(selection: $model.selectedRecordID) {
                    ForEach(model.dayGroups) { day in
                        Section {
                            ForEach(day.records) { record in
                                AuditTimelineRow(record: record, selected: model.selectedRecordID == record.id)
                                    .tag(record.id)
                                    .listRowInsets(EdgeInsets(top: 8, leading: 13, bottom: 8, trailing: 13))
                                    .listRowBackground(model.selectedRecordID == record.id ? CommandsStyle.accent.opacity(0.10) : Color.clear)
                                    .contextMenu {
                                        Button("Copy message") { AuditClipboard.copy(record.conversationText ?? record.summary) }
                                        Button("Copy raw JSON") { AuditClipboard.copy(record.rawJSON) }
                                        Button("Copy record ID") { AuditClipboard.copy(record.id) }
                                    }
                            }
                        } header: {
                            Text(day.title).font(.system(size: 10, weight: .semibold)).foregroundStyle(.secondary)
                                .textCase(nil).padding(.top, 8).padding(.bottom, 3)
                        }
                    }
                    if model.canShowMore {
                        HStack {
                            Spacer()
                            Button("Show more messages") { model.showMore() }.buttonStyle(.link)
                            Spacer()
                        }.padding(.vertical, 13).listRowSeparator(.hidden)
                    }
                }.listStyle(.plain).scrollContentBackground(.hidden)
                    .accessibilityLabel("Conversation message timeline")
            }
        }.background(CommandsStyle.surface)
    }

    private var timelineControls: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass").font(.system(size: 12)).foregroundStyle(.secondary)
                TextField(model.truncated ? "Search loaded messages" : "Search conversations", text: $model.query)
                    .textFieldStyle(.plain).font(.system(size: 12)).focused($searchFocused)
                    .accessibilityLabel("Search all loaded audit messages")
                    .onExitCommand { if !model.query.isEmpty { model.query = "" } else { searchFocused = false } }
                if !model.query.isEmpty {
                    Button { model.query = "" } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary) }
                        .buttonStyle(.plain).accessibilityLabel("Clear search")
                } else {
                    Text("⌘F").font(.system(size: 10)).foregroundStyle(.tertiary).accessibilityHidden(true)
                }
            }.padding(.horizontal, 10).padding(.vertical, 9)
                .background(CommandsStyle.muted, in: RoundedRectangle(cornerRadius: 6))
                .overlay { RoundedRectangle(cornerRadius: 6).stroke(searchFocused ? CommandsStyle.accent.opacity(0.7) : Color.clear, lineWidth: 1.5) }
            HStack(spacing: 6) {
                Button { showingTimeRanges = true } label: {
                    HStack(spacing: 10) {
                        Text(model.timeRange.rawValue).font(.system(size: 11))
                        Image(systemName: "chevron.down").font(.system(size: 8, weight: .medium))
                    }.foregroundStyle(.primary).padding(.horizontal, 8).padding(.vertical, 5)
                        .background(CommandsStyle.muted, in: RoundedRectangle(cornerRadius: 4))
                }.buttonStyle(.plain).frame(maxWidth: 125, alignment: .leading)
                    .accessibilityLabel("Time range: \(model.timeRange.rawValue)")
                    .popover(isPresented: $showingTimeRanges, arrowEdge: .bottom) {
                        VStack(alignment: .leading, spacing: 2) {
                            ForEach(AuditTimeRange.allCases) { range in
                                Button { model.timeRange = range; showingTimeRanges = false } label: {
                                    HStack {
                                        Text(range.rawValue)
                                        Spacer()
                                        if model.timeRange == range { Image(systemName: "checkmark").foregroundStyle(CommandsStyle.accent) }
                                    }.font(.system(size: 12)).padding(.horizontal, 9).padding(.vertical, 7).contentShape(Rectangle())
                                }.buttonStyle(.plain)
                            }
                        }.padding(5).frame(width: 165)
                    }
                Spacer(minLength: 4)
                Text(model.matchingCount == 1 ? "1 message" : "\(model.matchingCount.formatted()) messages")
                    .font(.system(size: 10).monospacedDigit()).foregroundStyle(.secondary).lineLimit(1)
                Menu {
                    Button { model.newestFirst = true } label: {
                        HStack { Text("Newest first"); if model.newestFirst { Image(systemName: "checkmark") } }
                    }
                    Button { model.newestFirst = false } label: {
                        HStack { Text("Oldest first"); if !model.newestFirst { Image(systemName: "checkmark") } }
                    }
                } label: { Image(systemName: "arrow.up.arrow.down").font(.system(size: 11)) }
                    .menuIndicator(.hidden).fixedSize().help("Change message order")
                    .accessibilityLabel(model.newestFirst ? "Message order: newest first" : "Message order: oldest first")
            }.controlSize(.small)
            if model.hasActiveFilters {
                HStack(spacing: 7) {
                    if model.selectedConversationID != nil {
                        AuditFilterLabel(title: model.selectedConversationTitle, symbol: "bubble.left.and.bubble.right") {
                            model.selectConversation(nil)
                        }
                    }
                    if model.selectedPersonID != nil {
                        AuditFilterLabel(title: model.selectedPersonTitle, symbol: "person") {
                            model.selectPerson(nil)
                        }
                    }
                    Spacer(minLength: 0)
                    Button("Clear filters") { model.clearFilters() }.buttonStyle(.link).font(.system(size: 10))
                }
            }
        }.padding(13)
    }

    private var inspector: some View {
        VStack(spacing: 0) {
            HStack {
                Text("MESSAGE DETAILS").font(.system(size: 9, weight: .semibold)).tracking(1).foregroundStyle(.secondary)
                Spacer()
                Button { if let record = model.selectedRecord { AuditClipboard.copy(record.conversationText ?? record.summary) } } label: {
                    Image(systemName: "doc.on.doc").font(.system(size: 12))
                }.buttonStyle(.plain).disabled(model.selectedRecord == nil).help("Copy selected message")
                    .accessibilityLabel("Copy selected message")
            }.padding(.horizontal, 18).padding(.vertical, 16)
            Divider()
            if let record = model.selectedRecord {
                AuditMessageInspector(record: record).id(record.id).transition(.opacity)
            } else {
                AuditEmptyState(symbol: "doc.text.magnifyingglass", title: "Select a message",
                                detail: "Read the message and inspect its conversation details.")
            }
        }.background(CommandsStyle.sidebar)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: model.selectedRecordID)
    }

    private var notice: some View {
        HStack(alignment: .center, spacing: 8) {
            Image(systemName: model.error == nil ? "info.circle" : "exclamationmark.triangle")
                .font(.system(size: 12)).foregroundStyle(model.error == nil ? Color.secondary : Color.orange)
            Text(model.error ?? (model.truncated ? "Search covers the loaded messages. Older records remain in the audit files." : "Some audit files could not be read completely."))
                .font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(2)
            Spacer(minLength: 8)
            if model.truncated && model.canLoadOlderHistory {
                Button("Load older messages") { Task { await model.loadOlderHistory() } }
                    .buttonStyle(.link).font(.system(size: 11)).disabled(model.isLoading)
            }
            if !model.warnings.isEmpty {
                Button("Details") { showingWarnings = true }.buttonStyle(.link).font(.system(size: 11))
                    .popover(isPresented: $showingWarnings, arrowEdge: .bottom) {
                        VStack(alignment: .leading, spacing: 12) {
                            Text("Audit file notices").font(.system(size: 14, weight: .semibold))
                            ScrollView {
                                VStack(alignment: .leading, spacing: 12) {
                                    ForEach(Array(model.warnings.enumerated()), id: \.offset) { _, warning in
                                        Text(warning).font(.system(size: 12)).textSelection(.enabled)
                                    }
                                }.frame(maxWidth: .infinity, alignment: .leading)
                            }.frame(maxHeight: 220)
                        }.padding(18).frame(width: 380)
                    }
            }
        }.padding(.horizontal, 22).padding(.vertical, 9).background(CommandsStyle.muted)
    }

    private var footer: some View {
        HStack(spacing: 8) {
            Image(systemName: "doc.text").font(.system(size: 10))
            Text("\(model.sourceCount) audit \(model.sourceCount == 1 ? "source" : "sources")")
            if model.canShowMore { Text("·  \(model.visibleRecords.count.formatted()) of \(model.matchingCount.formatted()) shown") }
            Spacer()
            if let date = model.lastUpdated {
                Text("Updated \(date.formatted(date: .omitted, time: .shortened))")
            }
            Toggle("Auto-refresh", isOn: $model.autoRefresh).toggleStyle(.checkbox).fixedSize()
                .help("Refresh the audit trail every 10 seconds")
        }.font(.system(size: 10)).foregroundStyle(.secondary)
            .padding(.horizontal, 17).padding(.vertical, 9).background(CommandsStyle.sidebar)
    }
}

private struct AuditFacetRow: View {
    let facet: AuditFacet
    let mode: AuditBrowseMode
    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: mode == .people ? (facet.id == "__unattributed__" ? "questionmark.circle" : "person.crop.circle") : "bubble.left.and.bubble.right")
                .font(.system(size: 12)).foregroundStyle(.secondary).frame(width: 16).padding(.top, 2)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 5) {
                    Text(facet.title).font(.system(size: 12, weight: .medium)).foregroundStyle(.primary).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 0)
                    Text(facet.count.formatted()).font(.system(size: 10).monospacedDigit()).foregroundStyle(.secondary)
                }
                Text(facet.subtitle).font(.system(size: 10)).foregroundStyle(.secondary).lineLimit(2)
            }
        }.padding(.vertical, 5).accessibilityElement(children: .combine)
    }
}

private struct AuditTimelineRow: View {
    let record: AgentAuditRecord
    let selected: Bool
    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: record.category.systemImage)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(record.category == .errors ? Color.red : (selected ? CommandsStyle.accent : Color.secondary))
                .frame(width: 23, height: 24)
            VStack(alignment: .leading, spacing: 5) {
                HStack(alignment: .firstTextBaseline, spacing: 9) {
                    Text(record.title).font(.system(size: 12, weight: .semibold)).lineLimit(1)
                    Spacer(minLength: 0)
                    Text(record.date?.formatted(date: .omitted, time: .standard) ?? "—")
                        .font(.system(size: 10).monospacedDigit()).foregroundStyle(.secondary).fixedSize()
                }
                if !record.summary.isEmpty {
                    Text(record.summary).font(.system(size: 11)).foregroundStyle(.secondary)
                        .lineLimit(2).frame(maxWidth: .infinity, alignment: .leading)
                }
                HStack(spacing: 5) {
                    Image(systemName: record.personID == nil && record.personEmail == nil && record.personName == nil
                          ? "questionmark.circle" : "person")
                        .font(.system(size: 8))
                    Text(record.personName ?? record.personEmail ?? record.personID ?? "Not recorded")
                        .font(.system(size: 10)).lineLimit(1)
                }.foregroundStyle(.secondary)
            }
        }.contentShape(Rectangle()).accessibilityElement(children: .combine)
    }
}

private struct AuditMessageInspector: View {
    let record: AgentAuditRecord
    @State private var technicalExpanded = false
    @State private var rawExpanded = false
    private var detailFields: [AgentAuditField] {
        let metadata: Set<String> = ["event", "kind", "type", "timestamp", "at", "session_id", "sessionId", "conversation_id", "conversationId", "requester_uid", "requester_email", "requester_display_name"]
        return record.fields.filter { !metadata.contains($0.name) }
    }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 10) {
                    Text(record.title).font(.system(size: 19, weight: .semibold)).fixedSize(horizontal: false, vertical: true)
                    Text(record.conversationText ?? record.summary)
                        .font(.system(size: 13)).fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                Divider()
                VStack(alignment: .leading, spacing: 14) {
                    AuditDetailField(name: "Time", value: record.date?.formatted(date: .abbreviated, time: .standard) ?? record.timestamp)
                    AuditDetailField(name: "Person", value: record.personName ?? record.personEmail ?? record.personID ?? "Person not recorded")
                    if let email = record.personEmail, email != record.personName {
                        AuditDetailField(name: "Email", value: email)
                    }
                }
                Divider()
                DisclosureGroup(isExpanded: $technicalExpanded) {
                    VStack(alignment: .leading, spacing: 14) {
                        AuditDetailField(name: "Record type", value: record.kind, monospaced: true)
                        if !record.timestamp.isEmpty { AuditDetailField(name: "Timestamp", value: record.timestamp, monospaced: true) }
                        if let id = record.personID { AuditDetailField(name: "Person ID", value: id, monospaced: true) }
                        if let id = record.conversationID { AuditDetailField(name: "Conversation ID", value: id, monospaced: true) }
                        if let id = record.sessionID { AuditDetailField(name: "Session ID", value: id, monospaced: true) }
                        AuditDetailField(name: "Source", value: record.sourceTitle)
                        ForEach(detailFields) { field in
                            AuditDetailField(name: field.name.replacingOccurrences(of: "_", with: " ").capitalized,
                                value: field.value, monospaced: field.value.hasPrefix("{") || field.value.hasPrefix("[") || field.name.hasSuffix("_id"))
                        }
                    }.padding(.top, 10)
                } label: { Text("Technical details").font(.system(size: 11, weight: .medium)) }
                DisclosureGroup(isExpanded: $rawExpanded) {
                    VStack(alignment: .leading, spacing: 9) {
                        HStack {
                            Spacer()
                            Button("Copy JSON") { AuditClipboard.copy(record.rawJSON) }.buttonStyle(.link).font(.system(size: 10))
                        }
                        Text(record.rawJSON).font(.system(size: 10, design: .monospaced))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(10).background(CommandsStyle.muted, in: RoundedRectangle(cornerRadius: 5))
                    }.padding(.top, 8)
                } label: { Text("Raw audit JSON").font(.system(size: 11, weight: .medium)) }
            }.padding(18).frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled)
        }.accessibilityLabel("Selected message details")
    }
}

private struct AuditDetailField: View {
    let name: String
    let value: String
    var monospaced = false
    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(name).font(.system(size: 10, weight: .medium)).foregroundStyle(.secondary)
            Text(value.isEmpty ? "—" : value)
                .font(.system(size: 12, design: monospaced ? .monospaced : .default))
                .fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
        }.textSelection(.enabled)
    }
}

private struct AuditFilterLabel: View {
    let title: String
    let symbol: String
    let clear: () -> Void
    var body: some View {
        HStack(spacing: 5) {
            Image(systemName: symbol).font(.system(size: 9))
            Text(title).font(.system(size: 10)).lineLimit(1).truncationMode(.middle)
            Button(action: clear) { Image(systemName: "xmark").font(.system(size: 8, weight: .semibold)) }
                .buttonStyle(.plain).accessibilityLabel("Clear \(title) filter")
        }.foregroundStyle(CommandsStyle.accent).padding(.horizontal, 7).padding(.vertical, 5)
            .background(CommandsStyle.accent.opacity(0.08), in: RoundedRectangle(cornerRadius: 4))
    }
}

private struct AuditEmptyState: View {
    let symbol: String
    let title: String
    let detail: String
    var body: some View {
        VStack(spacing: 9) {
            Image(systemName: symbol).font(.system(size: 27, weight: .light)).foregroundStyle(.tertiary).padding(.bottom, 3)
            Text(title).font(.system(size: 13, weight: .medium))
            Text(detail).font(.system(size: 11)).foregroundStyle(.secondary).multilineTextAlignment(.center).frame(maxWidth: 230)
        }.padding(22).frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

@MainActor private enum AuditClipboard {
    static func copy(_ value: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
    }
}

#if DEBUG
/// Synthetic, read-only data for Xcode previews and offscreen appearance checks.
enum AgentAuditPreview {
    @MainActor static func model() -> AgentAuditViewModel {
        let samples: [(kind: String, text: String)] = [
            ("conversation.turn_committed", "The proposals differ most in delivery time and ongoing cost.\n\nNorthstar can deliver in June and has the lowest annual fee. Cedar includes migration support, but its export format needs confirmation. Harbor offers the shortest contract.\n\nBefore choosing, ask Cedar for a sample export and confirm Northstar’s support response time."),
            ("session.message.received", "Compare the three vendor proposals. Focus on delivery dates, ongoing cost, and data export."),
            ("conversation.turn_failed", "The provider connection timed out. No completed response was recorded."),
            ("session.message.received", "Summarize this week's decisions and list what still needs an owner."),
            ("request.cancelled", "Cancelled by the requester."),
            ("session.message.received", "Draft the project update for Friday.")
        ]
        let records = samples.enumerated().map { index, sample in
            let date = Date().addingTimeInterval(index < 2 ? -Double(index * 32 + 120) : -Double(86400 + index * 90))
            let prompt = sample.kind == "session.message.received"
            let person = index < 2 ? "Maya Chen" : "Alex Rivera"
            let personID = index < 2 ? "person_maya" : "person_alex"
            let email = index < 2 ? "maya@example.test" : "alex@example.test"
            let conversationID = ["conv_vendor-comparison", "conv_weekly-summary", "conv_project-update"][index / 2]
            let sessionID = prompt ? "ses_preview-\(index / 2)" : nil
            let timestamp = ISO8601DateFormatter().string(from: date)
            let field = prompt ? "prompt" : sample.kind == "conversation.turn_committed" ? "result" : "error"
            var raw: [String: String] = ["event": sample.kind, "at": timestamp, "device_id": "preview-research",
                                       "conversation_id": conversationID, "requester_uid": personID, field: sample.text]
            if let sessionID { raw["session_id"] = sessionID }
            let json = (try? JSONSerialization.data(withJSONObject: raw, options: [.prettyPrinted, .sortedKeys]))
                .flatMap { String(data: $0, encoding: .utf8) } ?? "{}"
            return AgentAuditRecord(id: "preview-\(index)", date: date, timestamp: timestamp, kind: sample.kind,
                title: prompt ? "User message" : "Assistant", summary: sample.text, sessionID: sessionID,
                conversationID: conversationID, personID: personID, personName: person, personEmail: email,
                category: field == "error" ? .errors : .requests, sourceID: "native-runtime", sourceTitle: "Native runtime",
                fields: [.init(name: field, value: sample.text)], rawJSON: json)
        }
        let model = AgentAuditViewModel(agentID: "preview-research", agentName: "Research assistant",
            gatewayLabel: "api.commands.com", sources: [], snapshot: AgentAuditSnapshot(records: records, sourceCount: 1))
        model.selectedRecordID = "preview-0"
        return model
    }
}
#endif
