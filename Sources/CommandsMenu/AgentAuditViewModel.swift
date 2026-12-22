import Foundation
import SwiftUI
import CommandsCore

enum AuditBrowseMode: String, CaseIterable, Identifiable {
    case conversations = "Conversations", people = "People"
    var id: String { rawValue }
}

enum AuditTimeRange: String, CaseIterable, Identifiable {
    case all = "All time", today = "Today", week = "Last 7 days", month = "Last 30 days"
    var id: String { rawValue }
    func startDate(now: Date = Date()) -> Date? {
        switch self {
        case .all: return nil
        case .today: return Calendar.current.startOfDay(for: now)
        case .week: return Calendar.current.date(byAdding: .day, value: -7, to: now)
        case .month: return Calendar.current.date(byAdding: .day, value: -30, to: now)
        }
    }
}

struct AuditFacet: Identifiable, Sendable {
    let id: String
    let title: String
    let subtitle: String
    let count: Int
    let lastDate: Date?
}

struct AuditDayGroup: Identifiable {
    let id: String
    let title: String
    let records: [AgentAuditRecord]
}

@MainActor
final class AgentAuditViewModel: ObservableObject {
    let agentID: String
    let agentName: String
    let gatewayLabel: String
    private let sources: [AgentAuditSource]
    private var reader: AgentAuditReader
    private var historyWindow = 16
    private let isPreview: Bool
    private var searchText: [String: String] = [:]
    private var recordOrder: [String: Int] = [:]
    private var conversationTitles: [String: String] = [:]
    private var personTitles: [String: String] = [:]
    private var displayLimit = 500
    private var filterTask: Task<Void, Never>?
    private var filterGeneration = UUID()

    @Published var query = "" { didSet { refilter(resetLimit: true) } }
    @Published var browseMode: AuditBrowseMode = .conversations
    @Published var selectedConversationID: String? { didSet { refilter(resetLimit: true) } }
    @Published var selectedPersonID: String? { didSet { refilter(resetLimit: true) } }
    @Published var timeRange: AuditTimeRange = .all { didSet { refilter(resetLimit: true) } }
    @Published var newestFirst = true { didSet { refilter(resetLimit: true) } }
    @Published var selectedRecordID: String?
    @Published var autoRefresh = false
    @Published private(set) var isLoading = false
    @Published private(set) var error: String?
    @Published private(set) var lastUpdated: Date?
    @Published private(set) var warnings: [String] = []
    @Published private(set) var truncated = false
    @Published private(set) var sourceCount = 0
    @Published private(set) var records: [AgentAuditRecord] = []
    @Published private(set) var filteredRecords: [AgentAuditRecord] = []
    @Published private(set) var visibleRecords: [AgentAuditRecord] = []
    @Published private(set) var dayGroups: [AuditDayGroup] = []
    @Published private(set) var conversationFacets: [AuditFacet] = []
    @Published private(set) var peopleFacets: [AuditFacet] = []

    var selectedRecord: AgentAuditRecord? { filteredRecords.first { $0.id == selectedRecordID } }
    var totalCount: Int { records.count }
    var matchingCount: Int { filteredRecords.count }
    var conversationCount: Int {
        Set(records.filter { $0.conversationID != nil || $0.sessionID != nil }.map(Self.conversationKey)).count
    }
    var peopleCount: Int { Set(records.map(Self.personKey).filter { $0 != "__unattributed__" }).count }
    var peopleCountLabel: String { peopleCount == 1 ? "1 person" : "\(peopleCount.formatted()) people" }
    var selectedConversationTitle: String { selectedConversationID.flatMap { conversationTitles[$0] } ?? "Conversation" }
    var selectedPersonTitle: String { selectedPersonID.flatMap { personTitles[$0] } ?? "Person" }
    var hasActiveFilters: Bool {
        !query.isEmpty || selectedConversationID != nil || selectedPersonID != nil || timeRange != .all
    }
    var canShowMore: Bool { visibleRecords.count < filteredRecords.count }
    var canLoadOlderHistory: Bool { truncated && historyWindow < 64 && !isPreview }

    init(agentID: String, agentName: String, gatewayLabel: String, sources: [AgentAuditSource],
         reader: AgentAuditReader = AgentAuditReader(), snapshot: AgentAuditSnapshot? = nil) {
        self.agentID = agentID; self.agentName = agentName; self.gatewayLabel = gatewayLabel
        self.sources = sources; self.reader = reader; isPreview = snapshot != nil
        if let snapshot { apply(snapshot) }
    }

    func refresh() async {
        guard !isPreview, !isLoading else { return }
        isLoading = true; error = nil
        defer { isLoading = false }
        do {
            let snapshot = try await reader.read(sources: sources, agentID: agentID)
            let preparation = Task.detached(priority: .userInitiated) { Self.prepare(snapshot) }
            let presentation = await withTaskCancellationHandler { await preparation.value } onCancel: { preparation.cancel() }
            guard !Task.isCancelled else { return }
            apply(presentation)
        } catch {
            if !Task.isCancelled { self.error = error.localizedDescription }
        }
    }

    func selectConversation(_ id: String?) { selectedConversationID = id }
    func selectPerson(_ id: String?) { selectedPersonID = id }
    func clearFilters() {
        query = ""; timeRange = .all
        selectedConversationID = nil; selectedPersonID = nil
    }
    func showMore() { displayLimit += 500; updateVisibleRecords() }
    func loadOlderHistory() async {
        guard canLoadOlderHistory, !isLoading else { return }
        historyWindow += 16
        reader = AgentAuditReader(maxBytesPerSource: historyWindow * 1024 * 1024, maxRecords: historyWindow / 16 * 20_000)
        await refresh()
    }

    private func apply(_ snapshot: AgentAuditSnapshot) {
        apply(Self.prepare(snapshot)) // Synchronous only for injected previews.
    }

    private struct Presentation: Sendable {
        let snapshot: AgentAuditSnapshot
        let records: [AgentAuditRecord]
        let order: [String: Int]
        let conversationTitles: [String: String]
        let personTitles: [String: String]
        let searchText: [String: String]
    }

    nonisolated private static func prepare(_ snapshot: AgentAuditSnapshot) -> Presentation {
        let records = AgentAuditConversation.records(from: snapshot.records)
        let order = Dictionary(uniqueKeysWithValues: records.enumerated().map { ($0.element.id, $0.offset) })
        let conversations = Dictionary(uniqueKeysWithValues: makeFacets(records, conversations: true).map { ($0.id, $0.title) })
        let people = Dictionary(uniqueKeysWithValues: makeFacets(records, conversations: false).map { ($0.id, $0.title) })
        let search = Dictionary(uniqueKeysWithValues: records.map { record in
            let values = [record.title, record.summary, record.conversationText ?? "", record.kind, record.timestamp,
                          record.personID ?? "", record.personName ?? "", record.personEmail ?? "",
                          record.sessionID ?? "", record.conversationID ?? ""]
            return (record.id, Self.normalized(values.joined(separator: " ")))
        })
        return Presentation(snapshot: snapshot, records: records, order: order,
            conversationTitles: conversations, personTitles: people, searchText: search)
    }

    private func apply(_ presentation: Presentation) {
        records = presentation.records; warnings = presentation.snapshot.warnings
        recordOrder = presentation.order; conversationTitles = presentation.conversationTitles
        personTitles = presentation.personTitles; searchText = presentation.searchText
        truncated = presentation.snapshot.truncated; sourceCount = presentation.snapshot.sourceCount
        lastUpdated = Date()
        refilter(resetLimit: false)
    }

    private func refilter(resetLimit: Bool) {
        if resetLimit { displayLimit = 500 }
        filterTask?.cancel()
        let generation = UUID(); filterGeneration = generation
        let terms = Self.normalized(query).split(whereSeparator: \.isWhitespace).map(String.init)
        let since = timeRange.startDate()
        let records = records, searchText = searchText, order = recordOrder
        let conversation = selectedConversationID, person = selectedPersonID, newest = newestFirst
        if records.count < 1000 {
            applyFilter(Self.filter(records: records, searchText: searchText, order: order, terms: terms,
                since: since, conversation: conversation, person: person, newest: newest))
            return
        }
        // Coalesce typing and keep whole-log filtering/facet construction off
        // the main actor. A stale computation can never replace newer input.
        filterTask = Task { [weak self] in
            do { try await Task.sleep(for: .milliseconds(150)) } catch { return }
            let worker = Task.detached(priority: .userInitiated) {
                Self.filter(records: records, searchText: searchText, order: order, terms: terms,
                    since: since, conversation: conversation, person: person, newest: newest)
            }
            let result = await withTaskCancellationHandler { await worker.value } onCancel: { worker.cancel() }
            guard !Task.isCancelled, let self, self.filterGeneration == generation else { return }
            self.applyFilter(result)
        }
    }

    func waitForPendingFiltering() async { await filterTask?.value }

    private struct FilterResult: Sendable {
        let records: [AgentAuditRecord]
        let conversations: [AuditFacet]
        let people: [AuditFacet]
    }

    nonisolated private static func filter(records: [AgentAuditRecord], searchText: [String: String],
        order: [String: Int], terms: [String], since: Date?,
        conversation: String?, person: String?, newest: Bool) -> FilterResult {
        let base = records.filter { record in
            !Task.isCancelled &&
            (since == nil || record.date.map { $0 >= since! } == true) &&
            terms.allSatisfy { searchText[record.id, default: ""].contains($0) }
        }
        let conversations = makeFacets(base.filter { person == nil || Self.personKey($0) == person }, conversations: true)
        let people = makeFacets(base.filter { conversation == nil || Self.conversationKey($0) == conversation }, conversations: false)
        let filtered = base.filter {
            (conversation == nil || Self.conversationKey($0) == conversation) &&
            (person == nil || Self.personKey($0) == person)
        }.sorted {
            if $0.date != $1.date {
                guard let lhs = $0.date else { return false }
                guard let rhs = $1.date else { return true }
                return newest ? lhs > rhs : lhs < rhs
            }
            // The reader orders equal timestamps by source and numeric file
            // offset. IDs contain unpadded offsets and cannot be sorted as text.
            let lhs = order[$0.id, default: 0], rhs = order[$1.id, default: 0]
            return newest ? lhs < rhs : lhs > rhs
        }
        return FilterResult(records: filtered, conversations: conversations, people: people)
    }

    private func applyFilter(_ result: FilterResult) {
        filteredRecords = result.records; conversationFacets = result.conversations; peopleFacets = result.people
        if !filteredRecords.contains(where: { $0.id == selectedRecordID }) {
            selectedRecordID = filteredRecords.first?.id
        }
        updateVisibleRecords()
    }

    private func updateVisibleRecords() {
        visibleRecords = Array(filteredRecords.prefix(displayLimit))
        var groups: [(id: String, title: String, records: [AgentAuditRecord])] = []
        let formatter = DateFormatter(); formatter.dateStyle = .full; formatter.timeStyle = .none
        for record in visibleRecords {
            let day = record.date.map { Calendar.current.startOfDay(for: $0) }
            let id = day.map { String($0.timeIntervalSince1970) } ?? "undated"
            let title = day.map { formatter.string(from: $0) } ?? "Time not recorded"
            if groups.last?.id == id { groups[groups.count - 1].records.append(record) }
            else { groups.append((id, title, [record])) }
        }
        dayGroups = groups.map { AuditDayGroup(id: $0.id, title: $0.title, records: $0.records) }
    }

    nonisolated private static func makeFacets(_ input: [AgentAuditRecord], conversations: Bool) -> [AuditFacet] {
        Dictionary(grouping: input, by: conversations ? Self.conversationKey : Self.personKey).map { key, messages in
            let lastDate = messages.compactMap(\.date).max()
            if conversations {
                // The journal can timestamp several turns within one second.
                // Within this source, file order identifies the first prompt.
                let chronological = messages.sorted {
                    if $0.date == $1.date { return ($0.sourceOffset ?? 0) < ($1.sourceOffset ?? 0) }
                    return ($0.date ?? .distantPast) < ($1.date ?? .distantPast)
                }
                let firstPrompt = chronological.first {
                    ["session.message.received", "request.started"].contains($0.kind) && !$0.summary.isEmpty
                }
                let conversationLabel = messages.first?.conversationID ?? messages.first?.sessionID
                let title = conversationLabel.map { id in
                    firstPrompt.map { String($0.summary.prefix(90)) } ?? "Conversation \(id.prefix(12))"
                } ?? "Conversation not recorded"
                // Display-name availability can vary between a prompt and its
                // terminal reply. Count identities, then select their labels.
                let people = Dictionary(grouping: messages, by: Self.personKey).filter { $0.key != "__unattributed__" }
                let person = people.first.map { Self.personLabel($0.value, fallback: $0.key) }
                let subtitle = conversationLabel == nil ? (messages.first?.sourceTitle ?? "Source not recorded") :
                    people.isEmpty ? "Person not recorded" : people.count == 1 ? person! : "\(people.count) people"
                return AuditFacet(id: key, title: title, subtitle: subtitle, count: messages.count, lastDate: lastDate)
            }
            let email = messages.compactMap(\.personEmail).first
            let fallback = key == "__unattributed__" ? "Not recorded" : key
            let subtitle = key == "__unattributed__" ? "No person in the audit record" : "Recorded participant"
            return AuditFacet(id: key, title: personLabel(messages, fallback: fallback),
                              subtitle: email ?? subtitle,
                              count: messages.count, lastDate: lastDate)
        }.sorted {
            if conversations, $0.lastDate != $1.lastDate { return ($0.lastDate ?? .distantPast) > ($1.lastDate ?? .distantPast) }
            return $0.title.localizedStandardCompare($1.title) == .orderedAscending
        }
    }

    nonisolated static func conversationKey(_ record: AgentAuditRecord) -> String {
        if let id = record.conversationID { return "\(record.sourceID):conversation:\(id)" }
        if let id = record.sessionID { return "\(record.sourceID):session:\(id)" }
        return "\(record.sourceID):unattributed"
    }
    nonisolated static func personKey(_ record: AgentAuditRecord) -> String {
        record.personID ?? record.personEmail?.lowercased() ?? record.personName ?? "__unattributed__"
    }
    nonisolated private static func personLabel(_ records: [AgentAuditRecord], fallback: String) -> String {
        records.compactMap(\.personName).first ?? records.compactMap(\.personEmail).first ?? fallback
    }
    nonisolated private static func normalized(_ text: String) -> String {
        text.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)
    }
}
