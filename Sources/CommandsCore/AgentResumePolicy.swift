import Foundation

/// Selects unattended starts from a fresh gateway snapshot. Saved intent alone
/// never authorizes a remote, unowned, online, or already managed agent.
public enum AgentResumePolicy {
    public static func candidates(savedIDs: Set<String>, localAgents: [LocalAgent], devices: [SharedAgent],
                                  managedIDs: Set<String>, pendingIDs: Set<String>) -> [LocalAgent] {
        let devicesByID = Dictionary(grouping: devices, by: \.id)
        var seen = Set<String>()
        return localAgents.filter { agent in
            guard savedIDs.contains(agent.id), !managedIDs.contains(agent.id), !pendingIDs.contains(agent.id),
                  let matches = devicesByID[agent.id],
                  matches.allSatisfy({ $0.isOwned && $0.status == "offline" }),
                  seen.insert(agent.id).inserted else { return false }
            return true
        }.sorted { lhs, rhs in
            let order = lhs.name.localizedStandardCompare(rhs.name)
            return order == .orderedSame ? lhs.id < rhs.id : order == .orderedAscending
        }
    }
}
