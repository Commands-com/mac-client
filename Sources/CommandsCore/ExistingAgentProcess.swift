import Darwin
import Foundation

/// Controls only a verified desktop launcher for the selected local profile.
/// A gateway device ID or an unverified PID is never sufficient to send a signal.
public enum ExistingAgentProcess {
    public static func isRunning(agent: LocalAgent) throws -> Bool {
        do { return try verifiedProcess(agent: agent) != nil }
        catch is StaleMarker { return false }
    }
    private struct StaleMarker: Error, LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    public static func stop(agent: LocalAgent) async throws {
        try await stop(agent: agent, timeoutSeconds: 8)
    }

    static func stop(agent: LocalAgent, timeoutSeconds: Double) async throws {
        try Task.checkCancellation()
        guard let original = try verifiedProcess(agent: agent) else {
            throw CommandsError("This agent is not running from this local profile. If it is online, stop it on its host.")
        }
        // Check both the marker and the process again immediately before signaling.
        // In particular, never signal a PID that has been reused since inspection.
        guard let current = try verifiedProcess(agent: agent), current == original else {
            throw CommandsError("The agent runtime changed while stopping. Refresh the agent list and try again.")
        }
        guard Darwin.kill(current.pid, SIGTERM) == 0 else {
            if errno == ESRCH { return }
            throw CommandsError("The existing agent could not be stopped. Stop it in its original host application.")
        }
        let deadline = ContinuousClock.now.advanced(by: .milliseconds(Int64(max(0, timeoutSeconds) * 1000)))
        repeat {
            try Task.checkCancellation()
            do {
                guard let process = try processIdentity(pid: current.pid), process == current.identity else { return }
            } catch {
                // macOS can temporarily stop exposing BSD metadata while a
                // signaled process is being reaped. Keep waiting; this does
                // not authorize another signal or report a successful stop.
            }
            try await Task.sleep(for: .milliseconds(100))
        } while ContinuousClock.now < deadline
        guard let process = try processIdentity(pid: current.pid), process == current.identity else { return }
        throw CommandsError("The existing agent is still stopping. Wait for its current work to finish or stop it in its original host application.")
    }

    private struct Identity: Equatable {
        let seconds: UInt64
        let microseconds: UInt64
        let userID: uid_t
        let realUserID: uid_t
    }

    private struct VerifiedProcess: Equatable {
        let pid: pid_t
        let identity: Identity
        let token: String
        let profileID: String
        let agentRoot: String
        let markerStartedAt: String
    }

    private static func verifiedProcess(agent: LocalAgent) throws -> VerifiedProcess? {
        guard agent.usesExistingIdentity, !agent.sourceProfilePath.isEmpty else {
            throw CommandsError("This agent does not reference an existing local profile.")
        }
        let profileURL = URL(fileURLWithPath: (agent.sourceProfilePath as NSString).expandingTildeInPath).standardizedFileURL
        let root = profileURL.deletingLastPathComponent()
        let markerURL = root.appendingPathComponent("runtime-marker.json")
        var markerInfo = stat()
        guard lstat(markerURL.path, &markerInfo) == 0 else {
            if errno == ENOENT { return nil }
            throw CommandsError("The existing runtime marker cannot be read.")
        }
        guard markerInfo.st_uid == getuid(), markerInfo.st_mode & S_IFMT == S_IFREG else {
            throw CommandsError("The existing runtime marker is not a regular file owned by this macOS account.")
        }
        let fd = open(markerURL.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw CommandsError("The existing runtime marker cannot be read.") }
        defer { close(fd) }
        let markerData = try NativeFileIO.read(fd: fd, maxBytes: 64 * 1024)
        guard let marker = (try? NativeJSON.parse(markerData)) as? [String: Any] else {
            throw StaleMarker(message: "The existing runtime marker is incomplete or invalid.")
        }
        guard let rawPID = marker["pid"] as? NSNumber,
              CFGetTypeID(rawPID) != CFBooleanGetTypeID(),
              let pid = pid_t(exactly: rawPID.doubleValue), pid > 1, pid != getpid() else {
            throw StaleMarker(message: "The existing runtime marker has an invalid process identifier.")
        }
        guard let identity = try processIdentity(pid: pid) else { return nil }
        guard identity.userID == geteuid(), identity.realUserID == getuid() else {
            throw CommandsError("The existing runtime belongs to another macOS account.")
        }
        let profile = try NativeFileIO.readObject(profileURL, maxBytes: 1_048_576)
        let configURL = root.appendingPathComponent(".commands-com/config.json")
        let config = FileManager.default.fileExists(atPath: configURL.path)
            ? try NativeFileIO.readObject(configURL, maxBytes: 1_048_576) : [:]
        let profileDeviceID = nonempty(profile["deviceId"])
        let configDeviceID = nonempty(config["deviceId"])
        guard let profileID = marker["profileId"] as? String, !profileID.isEmpty,
              profileID == root.lastPathComponent,
              profile["id"] == nil || profile["id"] as? String == profileID,
              (profileDeviceID ?? configDeviceID) == agent.id,
              configDeviceID == nil || configDeviceID == agent.id else {
            throw StaleMarker(message: "The existing runtime marker does not belong to this agent profile.")
        }
        guard let token = marker["runtimeToken"] as? String,
              token.range(of: "^[0-9a-fA-F]{32}$", options: .regularExpression) != nil,
              let agentRoot = marker["agentRoot"] as? String, agentRoot.hasPrefix("/"),
              let startedAt = marker["startedAt"] as? String, let started = parseDate(startedAt) else {
            throw StaleMarker(message: "The existing runtime marker does not contain a verifiable process identity.")
        }
        let processTime = Double(identity.seconds) + Double(identity.microseconds) / 1_000_000
        guard abs(processTime - started.timeIntervalSince1970) <= 10 else {
            throw StaleMarker(message: "The existing runtime marker refers to a different process lifetime.")
        }
        let arguments = try processArguments(pid: pid)
        guard argument("--desktop-runtime-token", in: arguments) == token,
              argument("--desktop-profile-id", in: arguments) == profileID,
              argument("--desktop-agent-root", in: arguments) == agentRoot,
              hasLauncherSignature(arguments, root: agentRoot) else {
            throw StaleMarker(message: "The existing runtime process does not match this agent.")
        }
        guard let finalIdentity = try processIdentity(pid: pid) else { return nil }
        guard finalIdentity == identity else {
            throw CommandsError("The existing runtime process changed during verification. Refresh the agent list.")
        }
        return VerifiedProcess(pid: pid, identity: identity, token: token, profileID: profileID,
                               agentRoot: agentRoot, markerStartedAt: startedAt)
    }

    private static func parseDate(_ text: String) -> Date? {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let value = formatter.date(from: text) { return value }
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.date(from: text)
    }

    private static func nonempty(_ raw: Any?) -> String? {
        guard let value = raw as? String else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    /// Only the exact identity flags appended by the desktop launcher qualify.
    /// Duplicate flags, including a conflicting earlier value, fail verification.
    static func argument(_ flag: String, in arguments: [String]) -> String? {
        var values: [String] = []
        for (index, value) in arguments.enumerated() {
            if value == flag {
                guard index + 1 < arguments.count else { return nil }
                values.append(arguments[index + 1])
            } else if value.hasPrefix(flag + "=") {
                values.append(String(value.dropFirst(flag.count + 1)))
            }
        }
        return values.count == 1 ? values[0] : nil
    }

    private static func hasLauncherSignature(_ arguments: [String], root: String) -> Bool {
        let rootURL = URL(fileURLWithPath: root).standardizedFileURL
        for (index, value) in arguments.enumerated() where value.hasPrefix("/") {
            let candidate = URL(fileURLWithPath: value).standardizedFileURL
            if ["start-agent.mjs", "start-agent.sh"].contains(candidate.lastPathComponent),
               candidate.deletingLastPathComponent().path == rootURL.path { return true }
            if candidate.lastPathComponent == "index.js", candidate.path.hasPrefix(rootURL.path + "/"),
               index + 1 < arguments.count, arguments[index + 1] == "start" { return true }
        }
        return false
    }

    private static func processIdentity(pid: pid_t) throws -> Identity? {
        var info = proc_bsdinfo()
        let size = MemoryLayout<proc_bsdinfo>.size
        errno = 0
        let count = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, Int32(size))
        let lookupError = errno
        guard count == size else {
            if lookupError == ESRCH { return nil }
            if Darwin.kill(pid, 0) == -1, errno == ESRCH { return nil }
            throw CommandsError("macOS did not allow verification of the existing agent process.")
        }
        if info.pbi_status == SZOMB { return nil }
        return Identity(seconds: info.pbi_start_tvsec, microseconds: info.pbi_start_tvusec,
                        userID: info.pbi_uid, realUserID: info.pbi_ruid)
    }

    private static func processArguments(pid: pid_t) throws -> [String] {
        try readArgumentsWithRetry(read: { readArgumentBytes(pid: pid) })
    }

    struct ArgumentReadError: Error { let code: Int32 }

    /// A process that is between exec images can briefly reject KERN_PROCARGS2
    /// with EINVAL. Retry that state only; ownership, birth time, launcher path,
    /// and identity flags still must all pass before a process can be signaled.
    static func readArgumentsWithRetry(
        read: () -> Result<[UInt8], ArgumentReadError>,
        pause: () -> Void = { usleep(10_000) }
    ) throws -> [String] {
        for attempt in 0..<6 {
            switch read() {
            case .success(let bytes): return try decodeArguments(bytes)
            case .failure(let error) where error.code == EINVAL && attempt < 5:
                pause()
            case .failure:
                throw CommandsError("macOS did not allow reading the existing agent's process identity. Wait for it to finish starting and try again.")
            }
        }
        throw CommandsError("The existing agent's process identity is unavailable.")
    }

    private static func readArgumentBytes(pid: pid_t) -> Result<[UInt8], ArgumentReadError> {
        var mib = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, UInt32(mib.count), nil, &size, nil, 0) == 0 else {
            return .failure(ArgumentReadError(code: errno))
        }
        guard size >= 4, size <= 4 * 1024 * 1024 else {
            return .failure(ArgumentReadError(code: EOVERFLOW))
        }
        var bytes = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, UInt32(mib.count), &bytes, &size, nil, 0) == 0 else {
            return .failure(ArgumentReadError(code: errno))
        }
        return .success(Array(bytes.prefix(size)))
    }

    static func decodeArguments(_ bytes: [UInt8]) throws -> [String] {
        guard bytes.count >= MemoryLayout<Int32>.size else { throw CommandsError("Invalid native process arguments.") }
        let count = bytes.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }
        guard count > 0, count <= 16_384 else { throw CommandsError("Invalid native process argument count.") }
        var cursor = MemoryLayout<Int32>.size
        // KERN_PROCARGS2 starts with argc, executable path, NUL padding, then argv.
        guard let executableEnd = bytes[cursor...].firstIndex(of: 0) else { throw CommandsError("Invalid native process arguments.") }
        cursor = executableEnd + 1
        while cursor < bytes.count && bytes[cursor] == 0 { cursor += 1 }
        var arguments: [String] = []
        for _ in 0..<count {
            guard cursor < bytes.count, let end = bytes[cursor...].firstIndex(of: 0),
                  let value = String(bytes: bytes[cursor..<end], encoding: .utf8) else {
                throw CommandsError("Invalid native process arguments.")
            }
            arguments.append(value); cursor = end + 1
        }
        // Deliberately do not decode or retain the process's environment secrets.
        return arguments
    }
}
