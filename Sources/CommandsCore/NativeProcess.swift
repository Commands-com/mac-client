import Foundation
import Darwin

struct NativeProcessResult: Sendable {
    let output: Data
    let errorOutput: Data
    let status: Int32
}

/// Serial writes keep permission replies intact while a provider is streaming stdout.
final class NativeProcessInput: @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.commands.menu.provider.stdin")
    private let lock = NSLock()
    private var handle: FileHandle?
    var abort: (@Sendable (Error) -> Void)?
    init(_ handle: FileHandle) {
        self.handle = handle
        _ = fcntl(handle.fileDescriptor, F_SETNOSIGPIPE, 1)
    }
    func sendJSON(_ value: [String: Any]) async throws {
        var data = try NativeJSON.data(withJSONObject: value, options: [.sortedKeys]); data.append(10)
        try await send(data)
    }
    func send(_ data: Data) async throws {
        try Task.checkCancellation()
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            queue.async {
                self.lock.lock(); let file = self.handle; self.lock.unlock()
                do {
                    guard let file else { throw CommandsError("Provider input is closed.") }
                    try file.write(contentsOf: data)
                    continuation.resume()
                } catch { continuation.resume(throwing: error) }
            }
        }
    }
    func close() {
        lock.lock(); let file = handle; handle = nil; lock.unlock()
        try? file?.close()
    }
}

/// No shell is involved. stdout and stderr are drained independently with bounded buffers;
/// one async consumer processes stdout records in order and services bidirectional hooks.
enum NativeProcess {
    typealias LineHandler = @Sendable (String, NativeProcessInput) async throws -> Void

    static func run(executable: String, arguments: [String], cwd: String, environment: [String: String],
                    timeoutSeconds: Double = 1800, maximumOutputBytes: Int = 10 * 1024 * 1024,
                    streamingOutput: Bool = false,
                    initialInput: Data, closeInput: Bool = true,
                    onStarted: @escaping @Sendable (NativeProcessInput) async throws -> Void = { _ in },
                    onErrorLine: @escaping LineHandler = { _, _ in },
                    onLine: @escaping LineHandler = { _, _ in }) async throws -> NativeProcessResult {
        let state = ProcessState(maximumBytes: maximumOutputBytes, streaming: streamingOutput)
        return try await withTaskCancellationHandler {
          do {
            let result = try await { () async throws -> NativeProcessResult in
            try Task.checkCancellation()
            // Charge queued bytes before yielding them. Streaming consumers
            // release that budget as they drain records; capture-only commands
            // keep a lifetime bound because their output is returned in full.
            let events = AsyncThrowingStream<ProcessEvent, Error>(bufferingPolicy: .unbounded) { continuation in
                state.continuation = continuation
            }
            try state.launch(executable: executable, arguments: arguments, cwd: cwd, environment: environment,
                             timeoutSeconds: timeoutSeconds)
            let writer = state.input!
            let inputTask = Task {
                do {
                    try await onStarted(writer)
                    try await writer.send(initialInput)
                    if closeInput { writer.close() }
                } catch { await state.inputFailed(error) }
            }
            defer { inputTask.cancel() }
            var output = Data(), partial = Data(), errorOutput = Data(), errorPartial = Data()
            var outputEnded = false, errorsEnded = false
            var exitStatus: Int32?
            for try await event in events {
                try Task.checkCancellation()
                switch event {
                case .stdout(let data):
                    state.consumed(data.count, isError: false)
                    output.append(data); partial.append(data)
                    if streamingOutput && output.count > maximumOutputBytes { output.removeFirst(output.count - maximumOutputBytes) }
                    while let newline = partial.firstIndex(of: 10) {
                        var line = partial.prefix(upTo: newline)
                        guard line.count <= maximumOutputBytes else { throw CommandsError("Provider line exceeded \(maximumOutputBytes) bytes.") }
                        if line.last == 13 { line = line.dropLast() }
                        guard let text = String(data: line, encoding: .utf8) else { throw CommandsError("Provider emitted invalid UTF-8.") }
                        partial.removeSubrange(...newline)
                        try await onLine(text, writer)
                    }
                    guard partial.count <= maximumOutputBytes else { throw CommandsError("Provider line exceeded \(maximumOutputBytes) bytes.") }
                case .stdoutEnded: outputEnded = true
                case .stderr(let data):
                    state.consumed(data.count, isError: true)
                    errorOutput.append(data); errorPartial.append(data)
                    if streamingOutput && errorOutput.count > maximumOutputBytes { errorOutput.removeFirst(errorOutput.count - maximumOutputBytes) }
                    while let newline = errorPartial.firstIndex(of: 10) {
                        guard newline <= maximumOutputBytes else { throw CommandsError("Provider diagnostic line exceeded \(maximumOutputBytes) bytes.") }
                        let line = String(decoding: errorPartial.prefix(upTo: newline), as: UTF8.self)
                        errorPartial.removeSubrange(...newline)
                        try await onErrorLine(line, writer)
                    }
                    guard errorPartial.count <= maximumOutputBytes else { throw CommandsError("Provider diagnostic line exceeded \(maximumOutputBytes) bytes.") }
                case .stderrEnded: errorsEnded = true
                case .exit(let status): exitStatus = status
                }
                if outputEnded && errorsEnded, let status = exitStatus {
                    if !partial.isEmpty {
                        guard let text = String(data: partial, encoding: .utf8) else { throw CommandsError("Provider emitted invalid UTF-8.") }
                        try await onLine(text, writer)
                    }
                    await inputTask.value
                    try state.throwIfFailed()
                    try Task.checkCancellation()
                    return NativeProcessResult(output: output, errorOutput: errorOutput, status: status)
                }
            }
            try Task.checkCancellation()
            throw CommandsError("Provider output ended unexpectedly.")
            }()
            await state.finish()
            return result
          } catch {
            state.fail(error)
            await state.finish()
            throw error
          }
        } onCancel: { state.fail(CancellationError()) }
    }
}

private enum ProcessEvent: Sendable {
    case stdout(Data), stderr(Data), stdoutEnded, stderrEnded, exit(Int32)
}

private final class ProcessState: @unchecked Sendable {
    let process = Process()
    let inputPipe = Pipe(), outputPipe = Pipe(), errorPipe = Pipe()
    var input: NativeProcessInput?
    var continuation: AsyncThrowingStream<ProcessEvent, Error>.Continuation?
    private let lock = NSLock()
    private let maximumBytes: Int
    private let streaming: Bool
    private var outputBytes = 0, errorBytes = 0
    private var group: pid_t?
    private var cancelled = false, finished = false
    private var exitStatus: Int32?
    private var failure: Error?
    private var terminationDeadline: DispatchTime?
    private var timeout: DispatchWorkItem?
    init(maximumBytes: Int, streaming: Bool) { self.maximumBytes = maximumBytes; self.streaming = streaming }

    func launch(executable: String, arguments: [String], cwd: String, environment: [String: String], timeoutSeconds: Double) throws {
        lock.lock(); defer { lock.unlock() }
        guard !cancelled else { throw CancellationError() }
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments; process.currentDirectoryURL = URL(fileURLWithPath: cwd)
        process.environment = environment
        process.standardInput = inputPipe; process.standardOutput = outputPipe; process.standardError = errorPipe
        input = NativeProcessInput(inputPipe.fileHandleForWriting)
        input?.abort = { [weak self] error in self?.fail(error) }
        process.terminationHandler = { [weak self] child in
            guard let self else { return }
            self.lock.lock(); self.exitStatus = child.terminationStatus; self.lock.unlock()
            self.yield(.exit(child.terminationStatus))
            // A provider may have left tools running with inherited stdout handles.
            self.beginTermination()
        }
        try process.run()
        let pid = process.processIdentifier
        guard getpgid(pid) == pid || !process.isRunning else {
            process.terminate()
            throw CommandsError("Provider process could not be isolated into its own process group.")
        }
        group = pid
        try? inputPipe.fileHandleForReading.close()
        try? outputPipe.fileHandleForWriting.close()
        try? errorPipe.fileHandleForWriting.close()
        outputPipe.fileHandleForReading.readabilityHandler = { [weak self] file in self?.read(file, isError: false) }
        errorPipe.fileHandleForReading.readabilityHandler = { [weak self] file in self?.read(file, isError: true) }
        let timer = DispatchWorkItem { [weak self] in self?.fail(CommandsError("Provider timed out.")) }
        timeout = timer
        DispatchQueue.global().asyncAfter(deadline: .now() + max(0.1, min(timeoutSeconds, 86_400)), execute: timer)
    }

    private func read(_ file: FileHandle, isError: Bool) {
        // FileHandle.read(upToCount:) can wait to fill the requested size on a
        // pipe. A single POSIX read returns the currently available bytes, which
        // is essential while the child is waiting for a permission reply.
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        var count: Int
        repeat { count = Darwin.read(file.fileDescriptor, &buffer, buffer.count) } while count < 0 && errno == EINTR
        guard count >= 0 else { fail(CommandsError("Cannot read provider output.")); return }
        let data = Data(buffer.prefix(count))
        if data.isEmpty {
            file.readabilityHandler = nil
            yield(isError ? .stderrEnded : .stdoutEnded)
            return
        }
        lock.lock()
        if isError { errorBytes += data.count } else { outputBytes += data.count }
        let overflow = outputBytes > maximumBytes || errorBytes > maximumBytes
        lock.unlock()
        if overflow { fail(CommandsError("Provider output exceeded \(maximumBytes) bytes.")); return }
        yield(isError ? .stderr(data) : .stdout(data))
    }

    private func yield(_ event: ProcessEvent) {
        continuation?.yield(event)
    }

    func consumed(_ bytes: Int, isError: Bool) {
        guard streaming else { return }
        lock.lock(); defer { lock.unlock() }
        if isError { errorBytes = max(0, errorBytes - bytes) } else { outputBytes = max(0, outputBytes - bytes) }
    }

    func inputFailed(_ error: Error) async {
        func brokenPipe(_ error: Error) -> Bool {
            let value = error as NSError
            if value.domain == NSPOSIXErrorDomain && value.code == Int(EPIPE) { return true }
            return (value.userInfo[NSUnderlyingErrorKey] as? Error).map(brokenPipe) ?? false
        }
        if brokenPipe(error) {
            // A provider that rejects its arguments/authentication may exit
            // before consuming stdin. Preserve its stderr and exit status.
            for _ in 0..<20 {
                let status = lock.withLock { exitStatus }
                if let status, status != 0 { return }
                if Task.isCancelled { return }
                do { try await Task.sleep(for: .milliseconds(50)) } catch { return }
            }
        }
        fail(error)
    }

    func fail(_ error: Error) {
        lock.lock()
        guard !cancelled, !finished else { lock.unlock(); return }
        cancelled = true; failure = error; lock.unlock()
        continuation?.finish(throwing: error)
        beginTermination()
        input?.close()
    }

    func throwIfFailed() throws {
        if let error = lock.withLock({ failure }) { throw error }
    }

    private func beginTermination() {
        let first = lock.withLock {
            guard terminationDeadline == nil else { return false }
            terminationDeadline = .now() + 2
            return true
        }
        if first {
            signalGroup(SIGTERM)
            // Also escalate when the provider has exited but a TERM-ignoring
            // child still holds a pipe open: run() cannot reach finish() yet.
            DispatchQueue.global().asyncAfter(deadline: .now() + 2) { self.signalGroup(SIGKILL) }
        }
    }

    private func signalGroup(_ signal: Int32) {
        lock.lock(); let pid = group; lock.unlock()
        if let pid, pid > 1, pid != getpgrp() { _ = kill(-pid, signal) }
    }

    func finish() async {
        let shouldFinish = lock.withLock {
            guard !finished else { return false }
            finished = true; timeout?.cancel(); return true
        }
        guard shouldFinish else { return }
        beginTermination()
        // Do not inherit task cancellation while waiting for the provider's
        // SIGTERM cleanup (including detached tools) to finish.
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            func poll() {
                let state = self.lock.withLock { (self.group, self.terminationDeadline) }
                if let pid = state.0, let deadline = state.1,
                   kill(-pid, 0) == 0, DispatchTime.now() < deadline {
                    DispatchQueue.global().asyncAfter(deadline: .now() + 0.05) { poll() }
                } else {
                    self.signalGroup(SIGKILL)
                    continuation.resume()
                }
            }
            poll()
        }
        lock.withLock { group = nil }
        input?.close()
        outputPipe.fileHandleForReading.readabilityHandler = nil
        errorPipe.fileHandleForReading.readabilityHandler = nil
        try? outputPipe.fileHandleForReading.close(); try? errorPipe.fileHandleForReading.close()
        continuation?.finish()
    }
}
