import CryptoKit
import Darwin
import Foundation
import zlib

/// Per-query counterpart of the Claude SDK adapter's DOCX pre/post-tool hooks.
/// Only provider-authenticated hook metadata may be passed to this actor.
public actor NativeDocxGuard {
    private let policy: NativePermissionPolicy
    private let cwd: String
    private let environment: [String: String]
    private var pending: [String: Pending] = [:]
    private var spools: [String: DocxFileIdentity] = [:]
    private struct Pending { let session: String; let transcript: String; let tool: String; let expected: DocxExpectedOutput?; let textutil: Bool }
    public init(policy: NativePermissionPolicy, cwd: String, environment: [String: String]) {
        self.policy = policy; self.cwd = cwd; self.environment = environment
    }
    public func trustedReadFiles() -> [String] {
        for (path, identity) in spools {
            guard let current = try? DocxFileIdentity.read(path, noFollow: true), current == identity,
                  current.regular, current.mode & 0o022 == 0 else { spools.removeValue(forKey: path); continue }
        }
        return Array(spools.keys)
    }
    public func preTool(_ hook: [String: Any]) async -> String? {
        guard hook["tool_name"] as? String == "Bash", let input = hook["tool_input"] as? [String: Any],
              let command = input["command"] as? String else { return nil }
        let extraction = policy.docxExtraction(command: command)
        let spoolRead = policy.isDocxSpoolExtraction(command: command)
        guard extraction != nil || spoolRead else { return nil }
        guard let id = hook["tool_use_id"] as? String, !id.isEmpty, Self.toolResultsRoot(hook) != nil else { return "docx_output_binding_unavailable" }
        var expected: DocxExpectedOutput?
        if let extraction {
            let path = extraction.path.hasPrefix("/") ? extraction.path : cwd + "/" + extraction.path
            let archive: NativeDocxArchive.Result
            do { archive = try NativeDocxArchive.validate(path: path, fullArchive: extraction.kind == .textutil) }
            catch { return "docx_archive_" + ((error as? DocxFailure)?.reason ?? "archive_validation_failed") }
            if extraction.kind == .textutil {
                do {
                    let bytes = try await Self.textutil(path: archive.path, environment: Self.sanitizedEnvironment(environment))
                    guard let current = try? DocxFileIdentity.read(archive.path), current.sameArchive(as: archive.identity) else { return "docx_archive_changed_during_textutil_preflight" }
                    expected = DocxExpectedOutput(bytes)
                } catch { return (error as? DocxFailure)?.reason == "textutil_preflight_output_too_large" ? "textutil_preflight_output_too_large" : "textutil_preflight_failed" }
            } else { expected = archive.output }
        }
        pending[id] = Pending(session: hook["session_id"] as? String ?? "", transcript: hook["transcript_path"] as? String ?? "",
            tool: "Bash", expected: expected, textutil: extraction?.kind == .textutil)
        return nil
    }
    public func postTool(_ hook: [String: Any]) -> [String: Any]? {
        guard let id = hook["tool_use_id"] as? String, let bound = pending.removeValue(forKey: id) else { return nil }
        func blocked(_ message: String) -> [String: Any] {
            if bound.tool == "Grep" { return ["mode": "content", "numFiles": 0, "filenames": [], "content": message, "numLines": 1, "numMatches": 0] }
            return ["stdout": message, "stderr": "", "interrupted": false]
        }
        guard hook["tool_name"] as? String == bound.tool, hook["session_id"] as? String == bound.session,
              hook["transcript_path"] as? String == bound.transcript else {
            return blocked("DOCX extraction output was blocked because its tool-session identity did not match.")
        }
        let response = hook["tool_response"] as? [String: Any]
        if bound.textutil && (response == nil || response?["interrupted"] as? Bool == true || !(response?["stderr"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty) {
            return blocked("DOCX conversion output was blocked because textutil did not complete cleanly.")
        }
        let hasSpool = response?["persistedOutputPath"] is String
        let spool = hasSpool ? captureSpool(hook, expected: bound.expected) : nil
        if let expected = bound.expected {
            let inline = (response?["stdout"] as? String).map { Data(Self.normalizeInline($0).utf8) }
            if (hasSpool && spool == nil) || (!hasSpool && (inline == nil || !expected.matchesInline(inline!))) {
                return blocked("DOCX extraction output was blocked because it did not match the validated archive member.")
            }
        }
        if let (path, identity) = spool {
            if spools.count >= 48 { return blocked("DOCX extraction output was not retained because the per-query output limit was reached.") }
            spools[path] = identity
        }
        return nil
    }
    public func failedTool(_ hook: [String: Any]) {
        if let id = hook["tool_use_id"] as? String { pending.removeValue(forKey: id) }
    }
    public static func sanitizedEnvironment(_ environment: [String: String], isolationHome: String? = nil) -> [String: String] {
        let denied: Set<String> = ["UNZIP", "UNZIPOPT", "UNZIP_OPTS", "BASH_ENV", "ENV", "SHELLOPTS", "CLAUDE_CODE_SHELL", "CLAUDE_CODE_SHELL_PREFIX", "CLAUDE_ENV_FILE", "NODE_OPTIONS", "NODE_PATH", "BUN_OPTIONS", "BASHOPTS", "GREP_OPTIONS"]
        var result = environment.filter { key, _ in !denied.contains(key) && !["ZIPINFO", "LD_", "DYLD_", "BASH_FUNC_"].contains(where: key.hasPrefix) }
        result["SHELL"] = "/bin/bash"; result["PATH"] = "/usr/bin:/bin"
        if let home = isolationHome {
            result["CLAUDE_SECURESTORAGE_CONFIG_DIR"] = result["CLAUDE_SECURESTORAGE_CONFIG_DIR"] ?? result["CLAUDE_CONFIG_DIR"] ?? ""
            result["CLAUDE_CONFIG_DIR"] = home + "/.claude"
            result["HOME"] = home; result["CFFIXED_USER_HOME"] = home; result["TMPDIR"] = home
            result["XDG_CACHE_HOME"] = home + "/.cache"; result["XDG_CONFIG_HOME"] = home + "/.config"; result["XDG_DATA_HOME"] = home + "/.local/share"
        }
        return result
    }
    public static func sanitizeArchiveEnvironment(_ environment: [String: String]) -> [String: String] {
        environment.filter { !["UNZIP", "UNZIPOPT", "UNZIP_OPTS"].contains($0.key) }
    }
    static func normalizeInline(_ text: String) -> String {
        var lines = text.components(separatedBy: "\n")
        // JS trimEnd removes all trailing whitespace across the final lines.
        while let last = lines.last, last.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { lines.removeLast() }
        if let last = lines.last { lines[lines.count - 1] = String(last.reversed().drop(while: { $0.isWhitespace }).reversed()) }
        while let first = lines.first, first.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { lines.removeFirst() }
        return lines.joined(separator: "\n")
    }
    static func toolResultsRoot(_ hook: [String: Any]) -> String? {
        guard let id = hook["session_id"] as? String, docxMatches(#"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"#, id, insensitive: true),
              let transcript = hook["transcript_path"] as? String, transcript.hasPrefix("/") else { return nil }
        let url = URL(fileURLWithPath: transcript).standardizedFileURL
        guard url.lastPathComponent == id + ".jsonl" else { return nil }
        return url.deletingLastPathComponent().appendingPathComponent(id + "/tool-results").path
    }
    private func captureSpool(_ hook: [String: Any], expected: DocxExpectedOutput?) -> (String, DocxFileIdentity)? {
        guard let response = hook["tool_response"] as? [String: Any], let path = response["persistedOutputPath"] as? String,
              path.hasPrefix("/"), (path as NSString).pathExtension.lowercased() == "txt", let size = response["persistedOutputSize"] as? NSNumber,
              CFGetTypeID(size) != CFBooleanGetTypeID(), size.doubleValue.rounded() == size.doubleValue,
              size.int64Value > 0, size.int64Value <= 16 * 1024 * 1024, response["interrupted"] as? Bool != true,
              let root = Self.toolResultsRoot(hook), let canonicalRoot = docxRealpath(root), let canonicalFile = docxRealpath(path),
              let initial = try? DocxFileIdentity.read(path, noFollow: true), initial.regular, initial.size == size.int64Value,
              initial.mode & 0o022 == 0, initial.uid == getuid(), (canonicalFile as NSString).deletingLastPathComponent == canonicalRoot else { return nil }
        let fd = open(canonicalFile, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }; defer { close(fd) }
        guard let opened = try? DocxFileIdentity.read(fd: fd), opened == initial else { return nil }
        if let expected {
            guard initial.size == expected.count, let bytes = try? docxRead(fd, length: Int(initial.size), offset: 0), expected.matches(bytes) else { return nil }
        }
        guard let final = try? DocxFileIdentity.read(fd: fd), final == opened else { return nil }
        return (canonicalFile, final)
    }
    private static func textutil(path: String, environment: [String: String]) async throws -> Data {
        let result = try await NativeProcess.run(executable: "/usr/bin/textutil",
            arguments: ["-convert", "txt", "-stdout", "--", path], cwd: (path as NSString).deletingLastPathComponent,
            environment: environment, timeoutSeconds: 30, maximumOutputBytes: 16 * 1024 * 1024,
            initialInput: Data())
        guard result.status == 0, String(decoding: result.errorOutput, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw DocxFailure("textutil_preflight_failed")
        }
        return Data(String(decoding: result.output, as: UTF8.self).utf8)
    }
}

struct DocxExpectedOutput: Sendable {
    let count: Int, hash: String, inlineCount: Int, inlineHash: String
    init(_ data: Data) {
        count = data.count; hash = docxHash(data)
        let inline = Data(NativeDocxGuard.normalizeInline(String(decoding: data, as: UTF8.self)).utf8)
        inlineCount = inline.count; inlineHash = docxHash(inline)
    }
    func matches(_ data: Data) -> Bool { data.count == count && docxHash(data) == hash }
    func matchesInline(_ data: Data) -> Bool { data.count == inlineCount && docxHash(data) == inlineHash }
}
struct DocxFileIdentity: Sendable, Equatable {
    let dev: Int32, ino: UInt64, size: Int64, uid: UInt32, mode: UInt16
    let mtimeSeconds: Int, mtimeNanos: Int, ctimeSeconds: Int, ctimeNanos: Int
    var regular: Bool { mode & UInt16(S_IFMT) == UInt16(S_IFREG) }
    init(_ value: stat) {
        dev = value.st_dev; ino = value.st_ino; size = value.st_size; uid = value.st_uid; mode = value.st_mode
        mtimeSeconds = value.st_mtimespec.tv_sec; mtimeNanos = value.st_mtimespec.tv_nsec
        ctimeSeconds = value.st_ctimespec.tv_sec; ctimeNanos = value.st_ctimespec.tv_nsec
    }
    static func read(_ path: String, noFollow: Bool = false) throws -> Self {
        var info = stat(); guard (noFollow ? lstat(path, &info) : stat(path, &info)) == 0 else { throw DocxFailure("archive_not_found") }; return Self(info)
    }
    static func read(fd: Int32) throws -> Self { var info = stat(); guard fstat(fd, &info) == 0 else { throw DocxFailure("archive_read_failed") }; return Self(info) }
    func sameArchive(as other: Self) -> Bool { regular && other.regular && dev == other.dev && ino == other.ino && size == other.size && mtimeSeconds == other.mtimeSeconds && mtimeNanos == other.mtimeNanos && ctimeSeconds == other.ctimeSeconds && ctimeNanos == other.ctimeNanos }
}
struct DocxFailure: LocalizedError { let reason: String; init(_ reason: String) { self.reason = reason }; var errorDescription: String? { reason } }
private func docxHash(_ bytes: Data) -> String { SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined() }
private func docxRealpath(_ path: String) -> String? { guard let buffer = realpath(path, nil) else { return nil }; defer { free(buffer) }; return String(cString: buffer) }
private func docxRead(_ fd: Int32, length: Int, offset: Int) throws -> Data {
    guard length >= 0, offset >= 0, length <= 32 * 1024 * 1024 else { throw DocxFailure("archive_read_failed") }
    var bytes = Data(count: length)
    try bytes.withUnsafeMutableBytes { buffer in
        var read = 0
        while read < length {
            let count = pread(fd, buffer.baseAddress!.advanced(by: read), length - read, off_t(offset + read))
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { throw DocxFailure("archive_read_failed") }; read += count
        }
    }
    return bytes
}
private func docxMatches(_ pattern: String, _ text: String, insensitive: Bool = false) -> Bool {
    let options: NSRegularExpression.Options = insensitive ? [.caseInsensitive] : []
    return (try? NSRegularExpression(pattern: pattern, options: options).firstMatch(in: text, range: NSRange(text.startIndex..., in: text))) != nil
}

/// Bounded ZIP parser matching src/docx-archive-validator.ts. zlib is provided
/// by macOS; no external unzip process is trusted to validate the archive.
enum NativeDocxArchive {
    struct Result: Sendable { let path: String; let identity: DocxFileIdentity; let output: DocxExpectedOutput }
    private struct Member {
        let name: Data, version: Int, flags: Int, method: Int, crc: UInt32, compressed: Int, expanded: Int, local: Int
        var document: Bool { name == Data("word/document.xml".utf8) }
    }
    static func validate(path: String, fullArchive: Bool = false) throws -> Result {
        guard let canonical = docxRealpath(path) else { throw DocxFailure("archive_not_found") }
        // A named pipe must reach the regular-file check without waiting for a
        // writer. Task cancellation cannot interrupt a blocking POSIX open.
        let fd = open(canonical, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw DocxFailure("archive_validation_failed") }; defer { close(fd) }
        let identity = try DocxFileIdentity.read(fd: fd)
        guard identity.regular else { throw DocxFailure("archive_not_regular_file") }
        guard identity.size <= 9_007_199_254_740_991 else { throw DocxFailure("archive_too_large") }
        let size = Int(identity.size)
        guard size >= 22 else { throw DocxFailure("archive_too_small") }
        if fullArchive && size > 32 * 1024 * 1024 { throw DocxFailure("full_archive_size_limit") }
        guard try docxRead(fd, length: 4, offset: 0).u32(0) == 0x04034b50 else { throw DocxFailure("archive_prefix_unsupported") }
        let tailLength = min(size, 22 + 65_535), tailStart = size - tailLength
        let tail = try docxRead(fd, length: tailLength, offset: tailStart)
        var eocds: [Int] = []
        // Extractors may select a later signature even when its declared
        // comment length is inconsistent. Never validate one EOCD and let an
        // extractor interpret another embedded in its comment.
        for offset in stride(from: tail.count - 4, through: 0, by: -1) where tail.u32(offset) == 0x06054b50 {
            eocds.append(offset)
        }
        guard !eocds.isEmpty else { throw DocxFailure("eocd_missing") }
        guard eocds.count == 1 else { throw DocxFailure("eocd_ambiguous") }
        let e = eocds[0], eocdOffset = tailStart + e
        guard e + 22 <= tail.count, e + 22 + tail.u16(e + 20) == tail.count else { throw DocxFailure("eocd_missing") }
        let disk = tail.u16(e + 4), centralDisk = tail.u16(e + 6), onDisk = tail.u16(e + 8), count = tail.u16(e + 10)
        let centralSize = Int(tail.u32(e + 12)), centralOffset = Int(tail.u32(e + 16))
        if onDisk == 0xffff || count == 0xffff || centralSize == 0xffffffff || centralOffset == 0xffffffff { throw DocxFailure("zip64_unsupported") }
        if eocdOffset >= 20, try docxRead(fd, length: 4, offset: eocdOffset - 20).u32(0) == 0x07064b50 { throw DocxFailure("zip64_unsupported") }
        guard disk == 0, centralDisk == 0, onDisk == count else { throw DocxFailure("multidisk_archive_unsupported") }
        guard count > 0, count <= 4096 else { throw DocxFailure("central_directory_entry_limit") }
        guard centralSize > 0, centralSize <= 4 * 1024 * 1024, centralOffset + centralSize == eocdOffset else { throw DocxFailure("central_directory_size_invalid") }
        let central = try docxRead(fd, length: centralSize, offset: centralOffset)
        var members: [Member] = [], cursor = 0, names = Set<Data>(), offsets = Set<Int>()
        for _ in 0..<count {
            guard cursor + 46 <= central.count, central.u32(cursor) == 0x02014b50 else { throw DocxFailure("central_directory_invalid") }
            let version = central.u16(cursor + 6), flags = central.u16(cursor + 8), method = central.u16(cursor + 10)
            let crc = central.u32(cursor + 16), compressed = Int(central.u32(cursor + 20)), expanded = Int(central.u32(cursor + 24))
            let nameLength = central.u16(cursor + 28), extraLength = central.u16(cursor + 30), commentLength = central.u16(cursor + 32)
            let diskStart = central.u16(cursor + 34), local = Int(central.u32(cursor + 42))
            let next = cursor + 46 + nameLength + extraLength + commentLength
            guard next <= central.count, nameLength > 0 else { throw DocxFailure("central_directory_invalid") }
            if version >= 45 { throw DocxFailure("zip64_unsupported") }
            if version > 20 { throw DocxFailure("zip_version_unsupported") }
            if compressed == 0xffffffff || expanded == 0xffffffff || local == 0xffffffff || diskStart == 0xffff { throw DocxFailure("zip64_unsupported") }
            if diskStart != 0 { throw DocxFailure("multidisk_archive_unsupported") }
            guard local < centralOffset else { throw DocxFailure("local_header_offset_invalid") }
            try validateFlags(flags, method: method)
            let name = central.subdata(in: (cursor + 46)..<(cursor + 46 + nameLength))
            if name.contains(0) || name.contains(0x5c) { throw DocxFailure("central_member_name_invalid") }
            try validateExtra(central.subdata(in: (cursor + 46 + nameLength)..<(cursor + 46 + nameLength + extraLength)))
            let member = Member(name: name, version: version, flags: flags, method: method, crc: crc, compressed: compressed, expanded: expanded, local: local)
            guard names.insert(name).inserted else { throw DocxFailure(member.document ? "document_member_duplicate" : "central_member_duplicate") }
            guard offsets.insert(local).inserted else { throw DocxFailure("local_header_offset_duplicate") }
            members.append(member); cursor = next
        }
        guard cursor == central.count else { throw DocxFailure("central_directory_trailing_data") }
        guard let document = members.first(where: \.document) else { throw DocxFailure("document_member_missing") }
        if fullArchive {
            var total = 0
            for member in members {
                guard safeMemberName(member.name) else { throw DocxFailure("full_archive_member_name_invalid") }
                guard member.method == 0 || member.method == 8 else { throw DocxFailure("full_archive_member_compression_unsupported") }
                if member.expanded > 32 * 1024 * 1024 || member.compressed > 32 * 1024 * 1024 || (member.method == 0 && member.compressed != member.expanded) { throw DocxFailure("full_archive_member_size_limit") }
                total += member.expanded; if total > 64 * 1024 * 1024 { throw DocxFailure("full_archive_total_size_limit") }
            }
        }
        guard document.method == 0 || document.method == 8 else { throw DocxFailure("document_member_compression_unsupported") }
        guard document.expanded > 0, document.expanded <= 16 * 1024 * 1024, document.compressed > 0, document.compressed <= 16 * 1024 * 1024 + 65536 else { throw DocxFailure("document_member_size_limit") }
        if document.method == 0 && document.compressed != document.expanded { throw DocxFailure("stored_member_size_mismatch") }
        let ordered = members.sorted { $0.local < $1.local }
        guard ordered[0].local == 0 else { throw DocxFailure("archive_prefix_unsupported") }
        var dataOffsets: [Int: Int] = [:], extraBudget = 0
        for (index, member) in ordered.enumerated() {
            let upper = index + 1 < ordered.count ? ordered[index + 1].local : centralOffset
            dataOffsets[member.local] = try localDataOffset(fd, member: member, upper: upper, budget: &extraBudget)
        }
        if fullArchive {
            let packageNames = Set(members.map { String(decoding: $0.name, as: UTF8.self) })
            for member in members {
                let compressed = try docxRead(fd, length: member.compressed, offset: dataOffsets[member.local]!)
                let output: Data
                do {
                    output = try inflate(compressed, member: member, limit: 32 * 1024 * 1024)
                    guard output.count == member.expanded, checksum(output) == member.crc else { throw DocxFailure("invalid") }
                } catch { throw DocxFailure("full_archive_member_invalid") }
                let originalName = String(decoding: member.name, as: UTF8.self), name = originalName.lowercased()
                if name.hasSuffix("vbaproject.bin") || name.hasSuffix(".bin") || name.hasPrefix("word/embeddings/") || name.hasPrefix("word/activex/") || docxMatches(#"\.(?:html?|mht(?:ml)?)$"#, name, insensitive: true) { throw DocxFailure("full_archive_active_content_unsupported") }
                if name.hasSuffix(".xml") || name.hasSuffix(".rels") || name == "[content_types].xml" {
                    guard !output.contains(0), let text = String(data: output, encoding: .utf8) else { throw DocxFailure("full_archive_xml_encoding_unsupported") }
                    if docxMatches(#"<!DOCTYPE\b|<!ENTITY\b"#, text, insensitive: true) { throw DocxFailure("full_archive_xml_declaration_unsupported") }
                    if name.hasSuffix(".rels") { try validateRelationships(name: originalName, text: text, package: packageNames) }
                }
            }
        }
        let compressed = try docxRead(fd, length: document.compressed, offset: dataOffsets[document.local]!)
        let xml: Data
        do { xml = try inflate(compressed, member: document, limit: 16 * 1024 * 1024) }
        catch let failure as DocxFailure { throw DocxFailure(failure.reason == "trailing" ? "document_member_compressed_trailing_data" : "document_member_inflate_failed") }
        guard xml.count == document.expanded else { throw DocxFailure("document_member_size_mismatch") }
        guard checksum(xml) == document.crc else { throw DocxFailure("document_member_crc_mismatch") }
        guard try DocxFileIdentity.read(fd: fd).sameArchive(as: identity) else { throw DocxFailure("archive_changed_during_validation") }
        return Result(path: canonical, identity: identity, output: DocxExpectedOutput(xml))
    }
    private static func validateFlags(_ flags: Int, method: Int) throws {
        if flags & (0x0001 | 0x0040 | 0x2000) != 0 || method == 99 { throw DocxFailure("encrypted_archive_unsupported") }
        if flags & ~(0x0002 | 0x0004 | 0x0008 | 0x0800) != 0 || (method == 0 && flags & 0x0006 != 0) { throw DocxFailure("general_purpose_flags_unsupported") }
    }
    private static func validateExtra(_ data: Data) throws {
        var offset = 0, seen = Set<Int>()
        while offset < data.count {
            guard offset + 4 <= data.count else { throw DocxFailure("extra_field_invalid") }
            let id = data.u16(offset), size = data.u16(offset + 2), next = offset + 4 + size
            guard next <= data.count, seen.insert(id).inserted else { throw DocxFailure("extra_field_invalid") }
            if id == 0x0001 { throw DocxFailure("zip64_unsupported") }
            if id == 0x9901 || id == 0x0017 { throw DocxFailure("encrypted_archive_unsupported") }
            if id == 0x7075 { throw DocxFailure("unicode_path_extra_unsupported") }
            offset = next
        }
    }
    private static func localDataOffset(_ fd: Int32, member: Member, upper: Int, budget: inout Int) throws -> Int {
        let header = try docxRead(fd, length: 30, offset: member.local)
        guard header.u32(0) == 0x04034b50 else { throw DocxFailure("local_header_invalid") }
        let version = header.u16(4), flags = header.u16(6), method = header.u16(8)
        let crc = header.u32(14), compressed = Int(header.u32(18)), expanded = Int(header.u32(22)), nameLength = header.u16(26), extraLength = header.u16(28)
        guard version == member.version, flags == member.flags, method == member.method, nameLength == member.name.count else { throw DocxFailure("local_header_mismatch") }
        budget += extraLength; if budget > 4 * 1024 * 1024 { throw DocxFailure("local_extra_size_limit") }
        let variable = try docxRead(fd, length: nameLength + extraLength, offset: member.local + 30)
        guard variable.prefix(nameLength) == member.name else { throw DocxFailure("local_member_name_mismatch") }
        try validateExtra(variable.subdata(in: nameLength..<variable.count))
        let descriptor = flags & 0x0008 != 0
        if descriptor {
            if (crc != 0 && crc != member.crc) || (compressed != 0 && compressed != member.compressed) || (expanded != 0 && expanded != member.expanded) { throw DocxFailure("local_header_size_mismatch") }
        } else if crc != member.crc || compressed != member.compressed || expanded != member.expanded { throw DocxFailure("local_header_size_mismatch") }
        let dataOffset = member.local + 30 + nameLength + extraLength, end = dataOffset + member.compressed
        guard end <= upper else { throw DocxFailure("local_record_overlap") }
        if descriptor {
            guard upper - end >= 12 else { throw DocxFailure("data_descriptor_invalid") }
            let bytes = try docxRead(fd, length: min(16, upper - end), offset: end)
            func matchesAt(_ offset: Int) -> Bool { bytes.count >= offset + 12 && bytes.u32(offset) == member.crc && Int(bytes.u32(offset + 4)) == member.compressed && Int(bytes.u32(offset + 8)) == member.expanded }
            guard (bytes.count >= 16 && bytes.u32(0) == 0x08074b50 && matchesAt(4)) || matchesAt(0) else { throw DocxFailure("data_descriptor_invalid") }
        }
        return dataOffset
    }
    private static func inflate(_ compressed: Data, member: Member, limit: Int) throws -> Data {
        if member.method == 0 { return compressed }
        guard member.method == 8 else { throw DocxFailure("method") }
        var stream = z_stream()
        guard inflateInit2_(&stream, -MAX_WBITS, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else { throw DocxFailure("inflate") }
        defer { inflateEnd(&stream) }
        // One extra output byte distinguishes exact-limit output from an oversized stream.
        var output = Data(count: limit + 1)
        let result = compressed.withUnsafeBytes { source in
            output.withUnsafeMutableBytes { target in
                stream.next_in = UnsafeMutablePointer<Bytef>(mutating: source.bindMemory(to: Bytef.self).baseAddress)
                stream.avail_in = uInt(compressed.count)
                stream.next_out = target.bindMemory(to: Bytef.self).baseAddress; stream.avail_out = uInt(limit + 1)
                return zlib.inflate(&stream, Z_FINISH)
            }
        }
        guard result == Z_STREAM_END, stream.total_out <= limit else { throw DocxFailure("inflate") }
        guard stream.total_in == compressed.count else { throw DocxFailure("trailing") }
        output.count = Int(stream.total_out); return output
    }
    private static func checksum(_ data: Data) -> UInt32 {
        data.withUnsafeBytes { UInt32(zlib.crc32(0, $0.bindMemory(to: Bytef.self).baseAddress, uInt(data.count))) }
    }
    private static func safeMemberName(_ data: Data) -> Bool {
        guard !data.isEmpty, data.first != 0x2f, !data.contains(0x3a) else { return false }
        let segments = String(decoding: data, as: UTF8.self).components(separatedBy: "/")
        return segments.enumerated().allSatisfy { index, part in (!part.isEmpty || index == segments.count - 1) && part != "." && part != ".." && !part.contains("\u{fffd}") }
    }
    private static func decodeAttribute(_ text: String) -> String? {
        guard text.utf8.count <= 16_384 else { return nil }
        if !text.contains("&") { return text }
        let regex = attributeEntities
        let source = text as NSString
        var cursor = 0, output = ""
        for match in regex.matches(in: text, range: NSRange(location: 0, length: source.length)) {
            let literal = source.substring(with: NSRange(location: cursor, length: match.range.location - cursor))
            if literal.contains("&") { return nil }; output += literal
            let entity = source.substring(with: match.range).lowercased()
            if let literal = ["&amp;": "&", "&apos;": "'", "&quot;": "\"", "&lt;": "<", "&gt;": ">"][entity] { output += literal }
            else {
                let hex = entity.hasPrefix("&#x"), digits = entity.dropFirst(hex ? 3 : 2).dropLast()
                guard let value = UInt32(digits, radix: hex ? 16 : 10), value > 0, let scalar = UnicodeScalar(value), value >= 0x20 || [9, 10, 13].contains(value) else { return nil }
                output += String(scalar)
            }
            cursor = match.range.location + match.range.length
        }
        let tail = source.substring(from: cursor); if tail.contains("&") { return nil }; return output + tail
    }
    private static let attributeEntities = try! NSRegularExpression(pattern: #"&(?:#x[0-9a-f]+|#[0-9]+|amp|apos|quot|lt|gt);"#, options: .caseInsensitive)
    private static let relationshipAttributes = try! NSRegularExpression(pattern: #"\b(Type|Target)\s*=\s*(["'])(.*?)\2"#, options: [.caseInsensitive, .dotMatchesLineSeparators])
    private static let relationshipScheme = try! NSRegularExpression(pattern: #"^[a-z][a-z0-9+.-]*:"#, options: .caseInsensitive)
    private static let activeRelationship = try! NSRegularExpression(pattern: #"/(?:afchunk|oleobject|package)$"#, options: .caseInsensitive)
    private static func validateRelationships(name: String, text: String, package: Set<String>) throws {
        guard text.utf8.count <= 2 * 1024 * 1024 else { throw DocxFailure("full_archive_relationship_size_limit") }
        if docxMatches(#"\bTargetMode\s*="#, text, insensitive: true) { throw DocxFailure("full_archive_external_relationship_unsupported") }
        let source = text as NSString; var targetSeen = false, count = 0
        var failure: Error?
        relationshipAttributes.enumerateMatches(in: text, range: NSRange(location: 0, length: source.length)) { match, _, stop in
            guard let match else { return }
            do {
            count += 1
            guard count <= 16_384 else { throw DocxFailure("full_archive_relationship_count_limit") }
            let key = source.substring(with: match.range(at: 1)).lowercased(), raw = source.substring(with: match.range(at: 3))
            guard let value = decodeAttribute(raw) else { throw DocxFailure("full_archive_relationship_invalid") }
            if key == "type" {
                if value.contains("%") { throw DocxFailure("full_archive_relationship_invalid") }
                if activeRelationship.firstMatch(in: value, range: NSRange(value.startIndex..., in: value)) != nil { throw DocxFailure("full_archive_external_relationship_unsupported") }
            }
            if key == "target" {
                targetSeen = true
                let components = name.components(separatedBy: "/")
                guard components.count >= 2, components[components.count - 2].lowercased() == "_rels", components.last!.lowercased().hasSuffix(".rels"),
                      !value.isEmpty, !value.hasPrefix("/"), !value.contains("\\"), !value.contains("%"), !value.contains("?"), !value.contains("#"),
                      relationshipScheme.firstMatch(in: value, range: NSRange(value.startIndex..., in: value)) == nil else { throw DocxFailure("full_archive_external_relationship_unsupported") }
                var resolved = Array(components.dropLast(2))
                for segment in value.components(separatedBy: "/") {
                    if segment.isEmpty || segment == "." { continue }
                    if segment == ".." { guard !resolved.isEmpty else { throw DocxFailure("full_archive_external_relationship_unsupported") }; resolved.removeLast() }
                    else { resolved.append(segment) }
                }
                guard !resolved.isEmpty, package.contains(resolved.joined(separator: "/")) else { throw DocxFailure("full_archive_external_relationship_unsupported") }
            }
            } catch { failure = error; stop.pointee = true }
        }
        if let failure { throw failure }
        if !targetSeen { throw DocxFailure("full_archive_relationship_invalid") }
    }
}
private extension Data {
    func u16(_ offset: Int) -> Int { Int(self[offset]) | Int(self[offset + 1]) << 8 }
    func u32(_ offset: Int) -> UInt32 { UInt32(self[offset]) | UInt32(self[offset + 1]) << 8 | UInt32(self[offset + 2]) << 16 | UInt32(self[offset + 3]) << 24 }
}
