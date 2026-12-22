import Foundation

/// Bounded byte parser, preserving empty SSE lines and UTF-8 split across packets.
struct RelaySSEDecoder {
    let maximumBytes: Int
    private var line = Data()
    private var event = Data()
    private var hasData = false
    private var precedingCR = false

    init(maximumBytes: Int = 2_100_000) {
        self.maximumBytes = maximumBytes
    }

    mutating func append(_ byte: UInt8) throws -> Data? {
        // CR, LF and CRLF are all SSE line endings. Consume CR immediately
        // and ignore a following LF, including across network packet bounds.
        if precedingCR {
            precedingCR = false
            if byte == 10 { return nil }
        }
        if byte == 13 { precedingCR = true; return try finishLine() }
        if byte == 10 { return try finishLine() }
        guard line.count + event.count < maximumBytes else {
            throw GatewayError.security("Relay event exceeds the size limit.")
        }
        line.append(byte)
        return nil
    }

    private mutating func finishLine() throws -> Data? {
        defer { line.removeAll(keepingCapacity: true) }
        if line.isEmpty {
            guard hasData else { return nil }
            let result = event
            event.removeAll(keepingCapacity: true)
            hasData = false
            return result
        }
        if line == Data("data".utf8) || line.starts(with: Data("data:".utf8)) {
            var value = line.dropFirst(min(5, line.count))
            if value.first == 32 { value = value.dropFirst() }
            guard event.count + value.count + (hasData ? 1 : 0) <= maximumBytes else {
                throw GatewayError.security("Relay event exceeds the size limit.")
            }
            if hasData { event.append(10) }
            event.append(contentsOf: value)
            hasData = true
        }
        return nil
    }
}
