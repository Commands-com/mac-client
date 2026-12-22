import Foundation

/// Shared HTTP/WebSocket URL construction. Gateway routes receive raw path
/// parameters, so the entire accepted device-ID alphabet must stay literal.
public enum GatewayEndpoint {
    /// Canonical comparison and storage for newly selected gateways. Callers
    /// retain an already-connected legacy address when it compares equal, so
    /// existing Keychain identities and runtime directories stay attached.
    public static func canonicalURL(_ url: URL) throws -> URL {
        guard var value = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = value.scheme?.lowercased(), let host = value.host?.lowercased(), !host.isEmpty,
              value.user == nil, value.password == nil, value.query == nil, value.fragment == nil,
              scheme == "https" || (scheme == "http" && ["localhost", "127.0.0.1", "::1", "[::1]"].contains(host)),
              value.port.map({ (1...65535).contains($0) }) ?? true else {
            throw CommandsError("Use an HTTPS gateway URL, or HTTP on localhost for development.")
        }
        value.scheme = scheme; value.host = host
        if (scheme == "https" && value.port == 443) || (scheme == "http" && value.port == 80) { value.port = nil }
        while value.percentEncodedPath.hasSuffix("/") { value.percentEncodedPath.removeLast() }
        guard let canonical = value.url else { throw CommandsError("Invalid gateway URL.") }
        return canonical
    }

    static func segment(_ value: String) -> String {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:")
        if value == "." || value == ".." {
            return value.replacingOccurrences(of: ".", with: "%2E")
        }
        return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? ""
    }

    /// `path` is a route with individually encoded segments, not a URL. Using
    /// appendingPathComponent here would encode '%' a second time.
    static func url(baseURL: URL, path: String) throws -> URL {
        let route = path.hasPrefix("/") ? path : "/" + path
        guard let parsed = URLComponents(string: "https://route.invalid" + route),
              parsed.host == "route.invalid", parsed.query == nil, parsed.fragment == nil,
              parsed.percentEncodedPath == route,
              var target = URLComponents(url: baseURL, resolvingAgainstBaseURL: false),
              target.host != nil, target.user == nil, target.password == nil,
              target.query == nil, target.fragment == nil else {
            throw GatewayError.invalidResponse("Invalid gateway request path.")
        }
        var prefix = target.percentEncodedPath
        while prefix.hasSuffix("/") { prefix.removeLast() }
        target.percentEncodedPath = prefix + route
        guard let url = target.url else { throw GatewayError.invalidResponse("Invalid gateway request URL.") }
        return url
    }
}
