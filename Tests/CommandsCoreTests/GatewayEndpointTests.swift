import Foundation
import XCTest
@testable import CommandsCore

final class GatewayEndpointTests: XCTestCase {
    func testCanonicalGatewayComparisonPreservesReverseProxyPath() throws {
        XCTAssertEqual(try GatewayEndpoint.canonicalURL(URL(string: "HTTPS://API.Commands.Com:443/")!).absoluteString, "https://api.commands.com")
        XCTAssertEqual(try GatewayEndpoint.canonicalURL(URL(string: "http://LOCALHOST:80/base%20Path/")!).absoluteString, "http://localhost/base%20Path")
        XCTAssertNotEqual(try GatewayEndpoint.canonicalURL(URL(string: "https://example.test/Base")!),
                          try GatewayEndpoint.canonicalURL(URL(string: "https://example.test/base")!))
        for bad in ["https://user:secret@example.test", "http://example.test", "https://example.test?x=1", "https://example.test:99999"] {
            XCTAssertThrowsError(try GatewayEndpoint.canonicalURL(URL(string: bad)!))
        }
    }

    func testNonfiniteJSONNeverReachesFoundationSerialization() throws {
        for text in [#"{"attachments":[{"n":-1e999}]}"#, #"{"n":1e999}"#] {
            XCTAssertThrowsError(try NativeJSON.parse(Data(text.utf8)))
        }
        XCTAssertThrowsError(try NativeJSON.data(withJSONObject: ["n": Double.infinity]))
        XCTAssertThrowsError(try NativeJSON.data(withJSONObject: Double.nan, options: [.fragmentsAllowed]))
        let data = try NativeJSON.data(withJSONObject: ["n": 42, "nested": [true, false]])
        XCTAssertNoThrow(try NativeJSON.parse(data))
    }

    func testDeviceIDsStayLiteralThroughHostPathAndHTTPRequestURL() throws {
        // Fiber's route params are not percent-decoded. Assert the wire path,
        // not URL.path (which could hide a single unwanted encoding pass).
        let ids = ["dev_0123456789abcdef0123456789abcdef", "menu-0a01b202-1234-4567-8910-abcdefabcdef",
                   "agent.name:one", "AZaz09-_.:"]
        for id in ids {
            let path = "/gateway/v1/devices/\(NativeRelayHost.segment(id))/identity-key"
            let request = URLRequest(url: try GatewayEndpoint.url(baseURL: URL(string: "https://api.commands.com")!, path: path))
            let encoded = try XCTUnwrap(URLComponents(url: try XCTUnwrap(request.url), resolvingAgainstBaseURL: false)?.percentEncodedPath)
            XCTAssertEqual(encoded, "/gateway/v1/devices/\(id)/identity-key")
            XCTAssertEqual(encoded.split(separator: "/")[3], Substring(id))
            XCTAssertFalse(encoded.contains("%"))
        }
    }

    func testEncodedSegmentsAndGatewayPrefixAreNotEncodedAgain() throws {
        let base = URL(string: "https://gateway.example/reverse%20proxy/v1/")!
        let segment = GatewayEndpoint.segment("grant/with space%?#")
        XCTAssertEqual(segment, "grant%2Fwith%20space%25%3F%23")
        let url = try GatewayEndpoint.url(baseURL: base, path: "/gateway/v1/shares/grants/\(segment)/revoke")
        XCTAssertEqual(url.absoluteString, "https://gateway.example/reverse%20proxy/v1/gateway/v1/shares/grants/grant%2Fwith%20space%25%3F%23/revoke")
        XCTAssertNil(URLComponents(url: url, resolvingAgainstBaseURL: false)?.query)
        XCTAssertNil(URLComponents(url: url, resolvingAgainstBaseURL: false)?.fragment)
    }

    func testLocalGatewayAndRelativeRoutesKeepConfiguredOrigin() throws {
        let url = try GatewayEndpoint.url(baseURL: URL(string: "http://localhost:8091/custom/")!, path: "gateway/v1/devices")
        XCTAssertEqual(url.absoluteString, "http://localhost:8091/custom/gateway/v1/devices")
        XCTAssertEqual(GatewayEndpoint.segment(".."), "%2E%2E")
        XCTAssertEqual(GatewayEndpoint.segment("λ/agent"), "%CE%BB%2Fagent")
    }

    func testMalformedEncodedRoutesDoNotBecomeQueriesOrFragments() {
        for path in ["/gateway/%", "/gateway/%ZZ", "/gateway/id?token=bad", "/gateway/id#fragment", "/gateway/space here"] {
            XCTAssertThrowsError(try GatewayEndpoint.url(baseURL: URL(string: "https://gateway.example/base")!, path: path))
        }
    }
}
