import XCTest
import Security
import LocalAuthentication
@testable import CommandsCore

final class NativeKeychainTests: XCTestCase {
    func testSilentLegacyLookupRestoresInteractionPolicyAfterDeniedAccess() {
        var allowed = true, changes: [Bool] = []
        let status = NativeKeychain.perform(allowInteraction: false,
            getAllowed: { (errSecSuccess, allowed) },
            setAllowed: { allowed = $0; changes.append($0); return errSecSuccess }) {
                XCTAssertFalse(allowed)
                return errSecInteractionNotAllowed
            }
        XCTAssertEqual(status, errSecInteractionNotAllowed)
        XCTAssertTrue(allowed)
        XCTAssertEqual(changes, [false, true])
    }

    func testPolicyFailureCannotFallThroughToInteractiveCredentialLookup() {
        let status = NativeKeychain.perform(allowInteraction: false,
            getAllowed: { (errSecSuccess, true) }, setAllowed: { _ in errSecNotAvailable }) {
                XCTFail("A failed silent policy must not invoke Security with UI enabled")
                return errSecSuccess
            }
        XCTAssertEqual(status, errSecNotAvailable)
    }

    func testNestedSilentLookupRestoresExplicitInteractionScope() {
        var allowed = false
        let get = { (errSecSuccess, allowed) }
        let set: (Bool) -> OSStatus = { allowed = $0; return errSecSuccess }
        XCTAssertEqual(NativeKeychain.perform(allowInteraction: true, getAllowed: get, setAllowed: set) {
            XCTAssertTrue(allowed)
            XCTAssertEqual(NativeKeychain.perform(allowInteraction: false, getAllowed: get, setAllowed: set) {
                XCTAssertFalse(allowed); return errSecSuccess
            }, errSecSuccess)
            XCTAssertTrue(allowed)
            return errSecSuccess
        }, errSecSuccess)
        XCTAssertFalse(allowed)
    }

    func testModernKeychainContextUsesTheSameInteractionPolicy() throws {
        for allowed in [false, true] {
            let query = NativeKeychain.withContext([kSecAttrService as String: "synthetic-only"], allowInteraction: allowed)
            let context = try XCTUnwrap(query[kSecUseAuthenticationContext as String] as? LAContext)
            XCTAssertEqual(context.interactionNotAllowed, !allowed)
            XCTAssertEqual(query[kSecAttrService as String] as? String, "synthetic-only")
        }
    }
}
