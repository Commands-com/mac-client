import Foundation
import LocalAuthentication
import Security

/// The app still reads the original macOS login Keychain. LAContext governs
/// data-protection items, but legacy items also need the process-wide Security
/// interaction setting. Serialize every app Keychain operation while changing
/// that setting, and always restore it before releasing the lock.
enum NativeKeychain {
    private static let lock = NSRecursiveLock()

    static func copyMatching(_ query: [String: Any], allowInteraction: Bool = false) -> (OSStatus, CFTypeRef?) {
        var value: CFTypeRef?
        let status = perform(allowInteraction: allowInteraction) {
            SecItemCopyMatching(withContext(query, allowInteraction: allowInteraction) as CFDictionary, &value)
        }
        return (status, status == errSecSuccess ? value : nil)
    }

    static func add(_ attributes: [String: Any], allowInteraction: Bool = false) -> OSStatus {
        perform(allowInteraction: allowInteraction) {
            SecItemAdd(withContext(attributes, allowInteraction: allowInteraction) as CFDictionary, nil)
        }
    }

    static func update(_ query: [String: Any], attributes: [String: Any], allowInteraction: Bool = false) -> OSStatus {
        perform(allowInteraction: allowInteraction) {
            SecItemUpdate(withContext(query, allowInteraction: allowInteraction) as CFDictionary, attributes as CFDictionary)
        }
    }

    static func delete(_ query: [String: Any], allowInteraction: Bool = false) -> OSStatus {
        perform(allowInteraction: allowInteraction) {
            SecItemDelete(withContext(query, allowInteraction: allowInteraction) as CFDictionary)
        }
    }

    static func withContext(_ query: [String: Any], allowInteraction: Bool) -> [String: Any] {
        var query = query
        let context = LAContext()
        context.interactionNotAllowed = !allowInteraction
        query[kSecUseAuthenticationContext as String] = context
        return query
    }

    // Injectable policy operations let tests verify ordering/restoration without
    // querying real credentials or altering the test process's Security policy.
    static func perform(allowInteraction: Bool,
                        getAllowed: () -> (OSStatus, Bool) = legacyInteraction,
                        setAllowed: (Bool) -> OSStatus = setLegacyInteraction,
                        operation: () -> OSStatus) -> OSStatus {
        lock.lock(); defer { lock.unlock() }
        let (status, previous) = getAllowed()
        guard status == errSecSuccess else { return status }
        if previous != allowInteraction {
            let changed = setAllowed(allowInteraction)
            guard changed == errSecSuccess else { return changed }
        }
        let result = operation()
        if previous != allowInteraction {
            let restored = setAllowed(previous)
            guard restored == errSecSuccess else { return restored }
        }
        return result
    }

    // These legacy APIs are necessary for the original Electron/login Keychain;
    // per-query LAContext alone does not suppress its access-control dialogs.
    private static func legacyInteraction() -> (OSStatus, Bool) {
        var allowed: DarwinBoolean = false
        let status = SecKeychainGetUserInteractionAllowed(&allowed)
        return (status, allowed.boolValue)
    }

    private static func setLegacyInteraction(_ allowed: Bool) -> OSStatus {
        SecKeychainSetUserInteractionAllowed(allowed)
    }
}
