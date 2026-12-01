import Foundation
import Capacitor
import LocalAuthentication
import Security

/// Secrets in the iOS Keychain.
/// - plain entries (login token): this device only, readable after first unlock.
/// - biometric entries (vault key): require Face ID / Touch ID for every read and are
///   invalidated when the enrolled faces/fingers change (.biometryCurrentSet).
/// Errors start with a code: BIOMETRIC_CANCELLED, BIOMETRIC_INVALIDATED,
/// BIOMETRIC_UNAVAILABLE, BIOMETRIC_ERROR, STORE_ERROR.
@objc(SecureStorePlugin)
public class SecureStorePlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "SecureStorePlugin"
    public let jsName = "SecureStore"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "isBiometricAvailable", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "has", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "set", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "get", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "remove", returnType: CAPPluginReturnPromise),
    ]

    private func service(_ biometric: Bool) -> String {
        return biometric ? "tabby.secure.biometric" : "tabby.secure"
    }

    private func baseQuery(_ key: String, _ biometric: Bool) -> [String: Any] {
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service(biometric),
            kSecAttrAccount as String: key,
        ]
    }

    @objc func isBiometricAvailable(_ call: CAPPluginCall) {
        let context = LAContext()
        var error: NSError?
        let available = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        let enrolled = (error as? LAError)?.code != .biometryNotEnrolled
        call.resolve(["available": available, "enrolled": enrolled, "type": context.biometryType == .faceID ? "face" : "fingerprint"])
    }

    @objc func has(_ call: CAPPluginCall) {
        let biometric = call.getBool("biometric") ?? false
        var query = baseQuery(call.getString("key") ?? "", biometric)
        // check existence without triggering Face ID
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        call.resolve(["exists": status == errSecSuccess || status == errSecInteractionNotAllowed])
    }

    @objc func remove(_ call: CAPPluginCall) {
        let key = call.getString("key") ?? ""
        SecItemDelete(baseQuery(key, false) as CFDictionary)
        SecItemDelete(baseQuery(key, true) as CFDictionary)
        UserDefaults.standard.removeObject(forKey: "tabby.secure.enabled.\(key)")
        call.resolve()
    }

    @objc func set(_ call: CAPPluginCall) {
        guard let key = call.getString("key"), let value = call.getString("value"), let data = value.data(using: .utf8) else {
            call.reject("STORE_ERROR\nmissing key or value")
            return
        }
        let biometric = call.getBool("biometric") ?? false
        let store = {
            var query = self.baseQuery(key, biometric)
            SecItemDelete(query as CFDictionary)
            query[kSecValueData as String] = data
            if biometric {
                var error: Unmanaged<CFError>?
                guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, &error) else {
                    call.reject("BIOMETRIC_UNAVAILABLE\naccess control")
                    return
                }
                query[kSecAttrAccessControl as String] = access
            } else {
                query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            }
            let status = SecItemAdd(query as CFDictionary, nil)
            if status == errSecSuccess {
                if biometric {
                    UserDefaults.standard.set(true, forKey: "tabby.secure.enabled.\(key)")
                }
                call.resolve()
            } else {
                call.reject("STORE_ERROR\nkeychain status \(status)")
            }
        }
        guard biometric else {
            store()
            return
        }
        // Confirm with Face ID / Touch ID before turning it on
        let context = LAContext()
        context.localizedCancelTitle = "Use passphrase"
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: call.getString("title") ?? "Turn on Face ID unlock") { ok, error in
            if ok {
                store()
            } else {
                let cancelled = [LAError.userCancel, .appCancel, .systemCancel, .userFallback].contains((error as? LAError)?.code)
                call.reject((cancelled ? "BIOMETRIC_CANCELLED\n" : "BIOMETRIC_ERROR\n") + (error?.localizedDescription ?? ""))
            }
        }
    }

    @objc func get(_ call: CAPPluginCall) {
        let key = call.getString("key") ?? ""
        let biometric = call.getBool("biometric") ?? false
        var query = baseQuery(key, biometric)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        if biometric {
            let context = LAContext()
            context.localizedCancelTitle = "Use passphrase"
            context.localizedReason = call.getString("title") ?? "Unlock Tabby"
            query[kSecUseAuthenticationContext as String] = context
        }
        DispatchQueue.global(qos: .userInitiated).async {
            var result: AnyObject?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            switch status {
            case errSecSuccess:
                let value = (result as? Data).flatMap { String(data: $0, encoding: .utf8) }
                call.resolve(["value": value as Any])
            case errSecItemNotFound:
                if biometric && self.biometricItemWasInvalidated(key) {
                    UserDefaults.standard.removeObject(forKey: "tabby.secure.enabled.\(key)")
                    call.reject("BIOMETRIC_INVALIDATED\nbiometrics changed")
                } else {
                    call.resolve(["value": NSNull()])
                }
            case errSecUserCanceled:
                call.reject("BIOMETRIC_CANCELLED\ncancelled")
            case errSecAuthFailed:
                call.reject("BIOMETRIC_ERROR\nauthentication failed")
            default:
                call.reject("BIOMETRIC_ERROR\nkeychain status \(status)")
            }
        }
    }

    /// Items bound to .biometryCurrentSet disappear when Face ID / Touch ID enrollment changes.
    private func biometricItemWasInvalidated(_ key: String) -> Bool {
        return UserDefaults.standard.bool(forKey: "tabby.secure.enabled.\(key)")
    }
}
