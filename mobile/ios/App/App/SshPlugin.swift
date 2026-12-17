import Foundation
import Capacitor
import Sshcore

/// Receives output from the shared Go SSH engine (Sshcore.xcframework).
private final class SessionListener: NSObject, SshcoreListenerProtocol {
    let id: String
    weak var plugin: SshPlugin?

    init(id: String, plugin: SshPlugin) {
        self.id = id
        self.plugin = plugin
    }

    func onData(_ data: Data?) {
        guard let data = data, !data.isEmpty else { return }
        plugin?.notifyListeners("data", data: ["id": id, "data": data.base64EncodedString()])
    }

    func onClose(_ reason: String?) {
        plugin?.sessionClosed(id: id, reason: reason ?? "")
    }
}

/// Thin bridge between the web UI and the Go SSH engine. The TCP connection is
/// opened by this device. Events: "data" {id, data(base64)}, "close" {id, reason}.
@objc(SshPlugin)
public class SshPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "SshPlugin"
    public let jsName = "Ssh"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "connect", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "write", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "resize", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "probe", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "disconnect", returnType: CAPPluginReturnPromise),
    ]

    private struct Entry {
        let session: SshcoreSession
        // One serial queue per session keeps keystrokes in order
        let writer: DispatchQueue
    }

    private let lock = NSLock()
    private var sessions: [String: Entry] = [:]
    private var closedEarly: Set<String> = []

    @objc func connect(_ call: CAPPluginCall) {
        guard let id = call.getString("id"), let host = call.getString("host"), let config = SshcoreNewConfig() else {
            call.reject("CONNECT_FAILED\ninvalid session")
            return
        }
        config.host = host
        config.port = call.getInt("port") ?? 22
        config.user = call.getString("user") ?? ""
        config.password = call.getString("password") ?? ""
        config.privateKey = call.getString("privateKey") ?? ""
        config.passphrase = call.getString("passphrase") ?? ""
        config.knownHostKey = call.getString("knownHostKey") ?? ""
        config.cols = call.getInt("cols") ?? 80
        config.rows = call.getInt("rows") ?? 24

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            var error: NSError?
            let listener = SessionListener(id: id, plugin: self)
            let session = SshcoreConnect(config, listener, &error)
            guard let session = session, error == nil else {
                call.reject(error?.localizedDescription ?? "CONNECT_FAILED")
                return
            }
            self.lock.lock()
            if self.closedEarly.remove(id) == nil {
                self.sessions[id] = Entry(session: session, writer: DispatchQueue(label: "tabby.ssh.write.\(id)"))
            }
            self.lock.unlock()
            call.resolve()
        }
    }

    @objc func write(_ call: CAPPluginCall) {
        guard let entry = entry(call.getString("id")),
              let b64 = call.getString("data"),
              let data = Data(base64Encoded: b64) else {
            call.reject("not connected")
            return
        }
        entry.writer.async {
            // a failure here is reported by the close event
            try? entry.session.write(data)
        }
        call.resolve()
    }

    @objc func resize(_ call: CAPPluginCall) {
        if let entry = entry(call.getString("id")) {
            try? entry.session.resize(call.getInt("cols") ?? 80, rows: call.getInt("rows") ?? 24)
        }
        call.resolve()
    }

    /// Runs one command on its own channel (not in the shell); resolves {output}.
    @objc func probe(_ call: CAPPluginCall) {
        guard let entry = entry(call.getString("id")), let command = call.getString("command") else {
            call.reject("not connected")
            return
        }
        let maxBytes = call.getInt("maxBytes") ?? 16384
        let timeoutMs = call.getInt("timeoutMs") ?? 10000
        DispatchQueue.global(qos: .utility).async {
            var error: NSError?
            let output = entry.session.runProbe(command, maxBytes: maxBytes, timeoutMs: timeoutMs, error: &error)
            if let error = error {
                call.reject(error.localizedDescription)
            } else {
                call.resolve(["output": output])
            }
        }
    }

    @objc func disconnect(_ call: CAPPluginCall) {
        if let entry = entry(call.getString("id")) {
            DispatchQueue.global().async { entry.session.close() }
        }
        call.resolve()
    }

    func sessionClosed(id: String, reason: String) {
        lock.lock()
        if sessions.removeValue(forKey: id) == nil {
            closedEarly.insert(id)
        }
        lock.unlock()
        notifyListeners("close", data: ["id": id, "reason": reason])
    }

    private func entry(_ id: String?) -> Entry? {
        guard let id = id else { return nil }
        lock.lock()
        defer { lock.unlock() }
        return sessions[id]
    }

    deinit {
        for entry in sessions.values {
            entry.session.close()
        }
    }
}
