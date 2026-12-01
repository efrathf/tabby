import UIKit
import Capacitor

/// Registers the app's own native plugins (SSH).
class MainViewController: CAPBridgeViewController {
    override open func capacitorDidLoad() {
        bridge?.registerPluginInstance(SshPlugin())
        bridge?.registerPluginInstance(SecureStorePlugin())
    }

    override open func router() -> Router {
        return AppRouter()
    }
}

/// Capacitor's router checks `URL(fileURLWithPath: path).pathExtension`, but an empty
/// path resolves against the current directory, which on recent iOS SDKs has an
/// extension; the app root then maps to the `public` folder and the page is blank.
/// Judge the extension from the request path itself instead.
struct AppRouter: Router {
    var basePath: String = ""

    func route(for path: String) -> String {
        let lastComponent = path.split(separator: "/").last.map(String.init) ?? ""
        if (lastComponent as NSString).pathExtension.isEmpty {
            return basePath + "/index.html"
        }
        return basePath + path
    }
}
