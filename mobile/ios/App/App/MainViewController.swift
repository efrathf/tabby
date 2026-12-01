import UIKit
import Capacitor

/// Registers the app's own native plugins (SSH).
class MainViewController: CAPBridgeViewController {
    override open func capacitorDidLoad() {
        bridge?.registerPluginInstance(SshPlugin())
        bridge?.registerPluginInstance(SecureStorePlugin())
    }
}
