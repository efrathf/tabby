import { ConfigProvider } from 'tabby-core'

/** @hidden */
export class CloudConfigProvider extends ConfigProvider {
    defaults = {
        cloud: {
            // Base URL of the sync backend, without /api/v1
            server: 'http://localhost:8090',
            // Static key the backend expects in the ApiKey header
            apiKey: '',
            email: null,
            refreshToken: null,
            // Set when the user chose "Continue without an account"
            offline: false,
            // Local shell profiles point at paths on this machine, so they stay local by default
            syncLocalShellProfiles: false,
        },
    }
}
