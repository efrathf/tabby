import type { CapacitorConfig } from '@capacitor/cli'

const config: CapacitorConfig = {
    appId: 'com.tabbycloud.mobile',
    appName: 'Tabby',
    webDir: 'dist',
    plugins: {
        // Route fetch() through the native HTTP stack: no CORS needed on the backend
        CapacitorHttp: { enabled: true },
        // Resize the web view above the soft keyboard so the terminal stays visible
        Keyboard: { resize: 'native', resizeOnFullScreen: true },
    },
    server: {
        // Development only: lets the phone reach a backend on your LAN over http://.
        // Remove once the backend is deployed behind https://.
        cleartext: true,
    },
}

export default config
