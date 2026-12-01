import { registerPlugin, WebPlugin } from '@capacitor/core'

/**
 * Secrets in the Android Keystore / iOS Keychain (see SecureStorePlugin.java/.swift).
 * biometric: true entries can only be read after a fingerprint / Face ID check and
 * are destroyed when the enrolled biometrics change.
 */
export interface SecureStorePlugin {
    isBiometricAvailable (): Promise<{ available: boolean, enrolled: boolean, type?: 'face' | 'fingerprint' }>
    has (o: { key: string, biometric?: boolean }): Promise<{ exists: boolean }>
    set (o: { key: string, value: string, biometric?: boolean, title?: string }): Promise<void>
    get (o: { key: string, biometric?: boolean, title?: string }): Promise<{ value: string|null }>
    remove (o: { key: string }): Promise<void>
}

/**
 * Browser fallback for `npm run dev` only. Plain entries use localStorage;
 * biometrics are unavailable unless a dev test turns on a simulated sensor.
 * The mobile apps always use the native plugin.
 */
class SecureStoreWeb extends WebPlugin implements SecureStorePlugin {
    private simulated (): boolean {
        return import.meta.env.DEV && localStorage.getItem('tm.devBiometric') === '1'
    }

    async isBiometricAvailable (): Promise<{ available: boolean, enrolled: boolean }> {
        return { available: this.simulated(), enrolled: this.simulated() }
    }

    async has ({ key, biometric }: { key: string, biometric?: boolean }): Promise<{ exists: boolean }> {
        return { exists: localStorage.getItem(`tm.sec.${biometric ? 'b' : 'p'}.${key}`) !== null }
    }

    async set ({ key, value, biometric }: { key: string, value: string, biometric?: boolean }): Promise<void> {
        if (biometric && !this.simulated()) {
            throw new Error('BIOMETRIC_UNAVAILABLE\nnot on this device')
        }
        localStorage.setItem(`tm.sec.${biometric ? 'b' : 'p'}.${key}`, value)
    }

    async get ({ key, biometric }: { key: string, biometric?: boolean }): Promise<{ value: string|null }> {
        if (biometric) {
            if (!this.simulated()) {
                throw new Error('BIOMETRIC_UNAVAILABLE\nnot on this device')
            }
            if (localStorage.getItem('tm.devBiometricCancel') === '1') {
                throw new Error('BIOMETRIC_CANCELLED\ncancelled')
            }
        }
        return { value: localStorage.getItem(`tm.sec.${biometric ? 'b' : 'p'}.${key}`) }
    }

    async remove ({ key }: { key: string }): Promise<void> {
        localStorage.removeItem(`tm.sec.p.${key}`)
        localStorage.removeItem(`tm.sec.b.${key}`)
    }
}

export const SecureStore = registerPlugin<SecureStorePlugin>('SecureStore', {
    web: () => new SecureStoreWeb(),
})

export function secureErrorCode (e: unknown): string {
    return String((e as any)?.message ?? e ?? '').split('\n')[0]
}
