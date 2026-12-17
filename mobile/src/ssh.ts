import { registerPlugin, type PluginListenerHandle } from '@capacitor/core'

/**
 * Native SSH bridge. On Android/iOS this is the Go engine (native/sshcore)
 * connecting directly from the phone. In a desktop browser (development only)
 * it talks to native/devbridge over a local WebSocket.
 */

export interface ConnectOptions {
    id: string
    host: string
    port: number
    user: string
    password?: string
    privateKey?: string
    passphrase?: string
    /** Trusted server key ("ssh-ed25519 AAAA…"); empty on first connection */
    knownHostKey?: string
    cols: number
    rows: number
}

export interface SshPlugin {
    connect (options: ConnectOptions): Promise<void>
    write (options: { id: string, data: string }): Promise<void>
    resize (options: { id: string, cols: number, rows: number }): Promise<void>
    /** Runs one command on its own channel of the session (never in the shell). */
    probe (options: { id: string, command: string, maxBytes: number, timeoutMs: number }): Promise<{ output: string }>
    disconnect (options: { id: string }): Promise<void>
    addListener (event: 'data', fn: (e: { id: string, data: string }) => void): Promise<PluginListenerHandle>
    addListener (event: 'close', fn: (e: { id: string, reason: string }) => void): Promise<PluginListenerHandle>
}

export const Ssh = registerPlugin<SshPlugin>('Ssh', {
    web: () => import('./ssh-web.ts').then(m => new m.SshWeb()),
})

export type SshErrorCode =
    'HOSTKEY_UNKNOWN' | 'HOSTKEY_CHANGED' | 'PASSPHRASE_NEEDED' | 'AUTH_FAILED' | 'BAD_KEY' | 'CONNECT_FAILED'

export interface SshError {
    code: SshErrorCode
    /** HOSTKEY_*: [key line, fingerprint]; others: [detail] */
    details: string[]
}

const CODES: SshErrorCode[] = ['HOSTKEY_UNKNOWN', 'HOSTKEY_CHANGED', 'PASSPHRASE_NEEDED', 'AUTH_FAILED', 'BAD_KEY', 'CONNECT_FAILED']

export function parseSshError (e: unknown): SshError {
    const message = String((e as any)?.message ?? e ?? '')
    const [first, ...rest] = message.split('\n')
    if ((CODES as string[]).includes(first)) {
        return { code: first as SshErrorCode, details: rest }
    }
    return { code: 'CONNECT_FAILED', details: [message] }
}

// ---- base64 <-> bytes (fast path for terminal traffic) ----

export function base64ToBytes (b64: string): Uint8Array {
    const bin = atob(b64)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) {
        out[i] = bin.charCodeAt(i)
    }
    return out
}

export function bytesToBase64 (bytes: Uint8Array): string {
    let bin = ''
    for (let i = 0; i < bytes.length; i += 0x8000) {
        bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
    }
    return btoa(bin)
}

// ---- trusted host keys (public data, kept per device like ~/.ssh/known_hosts) ----

const KNOWN_HOSTS = 'tm.knownHosts'

function knownHosts (): Record<string, string> {
    try {
        return JSON.parse(localStorage.getItem(KNOWN_HOSTS) ?? '{}')
    } catch {
        return {}
    }
}

export function getKnownHostKey (host: string, port: number): string {
    return knownHosts()[`${host}:${port}`] ?? ''
}

export function setKnownHostKey (host: string, port: number, keyLine: string): void {
    const all = knownHosts()
    all[`${host}:${port}`] = keyLine
    localStorage.setItem(KNOWN_HOSTS, JSON.stringify(all))
}
