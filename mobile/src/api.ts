import type { EncryptedVault } from './crypto.ts'
import { SecureStore } from './secure.ts'

/** Same endpoints as tabby-cloud/src/api.ts on desktop. */

const REQUEST_TIMEOUT_MS = 30000

export class ApiError extends Error {
    constructor (public status: number, message: string, public nextAction?: string) {
        super(message)
    }
}

export interface LoginResult {
    access_token?: string
    refresh_token?: string
    /** Set instead of tokens when the account has 2FA */
    session_id?: string
}

export interface RemoteVault extends EncryptedVault {
    id: string
    version: number
    updated_at: string
}

const K = {
    server: 'tm.server',
    apiKey: 'tm.apiKey',
    email: 'tm.email',
    refreshToken: 'tm.refreshToken',
    deviceId: 'tm.deviceId',
}

export const settings = {
    get server (): string { return localStorage.getItem(K.server) ?? 'http://10.0.2.2:8090' },
    set server (v: string) { localStorage.setItem(K.server, v.trim()) },
    get apiKey (): string { return localStorage.getItem(K.apiKey) ?? '' },
    set apiKey (v: string) { localStorage.setItem(K.apiKey, v.trim()) },
    get email (): string|null { return localStorage.getItem(K.email) },
}

const PRIVATE_HOST = /^(localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)$/

/** https anywhere; plain http only to this device / your LAN (development). */
export function checkServer (server: string): { url: URL|null, error?: string, insecure?: boolean } {
    let url: URL
    try {
        url = new URL(server.replace(/\/*$/, '/'))
    } catch {
        return { url: null, error: 'Invalid server address' }
    }
    if (url.protocol === 'https:') {
        return { url }
    }
    if (url.protocol === 'http:' && PRIVATE_HOST.test(url.hostname)) {
        return { url, insecure: true }
    }
    return { url: null, error: 'The server address must start with https:// (http:// only for a local network address)' }
}

function errorMessage (json: any, status: number): string {
    if (json?.errors && typeof json.errors === 'object') {
        const first = Object.values(json.errors)[0]
        if (first) {
            return Array.isArray(first) ? String(first[0]) : String(first)
        }
    }
    return json?.message || `The server answered with status ${status}`
}

function device (): Record<string, string> {
    let id = localStorage.getItem(K.deviceId)
    if (!id) {
        id = crypto.randomUUID()
        localStorage.setItem(K.deviceId, id)
    }
    const ua = navigator.userAgent
    const os = /iPhone|iPad|iPod/.test(ua) ? 'ios' : /Android/.test(ua) ? 'android' : 'web'
    return {
        device_unique_id: id,
        device_name: `Tabby mobile (${os})`,
        os_family: os,
        device_category: 'mobile',
    }
}

let accessToken: string|null = null
let refreshing: Promise<void>|null = null
const loggedOutListeners: (() => void)[] = []

export function onLoggedOut (fn: () => void): void {
    loggedOutListeners.push(fn)
}

// ---- refresh token: Android Keystore / iOS Keychain, never plain storage ----

const TOKEN_ENTRY = 'refreshToken'
let tokenCache: string|null|undefined

async function getRefreshToken (): Promise<string|null> {
    if (tokenCache === undefined) {
        // one-time move from older versions that kept it in localStorage
        const legacy = localStorage.getItem(K.refreshToken)
        if (legacy) {
            await SecureStore.set({ key: TOKEN_ENTRY, value: legacy })
            localStorage.removeItem(K.refreshToken)
        }
        tokenCache = (await SecureStore.get({ key: TOKEN_ENTRY })).value
    }
    return tokenCache
}

async function setRefreshToken (token: string|null): Promise<void> {
    tokenCache = token
    if (token) {
        await SecureStore.set({ key: TOKEN_ENTRY, value: token })
    } else {
        await SecureStore.remove({ key: TOKEN_ENTRY })
    }
}

export async function isLoggedIn (): Promise<boolean> {
    return !!await getRefreshToken()
}

async function acceptTokens (result: LoginResult, email: string): Promise<void> {
    if (!result.access_token || !result.refresh_token) {
        return
    }
    accessToken = result.access_token
    await setRefreshToken(result.refresh_token)
    localStorage.setItem(K.email, email)
}

async function forgetSession (): Promise<void> {
    accessToken = null
    await setRefreshToken(null)
    loggedOutListeners.forEach(fn => fn())
}

async function send<T> (method: string, path: string, body: unknown, authenticated: boolean): Promise<T> {
    const { url: base, error } = checkServer(settings.server)
    if (!base) {
        throw new ApiError(0, error!)
    }
    const headers: Record<string, string> = {
        Accept: 'application/json',
        'Accept-Language': 'en',
        ApiKey: settings.apiKey,
    }
    if (body !== undefined) {
        headers['Content-Type'] = 'application/json'
    }
    if (authenticated && accessToken) {
        headers.Authorization = `Bearer ${accessToken}`
    }
    let res: Response
    try {
        res = await Promise.race([
            fetch(new URL('api/v1/' + path, base), {
                method,
                headers,
                body: body !== undefined ? JSON.stringify(body) : undefined,
            }),
            new Promise<never>((_, reject) => setTimeout(() => reject(new Error('timed out')), REQUEST_TIMEOUT_MS)),
        ])
    } catch (e: any) {
        throw new ApiError(0, `Cannot reach the server (${e?.message ?? e})`)
    }
    let json: any = null
    try {
        json = await res.json()
    } catch {
        // non-JSON body; handled below
    }
    if (res.ok && json) {
        return json.data as T
    }
    throw new ApiError(res.status, errorMessage(json, res.status), json?.next_action)
}

async function refresh (): Promise<void> {
    refreshing ??= (async () => {
        try {
            const refreshToken = await getRefreshToken()
            if (!refreshToken) {
                throw new ApiError(401, 'Not logged in', 'logout')
            }
            const result = await send<LoginResult>('POST', 'auth/refresh-token', { refresh_token: refreshToken, device: device() }, false)
            if (!result.access_token || !result.refresh_token) {
                throw new ApiError(401, 'The server did not return a session', 'logout')
            }
            accessToken = result.access_token
            // Refresh tokens rotate: the old one is now revoked
            await setRefreshToken(result.refresh_token)
        } catch (e) {
            if (e instanceof ApiError && (e.status === 401 || e.nextAction === 'logout')) {
                await forgetSession()
            }
            throw e
        } finally {
            refreshing = null
        }
    })()
    return refreshing
}

async function request<T> (method: string, path: string, body?: unknown, authenticated = true): Promise<T> {
    if (authenticated && !accessToken) {
        await refresh()
    }
    try {
        return await send<T>(method, path, body, authenticated)
    } catch (e) {
        if (authenticated && e instanceof ApiError && e.status === 401) {
            await refresh()
            return send<T>(method, path, body, authenticated)
        }
        throw e
    }
}

export async function login (email: string, password: string): Promise<LoginResult> {
    const result = await request<LoginResult>('POST', 'auth/login', { email, password, device: device() }, false)
    await acceptTokens(result, email)
    return result
}

export async function verifyTotp (sessionId: string, code: string, email: string): Promise<void> {
    const result = await request<LoginResult>('POST', 'auth/verify-totp', { totp: code, totp_secret: sessionId, device: device() }, false)
    await acceptTokens(result, email)
}

export async function logout (): Promise<void> {
    const refreshToken = await getRefreshToken()
    if (refreshToken) {
        await send('POST', 'auth/logout', { refresh_token: refreshToken }, false).catch(() => null)
    }
    await forgetSession()
}

/** null when this account has no vault yet. */
export async function getVault (): Promise<RemoteVault|null> {
    try {
        return await request<RemoteVault>('GET', 'tabby/vault')
    } catch (e) {
        if (e instanceof ApiError && e.status === 404) {
            return null
        }
        throw e
    }
}

/** Throws ApiError 409 when baseVersion is no longer the latest. */
export async function saveVault (baseVersion: number, vault: EncryptedVault): Promise<RemoteVault> {
    return request<RemoteVault>('PUT', 'tabby/vault', { base_version: baseVersion, ...vault })
}
