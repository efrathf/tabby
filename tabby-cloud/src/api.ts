import * as http from 'http'
import * as https from 'https'
import * as os from 'os'
import * as crypto from 'crypto'
import { Injectable, NgZone } from '@angular/core'
import { Subject, Observable } from 'rxjs'
import { ConfigService, wrapPromise } from 'tabby-core'
import { EncryptedVault } from './crypto'

const REQUEST_TIMEOUT_MS = 30000
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024

function notFoundAsNull (e: any): null {
    if (e instanceof CloudApiError && e.status === 404) {
        return null
    }
    throw e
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

function parseServerUrl (server: string, path: string): URL|null {
    try {
        return new URL('api/v1/' + path, server.replace(/\/*$/, '/'))
    } catch {
        return null
    }
}

export class CloudApiError extends Error {
    constructor (public status: number, message: string, public nextAction?: string) {
        super(message)
    }
}

export interface LoginResult {
    access_token?: string
    refresh_token?: string
    expires_in?: number
    /** Set instead of tokens when the account has 2FA: pass it to verifyTotp */
    session_id?: string
}

export interface RemoteVault extends EncryptedVault {
    id: string
    version: number
    content_hash: string
    updated_at: string
}

export interface RemoteVaultMeta {
    id: string
    version: number
    content_hash: string
    updated_at: string
}

/**
 * Client for the sync backend. Uses Node's http/https rather than fetch so the
 * renderer's file:// origin does not need to be allowed by the server's CORS.
 */
@Injectable({ providedIn: 'root' })
export class CloudApiService {
    get loggedOut$ (): Observable<void> { return this.loggedOut }

    private accessToken: string|null = null
    private refreshing: Promise<void>|null = null
    private loggedOut = new Subject<void>()

    constructor (
        private config: ConfigService,
        private zone: NgZone,
    ) { }

    isLoggedIn (): boolean {
        return !!this.config.store.cloud.refreshToken
    }

    // ---- auth ----

    async login (email: string, password: string): Promise<LoginResult> {
        const result = await this.request<LoginResult>('POST', 'auth/login', { email, password, device: this.device() }, false)
        await this.acceptTokens(result, email)
        return result
    }

    async verifyTotp (sessionId: string, code: string, email: string): Promise<void> {
        const result = await this.request<LoginResult>('POST', 'auth/verify-totp', { totp: code, totp_secret: sessionId, device: this.device() }, false)
        await this.acceptTokens(result, email)
    }

    /** Sends a 6-digit code to the email; returns the otp_secret for verifyRegister. */
    async register (email: string, password: string): Promise<string> {
        const result = await this.request<{ otp_secret: string }>('POST', 'auth/register', { email, password }, false)
        return result.otp_secret
    }

    async verifyRegister (otpSecret: string, code: string, email: string): Promise<void> {
        const result = await this.request<LoginResult>('POST', 'auth/verify-register', { otp: code, otp_secret: otpSecret, device: this.device() }, false)
        await this.acceptTokens(result, email)
    }

    async logout (): Promise<void> {
        const refreshToken = this.config.store.cloud.refreshToken
        if (refreshToken) {
            await this.request('POST', 'auth/logout', { refresh_token: refreshToken }, false).catch(() => null)
        }
        await this.forgetSession()
    }

    // ---- vault ----

    async getVaultMeta (): Promise<RemoteVaultMeta|null> {
        return this.request<RemoteVaultMeta>('GET', 'tabby/vault/meta').catch(e => notFoundAsNull(e))
    }

    async getVault (): Promise<RemoteVault|null> {
        return this.request<RemoteVault>('GET', 'tabby/vault').catch(e => notFoundAsNull(e))
    }

    /** Throws CloudApiError with status 409 when baseVersion is no longer current. */
    async saveVault (baseVersion: number, vault: EncryptedVault): Promise<RemoteVault> {
        return this.request<RemoteVault>('PUT', 'tabby/vault', { base_version: baseVersion, ...vault })
    }

    async deleteVault (): Promise<void> {
        await this.request('DELETE', 'tabby/vault').catch(e => notFoundAsNull(e))
    }

    // ---- plumbing ----

    private async acceptTokens (result: LoginResult, email: string): Promise<void> {
        if (!result.access_token || !result.refresh_token) {
            return
        }
        this.accessToken = result.access_token
        this.config.store.cloud.refreshToken = result.refresh_token
        this.config.store.cloud.email = email
        this.config.store.cloud.offline = false
        await this.config.save()
    }

    private async forgetSession (): Promise<void> {
        this.accessToken = null
        this.config.store.cloud.refreshToken = null
        await this.config.save()
        this.loggedOut.next()
    }

    private async refresh (): Promise<void> {
        this.refreshing ??= (async () => {
            try {
                const refreshToken = this.config.store.cloud.refreshToken
                if (!refreshToken) {
                    throw new CloudApiError(401, 'Not logged in', 'logout')
                }
                const result = await this.request<LoginResult>('POST', 'auth/refresh-token', { refresh_token: refreshToken, device: this.device() }, false)
                if (!result.access_token || !result.refresh_token) {
                    throw new CloudApiError(401, 'The server did not return a session', 'logout')
                }
                this.accessToken = result.access_token
                // Refresh tokens rotate: the old one is now revoked
                this.config.store.cloud.refreshToken = result.refresh_token
                await this.config.save()
            } catch (e) {
                if (e instanceof CloudApiError && (e.status === 401 || e.nextAction === 'logout')) {
                    await this.forgetSession()
                }
                throw e
            } finally {
                this.refreshing = null
            }
        })()
        return this.refreshing
    }

    private async request<T> (method: string, path: string, body?: any, authenticated = true): Promise<T> {
        if (authenticated && !this.accessToken) {
            await this.refresh()
        }
        try {
            return await this.send<T>(method, path, body, authenticated)
        } catch (e) {
            if (authenticated && e instanceof CloudApiError && e.status === 401) {
                await this.refresh()
                return this.send<T>(method, path, body, authenticated)
            }
            throw e
        }
    }

    private send<T> (method: string, path: string, body: any, authenticated: boolean): Promise<T> {
        const { server, apiKey } = this.config.store.cloud
        const url = parseServerUrl(server, path)
        if (!url) {
            return Promise.reject(new CloudApiError(0, `Invalid server address: ${server}`))
        }
        const isLocal = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
        if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocal)) {
            // Tokens and the (encrypted) vault must not travel in clear text
            return Promise.reject(new CloudApiError(0, 'The server address must start with https:// (http:// is only allowed for localhost)'))
        }

        const payload = body !== undefined ? Buffer.from(JSON.stringify(body), 'utf-8') : undefined
        const headers: Record<string, string|number> = {
            Accept: 'application/json',
            'Accept-Language': 'en',
            ApiKey: apiKey ?? '',
        }
        if (payload) {
            headers['Content-Type'] = 'application/json'
            headers['Content-Length'] = payload.length
        }
        if (authenticated && this.accessToken) {
            headers.Authorization = `Bearer ${this.accessToken}`
        }

        const promise = new Promise<T>((resolve, reject) => {
            const transport = url.protocol === 'https:' ? https : http
            const req = transport.request(url, { method, headers, timeout: REQUEST_TIMEOUT_MS }, res => {
                const chunks: Buffer[] = []
                let size = 0
                res.on('data', (chunk: Buffer) => {
                    size += chunk.length
                    if (size > MAX_RESPONSE_BYTES) {
                        req.destroy(new CloudApiError(0, 'The server response is too large'))
                        return
                    }
                    chunks.push(chunk)
                })
                res.on('end', () => {
                    const status = res.statusCode ?? 0
                    let json: any = null
                    try {
                        json = JSON.parse(Buffer.concat(chunks).toString('utf-8') || 'null')
                    } catch {
                        // non-JSON body; handled below
                    }
                    if (status >= 200 && status < 300 && json) {
                        resolve(json.data as T)
                        return
                    }
                    reject(new CloudApiError(status, errorMessage(json, status), json?.next_action))
                })
            })
            req.on('timeout', () => req.destroy(new CloudApiError(0, 'The server did not answer in time')))
            req.on('error', err => reject(err instanceof CloudApiError ? err : new CloudApiError(0, `Cannot reach the server (${err.message})`)))
            if (payload) {
                req.write(payload)
            }
            req.end()
        })
        return wrapPromise(this.zone, promise)
    }

    private device (): Record<string, string> {
        let id = window.localStorage.tabbyCloudDeviceId
        if (!id) {
            id = crypto.randomUUID()
            window.localStorage.tabbyCloudDeviceId = id
        }
        return {
            device_unique_id: id,
            device_name: `Tabby on ${os.hostname()}`,
            os_family: process.platform,
            os_version: os.release(),
            device_category: 'desktop',
        }
    }
}
