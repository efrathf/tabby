// Saved logins (password manager entries), in the same format as desktop
// tabby-core/src/services/credentials.service.ts. They are vault secrets of
// type "credential", keyed by id only, and are not linked to any host.
import { stableStringify } from './crypto.ts'
import type { Payload } from './hosts.ts'

type Items = Record<string, any>

export const CREDENTIAL_TYPE = 'credential'

export interface Credential {
    id: string
    name: string
    url: string
    username: string
    email: string
    password: string
    keyFileName: string
    /** Key file contents, base64 */
    keyFile: string
    passphrase: string
    notes: string
    createdAt: number
    updatedAt: number
}

// Same order as desktop, so both write the same JSON for the same entry
const FIELDS = ['name', 'url', 'username', 'email', 'password', 'keyFileName', 'keyFile', 'passphrase', 'notes'] as const

export function emptyCredential (): Credential {
    return { id: '', name: '', url: '', username: '', email: '', password: '', keyFileName: '', keyFile: '', passphrase: '', notes: '', createdAt: 0, updatedAt: 0 }
}

export function credentialItemKey (id: string): string {
    return `secret:${CREDENTIAL_TYPE}:${stableStringify({ id })}`
}

function parse (secret: any): Credential|null {
    const id = secret?.key?.id
    if (secret?.type !== CREDENTIAL_TYPE || typeof id !== 'string' || !id || typeof secret.value !== 'string') {
        return null
    }
    let value: any
    try {
        value = JSON.parse(secret.value) ?? {}
    } catch {
        return null
    }
    const out = emptyCredential()
    out.id = id
    for (const f of FIELDS) {
        if (typeof value[f] === 'string') {
            out[f] = value[f]
        }
    }
    out.createdAt = Number(value.createdAt) || 0
    out.updatedAt = Number(value.updatedAt) || 0
    return out
}

export function credentialsFromPayload (payload: Payload): Credential[] {
    return Object.entries(payload.items)
        .filter(([k]) => k.startsWith('secret:'))
        .map(([, v]) => parse(v))
        .filter((c): c is Credential => !!c)
        .sort((a, b) => a.name.localeCompare(b.name))
}

/** Adds (empty id: newId is used) or replaces an entry. Returns new items (input untouched). */
export function saveCredential (items: Items, credential: Credential, newId: string, now = Date.now()): [Items, Credential] {
    const c: Credential = { ...emptyCredential(), ...credential }
    if (!c.id) {
        c.id = newId
        c.createdAt = now
    }
    c.createdAt ||= now
    c.updatedAt = now
    const value: Record<string, string|number> = { createdAt: c.createdAt, updatedAt: c.updatedAt }
    for (const f of FIELDS) {
        value[f] = c[f]
    }
    const out: Items = { ...items }
    out[credentialItemKey(c.id)] = { type: CREDENTIAL_TYPE, key: { id: c.id }, value: JSON.stringify(value) }
    return [out, c]
}

export function deleteCredential (items: Items, id: string): Items {
    const out: Items = { ...items }
    for (const [k, v] of Object.entries(out)) {
        if (k.startsWith('secret:') && v?.type === CREDENTIAL_TYPE && v.key?.id === id) {
            delete out[k]
        }
    }
    return out
}

export function validateCredential (c: Credential): string|null {
    if (!c.name.trim()) {
        return 'Enter a name'
    }
    if (!c.password && !c.keyFile && !c.username.trim() && !c.email.trim()) {
        return 'Add at least a username, email, password or key file'
    }
    return null
}

/** Letters, digits and symbols, without look-alikes (0/O, 1/l/I). Same set as desktop. */
const PASSWORD_CHARSET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+?'

export function generatePassword (length = 20): string {
    const limit = 256 - 256 % PASSWORD_CHARSET.length
    let out = ''
    while (out.length < length) {
        for (const b of crypto.getRandomValues(new Uint8Array(length * 2))) {
            if (b < limit && out.length < length) {
                out += PASSWORD_CHARSET[b % PASSWORD_CHARSET.length]
            }
        }
    }
    return out
}

/** "https://mail.google.com/x" -> "mail.google.com"; anything else as typed. */
export function siteOf (url: string): string {
    try {
        return new URL(url).host || url
    } catch {
        return url
    }
}

/** Only web addresses are opened; a bare "example.com" is treated as https. */
export function openableUrl (url: string): string|null {
    if (!url.trim()) {
        return null
    }
    const value = /^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : `https://${url}`
    try {
        const parsed = new URL(value)
        return ['http:', 'https:'].includes(parsed.protocol) && parsed.host ? parsed.toString() : null
    } catch {
        return null
    }
}
