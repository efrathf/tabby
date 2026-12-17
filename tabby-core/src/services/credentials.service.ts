import * as crypto from 'crypto'
import { Injectable } from '@angular/core'
import { Observable } from 'rxjs'
import { VaultService, VaultSecret } from './vault.service'

/**
 * Saved logins (password manager entries). They are vault secrets of their own
 * type and are not linked to any SSH profile: adding, editing or deleting one
 * never touches a host, and the other way round.
 *
 * The secret key holds only the id, so renaming an entry keeps the same key
 * (and the cloud sync sees an edit, not a delete plus an add). Everything else,
 * including the key file itself, lives in the value as JSON.
 */
export const VAULT_SECRET_TYPE_CREDENTIAL = 'credential'

export interface Credential {
    id: string
    /** Site or account title, e.g. "Gmail – work" */
    name: string
    url: string
    username: string
    email: string
    password: string
    /** File name of the attached key, e.g. id_ed25519 */
    keyFileName: string
    /** Key file contents, base64 */
    keyFile: string
    /** Passphrase for the key file */
    passphrase: string
    notes: string
    createdAt: number
    updatedAt: number
}

export interface CredentialSecret extends VaultSecret {
    key: { id: string }
}

const FIELDS: (keyof Omit<Credential, 'id' | 'createdAt' | 'updatedAt'>)[] = [
    'name', 'url', 'username', 'email', 'password', 'keyFileName', 'keyFile', 'passphrase', 'notes',
]

export function emptyCredential (): Credential {
    return {
        id: '',
        name: '',
        url: '',
        username: '',
        email: '',
        password: '',
        keyFileName: '',
        keyFile: '',
        passphrase: '',
        notes: '',
        createdAt: 0,
        updatedAt: 0,
    }
}

function parseCredential (secret: VaultSecret): Credential|null {
    const id = secret.key['id']
    if (typeof id !== 'string' || !id) {
        return null
    }
    let value: any = {}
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

function toSecret (c: Credential): CredentialSecret {
    const value: Record<string, string|number> = { createdAt: c.createdAt, updatedAt: c.updatedAt }
    for (const f of FIELDS) {
        value[f] = c[f]
    }
    return {
        type: VAULT_SECRET_TYPE_CREDENTIAL,
        key: { id: c.id },
        value: JSON.stringify(value),
    }
}

/** Letters, digits and symbols, without look-alikes (0/O, 1/l/I). */
const PASSWORD_CHARSET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+?'

export function generatePassword (length = 20): string {
    // Rejection sampling keeps every character equally likely
    const limit = 256 - 256 % PASSWORD_CHARSET.length
    let out = ''
    while (out.length < length) {
        for (const b of crypto.randomBytes(length * 2)) {
            if (b < limit && out.length < length) {
                out += PASSWORD_CHARSET[b % PASSWORD_CHARSET.length]
            }
        }
    }
    return out
}

@Injectable({ providedIn: 'root' })
export class CredentialsService {
    /** Fires whenever the vault changes (local edits and synced changes alike). */
    get changed$ (): Observable<void> { return this.vault.contentChanged$ }

    constructor (private vault: VaultService) { }

    isEnabled (): boolean {
        return this.vault.isEnabled()
    }

    /** True when reading does not need to ask for the passphrase. */
    isUnlocked (): boolean {
        return this.vault.isOpen()
    }

    /** Creates the vault (asks for a new passphrase) when there is none yet. */
    async enable (): Promise<void> {
        await this.vault.setEnabled(true)
    }

    /** Returns null when there is no vault. May ask for the passphrase. */
    async list (): Promise<Credential[]|null> {
        const content = await this.vault.load()
        if (!content) {
            return null
        }
        return content.secrets
            .filter(s => s.type === VAULT_SECRET_TYPE_CREDENTIAL)
            .map(parseCredential)
            .filter((c): c is Credential => !!c)
            .sort((a, b) => a.name.localeCompare(b.name))
    }

    /** Adds a new entry (when id is empty) or replaces the one with the same id. */
    async save (credential: Credential): Promise<Credential> {
        const now = Date.now()
        const c: Credential = { ...credential }
        if (!c.id) {
            c.id = crypto.randomUUID()
            c.createdAt = now
        }
        c.createdAt ||= now
        c.updatedAt = now
        await this.vault.addSecret(toSecret(c))
        return c
    }

    async remove (id: string): Promise<void> {
        await this.vault.removeSecret(VAULT_SECRET_TYPE_CREDENTIAL, { id })
    }
}
