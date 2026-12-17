import { sha256Hex, stableStringify, toBase64 } from './crypto.ts'
import { type DetectedOs, OS_ICONS } from './osIcons.ts'

/** Host list from the decrypted vault payload (same format as desktop), and host edits. */

export interface Payload {
    format: number
    items: Record<string, any>
}

export const PAYLOAD_FORMAT = 1

export interface Host {
    id: string
    name: string
    type: string
    host: string
    port: number
    user: string
    group: string
    groupId: string
    /** Saved SSH password for this user@host:port, if any */
    password: string|null
    /** Private keys stored in the vault (PEM text) */
    keys: { description: string, data: string }[]
    /** Key file paths that only exist on the desktop that added them */
    missingKeys: number
    /** Desktop jump host (not supported on mobile yet) */
    jumpHost: string|null
    /**
     * For a host without username: the users with a saved password for this
     * server (or a default one), so the username prompt can offer them and the
     * password is used without asking, like desktop.
     */
    logins: { user: string, password: string }[]
    /**
     * Saved passwords that may belong to this host but cannot be matched safely:
     * same user under another server name nobody uses any more (e.g. the host
     * was renamed from a hostname to its IP), or several users when the host has
     * no username. Only ever used after the user confirms.
     */
    suggestions: PasswordSuggestion[]
    /** Operating system seen at the last connection (desktop or mobile), if known */
    os: DetectedOs|null
}

export interface PasswordSuggestion {
    user: string
    host: string
    port: number
    password: string
    reason: 'other-server' | 'choose-user'
}

type Items = Record<string, any>

/** Does an ssh:password secret key belong to this connection? (port defaults to 22) */
function sameConnection (key: any, o: any): boolean {
    return key?.host === o.host && (key?.user ?? '') === (o.user ?? '') && (Number(key?.port) || 22) === (Number(o.port) || 22)
}

/**
 * Same lookup as desktop Tabby (VaultService.getSecret): the exact
 * user@host:port first, then a "default" password saved with an empty server
 * name for that user and port (used for any server).
 */
export function findSavedPassword (passwords: any[], user: string, host: string, port: number): string|null {
    const portOf = (k: any): number => Number(k?.port) || 22
    const exact = passwords.find(s => (s.key?.user ?? '') === user && s.key?.host === host && portOf(s.key) === port)
    if (exact) {
        return exact.value
    }
    const fallback = passwords.find(s => (s.key?.user ?? '') === user && (s.key?.host ?? '') === '' && portOf(s.key) === port)
    return fallback?.value ?? null
}

function decodeBase64Text (b64: string): string {
    try {
        return new TextDecoder().decode(Uint8Array.from(atob(b64), c => c.charCodeAt(0)))
    } catch {
        return ''
    }
}

export function hostsFromPayload (payload: Payload): Host[] {
    if (payload.format !== PAYLOAD_FORMAT) {
        throw new Error('This vault was saved by a newer version of Tabby. Update the app.')
    }
    const values = Object.entries(payload.items ?? {})
    const pick = (prefix: string): any[] => values.filter(([k]) => k.startsWith(prefix)).map(([, v]) => v)

    const groups = new Map<string, string>(pick('group:').map(g => [g.id, g.name ?? '']))
    const secrets = pick('secret:')
    const passwords = secrets.filter(s => s.type === 'ssh:password')
    const files = new Map<string, any>(secrets.filter(s => s.type === 'file').map(s => [s.key?.id, s]))

    const usedHosts = new Set(pick('profile:').map(p => p.options?.host))
    const hosts: Host[] = pick('profile:').map(p => {
        const o = p.options ?? {}
        const port = Number(o.port) || 22
        let user = o.user ?? ''
        // Where desktop Tabby may keep the password, in the order it tries them:
        // 1. in the host itself (imported / hand-edited configs)
        // 2. in the vault, keyed by user@host:port
        // 3. in the vault under the username typed at login, when the host has none
        let password: string|null = typeof o.password === 'string' && o.password ? o.password : null
        password ??= user ? findSavedPassword(passwords, user, o.host ?? '', port) : null
        if (password === null && !user) {
            const candidates = passwords.filter(s => s.key?.host === o.host && (Number(s.key?.port) || 22) === port && s.key?.user)
            if (candidates.length === 1) {
                user = candidates[0].key.user
                password = candidates[0].value
            }
        }
        const keys: Host['keys'] = []
        let missingKeys = 0
        for (const ref of (o.privateKeys ?? []) as string[]) {
            const file = ref.startsWith('vault://') ? files.get(ref.substring('vault://'.length)) : undefined
            if (file) {
                keys.push({ description: file.key?.description ?? 'Private key', data: decodeBase64Text(file.value) })
            } else {
                missingKeys++
            }
        }
        const loginsFor = (h: string, prt: number): { user: string, password: string }[] => {
            const users = [...new Set(passwords
                .filter(s => s.key?.user && (s.key?.host === h || (s.key?.host ?? '') === '') && (Number(s.key?.port) || 22) === prt)
                .map(s => s.key.user as string))]
            return users.map(u => ({ user: u, password: findSavedPassword(passwords, u, h, prt)! }))
        }
        const suggestionsFor = (o: any, u: string, prt: number): PasswordSuggestion[] => {
            const asSuggestion = (s: any, reason: PasswordSuggestion['reason']): PasswordSuggestion =>
                ({ user: s.key.user, host: s.key.host ?? '', port: Number(s.key.port) || 22, password: s.value, reason })
            if (!u) {
                return passwords
                    .filter(s => s.key?.host === o.host && (Number(s.key?.port) || 22) === prt && s.key?.user)
                    .map(s => asSuggestion(s, 'choose-user'))
            }
            return passwords
                .filter(s => s.key?.user === u && (Number(s.key?.port) || 22) === prt && s.key?.host && s.key.host !== o.host && !usedHosts.has(s.key.host))
                .map(s => asSuggestion(s, 'other-server'))
        }
        return {
            id: p.id,
            name: p.name || o.host || 'Unnamed',
            type: p.type ?? 'ssh',
            host: o.host ?? '',
            port,
            user,
            group: groups.get(p.group) ?? '',
            groupId: groups.has(p.group) ? p.group : '',
            password,
            keys,
            missingKeys,
            jumpHost: o.jumpHost || null,
            suggestions: password !== null ? [] : suggestionsFor(o, user, port),
            logins: o.user ? [] : loginsFor(o.host ?? '', port),
            os: readDetectedOs(p.detectedOs),
        }
    })
    return hosts.sort((a, b) => a.group.localeCompare(b.group) || a.name.localeCompare(b.name))
}

/** A profile's detectedOs, only when it names a known icon (synced data is not trusted blindly). */
export function readDetectedOs (value: any): DetectedOs|null {
    if (typeof value?.id !== 'string' || !Object.prototype.hasOwnProperty.call(OS_ICONS, value.id)) {
        return null
    }
    const name = typeof value.name === 'string' && value.name.trim() ? value.name.trim().slice(0, 100) : OS_ICONS[value.id].title
    return { id: value.id, name }
}

/** Records the OS found at connection on the host (same field desktop writes). Unchanged items when nothing changes. */
export function setDetectedOs (items: Items, id: string, os: DetectedOs): Items {
    const profile = items[`profile:${id}`]
    if (!profile || (profile.detectedOs?.id === os.id && profile.detectedOs?.name === os.name)) {
        return items
    }
    return { ...items, [`profile:${id}`]: { ...profile, detectedOs: { id: os.id, name: os.name } } }
}

/** The group with this name (case-insensitive), if any: picking a name twice must not make two groups. */
export function findGroupByName (groups: { id: string, name: string }[], name: string): { id: string, name: string }|undefined {
    const n = name.trim().toLowerCase()
    return groups.find(g => g.name.trim().toLowerCase() === n)
}

export function groupsFromPayload (payload: Payload): { id: string, name: string }[] {
    return Object.entries(payload.items ?? {})
        .filter(([k]) => k.startsWith('group:'))
        .map(([, g]) => ({ id: g.id, name: g.name ?? '' }))
        .sort((a, b) => a.name.localeCompare(b.name))
}

export interface HostEdit {
    name: string
    host: string
    port: number
    user: string
    /** '' = no saved password */
    password: string
    /** PEM / OpenSSH / PuTTY text; '' = no key stored in the vault */
    privateKey: string
    /** File name the key was picked from (label only) */
    keyName?: string
    /** Group id; '' = no group; undefined = unchanged */
    groupId?: string
    /** A group created in this edit (groupId points at it); saved together with the host */
    newGroup?: { id: string, name: string }
}

function slugify (s: string): string {
    return s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'host'
}

/** Adds a new SSH host (same id format as desktop Tabby) and returns [items, id]. */
export function addHost (items: Items, edit: HostEdit, uuid: string): [Items, string] {
    const id = `ssh:custom:${slugify(edit.name)}:${uuid}`
    const out: Items = { ...items }
    out[`profile:${id}`] = {
        id,
        type: 'ssh',
        name: edit.name,
        ...(edit.groupId ? { group: edit.groupId } : {}),
        options: { host: edit.host, port: edit.port, user: edit.user, privateKeys: [], auth: null },
    }
    return [applyHostEdit(out, id, edit, true), id]
}

const FILE_PREFIX = 'vault://'

/**
 * Applies an edit to the vault items and returns the new items (input untouched).
 * Writes passwords and keys exactly the way desktop Tabby looks them up.
 */
export function applyHostEdit (items: Items, id: string, edit: HostEdit, isNew = false): Items {
    const out: Items = { ...items }
    if (edit.newGroup && !out[`group:${edit.newGroup.id}`]) {
        out[`group:${edit.newGroup.id}`] = { id: edit.newGroup.id, name: edit.newGroup.name }
    }
    const old = out[`profile:${id}`]
    if (!old) {
        throw new Error('This host was deleted on another device')
    }
    const oldOptions = old.options ?? {}
    const profiles = (): any[] => Object.entries(out).filter(([k]) => k.startsWith('profile:')).map(([, v]) => v)
    const secretEntries = (type: string): [string, any][] => Object.entries(out).filter(([k, v]) => k.startsWith('secret:') && v?.type === type)

    // ---- key ----
    const refs: string[] = oldOptions.privateKeys ?? []
    const files = new Map<string, any>(secretEntries('file').map(([, v]) => [v.key?.id, v]))
    const currentPem = refs.filter(r => r.startsWith(FILE_PREFIX))
        .map(r => files.get(r.substring(FILE_PREFIX.length)))
        .filter(Boolean)
        .map(f => decodeBase64Text(f.value))[0] ?? ''
    let privateKeys = refs
    const pem = edit.privateKey.trim()
    if (pem !== currentPem.trim()) {
        if (!pem) {
            privateKeys = refs.filter(r => !r.startsWith(FILE_PREFIX))
        } else {
            const value = toBase64(new TextEncoder().encode(pem + '\n'))
            const key = { id: sha256Hex(value), description: `Private key ${edit.keyName || 'for ' + edit.name}` }
            out[`secret:file:${stableStringify(key)}`] = { type: 'file', key, value }
            privateKeys = [FILE_PREFIX + key.id]
        }
    }

    // ---- auth method: only fix a choice the new credentials make impossible ----
    let auth = oldOptions.auth ?? null
    const hasKey = privateKeys.length > 0
    if ((auth === 'password' && !edit.password && hasKey) || (auth === 'publicKey' && !hasKey)) {
        auth = null // Auto
    }

    const options: any = { ...oldOptions, host: edit.host, port: edit.port, user: edit.user, privateKeys, auth }
    // The vault is the one place for the password from now on
    delete options.password
    const profile: any = { ...old, name: edit.name, options }
    if (edit.groupId !== undefined) {
        if (edit.groupId) {
            profile.group = edit.groupId
        } else {
            delete profile.group
        }
    }
    out[`profile:${id}`] = profile

    // ---- password: keyed by connection (user@host:port) and shared by every
    // host on that connection, so only remove one nobody else relies on ----
    const othersOn = (o: any): boolean => profiles().some(p => p.id !== id && sameConnection(p.options ?? {}, o))
    const moved = !sameConnection({ user: oldOptions.user, host: oldOptions.host, port: oldOptions.port }, options)
    for (const [k, v] of secretEntries('ssh:password')) {
        if (!isNew && moved && sameConnection(v.key, oldOptions) && !othersOn(oldOptions)) {
            delete out[k] // moved away; re-added below for the new connection if a password is set
        }
        if (sameConnection(v.key, options)) {
            if (edit.password) {
                delete out[k] // replaced below
            } else if (!isNew && !moved && !othersOn(options)) {
                delete out[k] // cleared by the user
            }
        }
    }
    if (edit.password) {
        const key = { user: edit.user, host: edit.host, port: edit.port }
        out[`secret:ssh:password:${stableStringify(key)}`] = { type: 'ssh:password', key, value: edit.password }
    }

    // ---- drop key files this edit stopped using, if no other host uses them ----
    const used = new Set(profiles().flatMap(p => (p.options?.privateKeys ?? []) as string[]))
    const dropped = new Set(refs.filter(r => r.startsWith(FILE_PREFIX) && !privateKeys.includes(r)))
    for (const [k, v] of secretEntries('file')) {
        const ref = FILE_PREFIX + v.key?.id
        if (dropped.has(ref) && !used.has(ref)) {
            delete out[k]
        }
    }
    return out
}

export function validateEdit (edit: HostEdit): string|null {
    if (!edit.name.trim()) {
        return 'Enter a name'
    }
    if (!/^[^\s/@]+$/.test(edit.host)) {
        return 'Enter a valid host name or IP address'
    }
    if (!Number.isInteger(edit.port) || edit.port < 1 || edit.port > 65535) {
        return 'Port must be between 1 and 65535'
    }
    if (/\s/.test(edit.user)) {
        return 'Username cannot contain spaces'
    }
    const pem = edit.privateKey.trim()
    const problem = pem ? keyProblem(pem) : null
    if (problem) {
        return problem
    }
    if (pem.length > 32 * 1024) {
        return 'The SSH key is too large'
    }
    return null
}

/** null when the text looks like a private key (OpenSSH, PEM or PuTTY .ppk). */
export function keyProblem (text: string): string|null {
    const t = text.trim()
    if (/^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-|sk-)\S* AAAA/.test(t) || t.startsWith('---- BEGIN SSH2 PUBLIC KEY')) {
        return 'That is a public key. Choose the private key file instead.'
    }
    if (/^PuTTY-User-Key-File-[23]: /.test(t) && /Private-Lines: \d+/.test(t)) {
        return null
    }
    if (/^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+-----END [A-Z0-9 ]*PRIVATE KEY-----$/.test(t)) {
        return null
    }
    return 'Not a private key. Use an OpenSSH/PEM key (-----BEGIN … PRIVATE KEY-----) or a PuTTY .ppk file.'
}

/**
 * Removes a host. Its saved password and key go too, unless another host uses
 * the same user@host:port or the same key. Default passwords (no server) stay.
 */
export function deleteHost (items: Items, id: string): Items {
    const out: Items = { ...items }
    const old = out[`profile:${id}`]
    if (!old) {
        return out
    }
    delete out[`profile:${id}`]
    const o = old.options ?? {}
    const others = Object.entries(out).filter(([k]) => k.startsWith('profile:')).map(([, v]) => v)
    if (o.host && !others.some(p => sameConnection(p.options ?? {}, o))) {
        for (const [k, v] of Object.entries(out)) {
            if (k.startsWith('secret:') && v?.type === 'ssh:password' && v.key?.host && sameConnection(v.key, o)) {
                delete out[k]
            }
        }
    }
    const stillUsed = new Set(others.flatMap(p => (p.options?.privateKeys ?? []) as string[]))
    for (const ref of (o.privateKeys ?? []) as string[]) {
        if (!ref.startsWith(FILE_PREFIX) || stillUsed.has(ref)) {
            continue
        }
        for (const [k, v] of Object.entries(out)) {
            if (k.startsWith('secret:') && v?.type === 'file' && FILE_PREFIX + v.key?.id === ref) {
                delete out[k]
            }
        }
    }
    return out
}
