import * as fs from 'fs/promises'
import * as path from 'path'
import { Injectable, NgZone } from '@angular/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import { BehaviorSubject, Observable, debounceTime } from 'rxjs'
import { ConfigService, NotificationsService, VaultService, Vault, VAULT_SECRET_TYPE_FILE, wrapPromise } from 'tabby-core'

import { CloudApiError, CloudApiService, RemoteVault } from './api'
import { VaultKey, decryptVault, deriveKey, encryptVault, newSalt, DEFAULT_KDF_PARAMS, sha256, stableStringify } from './crypto'
import { Hashes, Items, hashItems, mergeItems, sameItems } from './merge'
import { LoginModalComponent } from './components/loginModal.component'
import { MasterPassphraseModalComponent } from './components/masterPassphraseModal.component'

const PAYLOAD_FORMAT = 1
const POLL_INTERVAL_MS = 60 * 1000
const MAX_SAVE_ATTEMPTS = 3

function plain<T> (value: T): T {
    return JSON.parse(JSON.stringify(value))
}

interface Payload {
    format: number
    items: Items
}

/** What this device last agreed on with the server. */
interface SyncBase {
    email: string
    /** The server vault's id; a vault deleted and created again gets a new one */
    vaultId: string
    version: number
    hashes: Hashes
}

export type SyncState = 'offline' | 'locked' | 'syncing' | 'synced' | 'error'

export interface SyncStatus {
    state: SyncState
    message?: string
    lastSync?: Date
}

@Injectable({ providedIn: 'root' })
export class CloudSyncService {
    get status$ (): Observable<SyncStatus> { return this.status }

    private vaultKey: VaultKey|null = null
    private passphrase: string|null = null
    private running: Promise<void>|null = null
    private pending = false
    private applying = false
    private started = false
    private status = new BehaviorSubject<SyncStatus>({ state: 'offline' })

    constructor (
        private api: CloudApiService,
        private config: ConfigService,
        private vault: VaultService,
        private notifications: NotificationsService,
        private ngbModal: NgbModal,
        private zone: NgZone,
    ) {
        api.loggedOut$.subscribe(() => this.lock('offline'))
    }

    get email (): string|null {
        return this.config.store.cloud.email
    }

    isUnlocked (): boolean {
        return !!this.vaultKey
    }

    /** Called once when the app is ready: asks for login and the master passphrase if needed. */
    async start (): Promise<void> {
        if (!this.started) {
            this.started = true
            this.config.changed$.pipe(debounceTime(2000)).subscribe(() => {
                if (!this.applying) {
                    this.sync()
                }
            })
            setInterval(() => this.poll(), POLL_INTERVAL_MS)
        }
        await this.signIn()
    }

    /** Shows the login screen (unless the user chose to stay offline), then the passphrase screen. */
    async signIn (force = false): Promise<void> {
        if (!this.api.isLoggedIn()) {
            if (this.config.store.cloud.offline && !force) {
                return
            }
            const modal = this.ngbModal.open(LoginModalComponent, { backdrop: 'static', keyboard: false, size: 'md', centered: true })
            const loggedIn = await modal.result.catch(() => false)
            if (!loggedIn) {
                return
            }
        }
        await this.unlock()
    }

    async unlock (): Promise<void> {
        if (this.vaultKey) {
            return
        }
        this.status.next({ state: 'locked' })
        const remote = await this.api.getVault().catch(e => {
            this.fail(e)
            return undefined
        })
        if (remote === undefined) {
            return
        }
        const modal = this.ngbModal.open(MasterPassphraseModalComponent, { backdrop: 'static', keyboard: false, centered: true })
        modal.componentInstance.mode = remote ? 'unlock' : 'create'
        modal.componentInstance.email = this.email
        modal.componentInstance.tryPassphrase = (passphrase: string, mode: 'create' | 'unlock') => this.tryPassphrase(passphrase, mode === 'unlock' ? remote : null)
        const result = await modal.result.catch(() => null)
        if (!result) {
            if (!this.api.isLoggedIn()) {
                // "Log out" on the passphrase screen: offer the login screen again
                await this.signIn(true)
            }
            return
        }
        await this.adoptLocalVault()
        await this.sync()
    }

    /** Lets the user start over when the master passphrase is lost: the server copy is deleted. */
    async resetRemoteVault (): Promise<void> {
        await this.api.deleteVault()
        this.forgetBase()
    }

    async logout (): Promise<void> {
        await this.api.logout()
        this.lock('offline')
    }

    lock (state: SyncState = 'locked'): void {
        this.vaultKey = null
        this.passphrase = null
        this.status.next({ state })
    }

    /** Pushes local changes and pulls remote ones. Calls made while one runs are coalesced. */
    async sync (): Promise<void> {
        if (!this.vaultKey || !this.api.isLoggedIn()) {
            return
        }
        if (this.running) {
            this.pending = true
            return this.running
        }
        this.running = (async () => {
            do {
                this.pending = false
                this.status.next({ ...this.status.value, state: 'syncing' })
                try {
                    await this.syncOnce()
                    this.status.next({ state: 'synced', lastSync: new Date() })
                } catch (e) {
                    this.fail(e)
                    break
                }
            } while (this.hasPending())
        })()
        try {
            await this.running
        } finally {
            this.running = null
        }
    }

    private hasPending (): boolean {
        return this.pending
    }

    // ---- passphrase ----

    /**
     * Returns null when the passphrase opens (or, on the first device, creates)
     * the vault, otherwise an error message for the passphrase screen.
     */
    private async tryPassphrase (passphrase: string, remote: RemoteVault|null): Promise<string|null> {
        try {
            if (remote) {
                const key = await wrapPromise(this.zone, deriveKey(passphrase, remote.salt, remote.kdf_params))
                await wrapPromise(this.zone, decryptVault(remote, key))
                this.vaultKey = key
            } else {
                this.vaultKey = await wrapPromise(this.zone, deriveKey(passphrase, newSalt(), DEFAULT_KDF_PARAMS))
                this.forgetBase()
            }
            this.passphrase = passphrase
            return null
        } catch (e) {
            return e.message ?? String(e)
        }
    }

    /**
     * Tabby's own vault holds SSH passwords, key passphrases and key files. It
     * is switched on (or re-keyed) to use the master passphrase, so there is a
     * single passphrase to remember and secrets are always available to sync.
     */
    private async adoptLocalVault (): Promise<void> {
        const passphrase = this.passphrase!
        if (!this.vault.isEnabled()) {
            await this.vault.setEnabled(true, passphrase)
        } else {
            const opened = await this.vault.decrypt(this.vault.store!, passphrase).then(() => true, () => false)
            if (!opened) {
                // The local vault has its own passphrase: ask for it once, then re-key
                this.notifications.info('Enter your current Tabby vault passphrase once to link it with your account')
                const content: Vault|null = await this.vault.load()
                if (content) {
                    await this.vault.save(content, passphrase)
                }
            }
        }
        this.vault.rememberPassphrase(passphrase)
        await this.config.save()
    }

    // ---- sync ----

    private async poll (): Promise<void> {
        if (!this.vaultKey || this.running) {
            return
        }
        try {
            const meta = await this.api.getVaultMeta()
            const base = this.loadBase()
            if (meta?.id !== base?.vaultId || meta?.version !== base?.version) {
                await this.sync()
            }
        } catch (e) {
            this.fail(e)
        }
    }

    private async syncOnce (): Promise<void> {
        await this.importPrivateKeyFiles()
        for (let attempt = 1; ; attempt++) {
            const base = this.loadBase()
            const local = await this.collectLocal()
            const remote = await this.api.getVault()

            let remoteItems: Items = {}
            if (remote) {
                // The salt or parameters change when the passphrase is changed on another device
                if (remote.salt !== this.vaultKey!.salt || stableStringify(remote.kdf_params) !== stableStringify(this.vaultKey!.params)) {
                    this.vaultKey = await wrapPromise(this.zone, deriveKey(this.passphrase!, remote.salt, remote.kdf_params))
                }
                const payload = await wrapPromise(this.zone, decryptVault<Payload>(remote, this.vaultKey!))
                if (payload.format !== PAYLOAD_FORMAT) {
                    throw new Error('The synced data was written by a newer version of Tabby. Please update.')
                }
                remoteItems = payload.items
            }

            // A base from another version of the same vault is still a valid
            // common ancestor. Without one (first sync, or the vault was reset
            // elsewhere) the merge is a union, so nothing local is deleted.
            const sameVault = !!remote && base?.vaultId === remote.id
            const merged = mergeItems(sameVault ? base!.hashes : {}, local, remoteItems)

            if (!sameItems(merged, local)) {
                await this.applyLocal(merged)
            }

            if (remote && sameItems(merged, remoteItems)) {
                this.saveBase({ email: this.email!, vaultId: remote.id, version: remote.version, hashes: hashItems(merged) })
                return
            }

            const encrypted = await wrapPromise(this.zone, encryptVault({ format: PAYLOAD_FORMAT, items: merged } as Payload, this.vaultKey!))
            try {
                const saved = await this.api.saveVault(remote?.version ?? 0, encrypted)
                this.saveBase({ email: this.email!, vaultId: saved.id, version: saved.version, hashes: hashItems(merged) })
                return
            } catch (e) {
                // Another device saved in between: merge again on top of its copy
                if (e instanceof CloudApiError && e.status === 409 && attempt < MAX_SAVE_ATTEMPTS) {
                    continue
                }
                throw e
            }
        }
    }

    private isSyncedProfile (profile: any): boolean {
        return !!profile.id && !profile.isBuiltin && !profile.isTemplate
            && (this.config.store.cloud.syncLocalShellProfiles || profile.type !== 'local')
    }

    private async collectLocal (): Promise<Items> {
        const items: Items = {}
        for (const profile of plain(this.config.store.profiles ?? [])) {
            if (this.isSyncedProfile(profile)) {
                items[`profile:${profile.id}`] = profile
            }
        }
        for (const group of plain(this.config.store.groups ?? [])) {
            if (group.id) {
                items[`group:${group.id}`] = group
            }
        }
        const content = await this.vault.load(this.passphrase!)
        for (const secret of content?.secrets ?? []) {
            items[`secret:${secret.type}:${stableStringify(secret.key)}`] = secret
        }
        return items
    }

    private async applyLocal (items: Items): Promise<void> {
        this.applying = true
        try {
            const profiles = Object.entries(items).filter(([k]) => k.startsWith('profile:')).map(([, v]) => v)
            const groups = Object.entries(items).filter(([k]) => k.startsWith('group:')).map(([, v]) => v)
            const secrets = Object.entries(items).filter(([k]) => k.startsWith('secret:')).map(([, v]) => v)

            const keptLocally = plain(this.config.store.profiles ?? []).filter(p => !this.isSyncedProfile(p))
            this.config.store.profiles = [...keptLocally, ...profiles]
            this.config.store.groups = groups

            const content = await this.vault.load(this.passphrase!) ?? { config: {}, secrets: [] }
            content.secrets = secrets
            await this.vault.save(content, this.passphrase!)

            await this.config.save()
        } finally {
            // Let the change notifications from this save pass before watching again
            setTimeout(() => { this.applying = false }, 2500)
        }
    }

    /**
     * Private keys stored as paths only exist on this machine. Copy each one
     * into the vault (named by its content hash, so the same key added on two
     * devices is stored once) and point the profile at the vault copy.
     */
    private async importPrivateKeyFiles (): Promise<void> {
        let changed = false
        const profiles = this.config.store.profiles ?? []
        for (const profile of profiles) {
            const keys: string[]|undefined = profile.options?.privateKeys
            if (!this.isSyncedProfile(profile) || !keys?.length) {
                continue
            }
            const updated: string[] = []
            for (const ref of keys) {
                if (ref.startsWith('vault://')) {
                    updated.push(ref)
                    continue
                }
                const file = ref.startsWith('file://') ? ref.substring('file://'.length) : ref
                try {
                    const data = await fs.readFile(file)
                    const id = sha256(data.toString('base64'))
                    await this.vault.addSecret({
                        type: VAULT_SECRET_TYPE_FILE,
                        key: { id, description: `Private key ${path.basename(file)}` },
                        value: data.toString('base64'),
                    })
                    updated.push(`vault://${id}`)
                    changed = true
                } catch (e) {
                    console.warn('tabby-cloud: could not import private key', file, e)
                    updated.push(ref)
                }
            }
            profile.options.privateKeys = updated
        }
        if (changed) {
            this.config.store.profiles = [...profiles]
            await this.config.save()
            this.notifications.info('Private keys were copied into your encrypted vault so they sync to your other devices')
        }
    }

    // ---- base ----

    private loadBase (): SyncBase|null {
        try {
            const base: SyncBase|null = JSON.parse(window.localStorage.tabbyCloudBase ?? 'null')
            return base?.email === this.email ? base : null
        } catch {
            return null
        }
    }

    private saveBase (base: SyncBase): void {
        window.localStorage.tabbyCloudBase = JSON.stringify(base)
    }

    private forgetBase (): void {
        delete window.localStorage.tabbyCloudBase
    }

    private fail (e: any): void {
        console.error('tabby-cloud:', e)
        const message = e?.message ?? String(e)
        this.status.next({ ...this.status.value, state: 'error', message })
        if (e instanceof CloudApiError && e.nextAction === 'logout') {
            this.notifications.error('Your session has ended. Please log in again.')
        }
    }
}
