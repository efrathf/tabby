import { Component, EventEmitter, NgZone, Output } from '@angular/core'
import { NgbModal, NgbModalRef } from '@ng-bootstrap/ng-bootstrap'
import { TranslateService } from '@ngx-translate/core'
import { PlatformService } from '../api/platform'
import { NotificationsService } from '../services/notifications.service'
import { Credential, CredentialsService, emptyCredential } from '../services/credentials.service'
import { EditCredentialModalComponent } from './editCredentialModal.component'
import { ViewCredentialModalComponent } from './viewCredentialModal.component'
import { BaseComponent } from './base.component'

/** A copied password is wiped from the clipboard after this long, if it is still there. */
const CLIPBOARD_CLEAR_MS = 30 * 1000
let clipboardTimer: ReturnType<typeof setTimeout>|undefined = undefined

type VaultState = 'none' | 'locked' | 'loading' | 'ready' | 'error'
const CREDENTIAL_ICONS = { key: 'fa-key', website: 'fa-globe', email: 'fa-envelope', login: 'fa-lock' }

interface CredentialEntry {
    credential: Credential
    kind: keyof typeof CREDENTIAL_ICONS
    icon: string
    subtitle: string
    site: string
    searchText: string
}

/** "https://mail.google.com/x" -> "mail.google.com"; anything else is shown as typed. */
function siteOf (url: string): string {
    try {
        return new URL(url).host || url
    } catch {
        return url
    }
}

/** Only web addresses are opened; a bare "example.com" is treated as https. */
function openableUrl (url: string): string|null {
    const value = /^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : `https://${url}`
    try {
        const parsed = new URL(value)
        return ['http:', 'https:'].includes(parsed.protocol) && parsed.host ? parsed.toString() : null
    } catch {
        return null
    }
}

/** @hidden */
@Component({
    selector: 'password-vault',
    templateUrl: './passwordVault.component.pug',
    styleUrls: ['./passwordVault.component.scss'],
})
export class PasswordVaultComponent extends BaseComponent {
    @Output() countChange = new EventEmitter<number|null>()

    state: VaultState = 'loading'
    error: string|null = null
    entries: CredentialEntry[] = []
    filtered: CredentialEntry[] = []
    query = ''
    private detailsModal: NgbModalRef|null = null

    constructor (
        private credentials: CredentialsService,
        private platform: PlatformService,
        private notifications: NotificationsService,
        private translate: TranslateService,
        private ngbModal: NgbModal,
        private zone: NgZone,
    ) {
        super()
    }

    ngOnInit (): void {
        if (!this.credentials.isEnabled()) {
            this.setState('none')
        } else if (this.credentials.isUnlocked()) {
            this.reload()
        } else {
            this.setState('locked')
        }
        // Only re-read when that does not prompt: synced changes arrive while unlocked
        // Vault changes can be fired outside Angular (native dialogs, sync): re-enter the zone
        this.subscribeUntilDestroyed(this.credentials.changed$, () => this.zone.run(() => {
            if (!this.credentials.isEnabled()) {
                this.setState('none')
            } else if (this.credentials.isUnlocked()) {
                this.reload()
            }
        }))
    }

    ngOnDestroy (): void {
        super.ngOnDestroy()
        this.detailsModal?.dismiss()
    }

    async reload (): Promise<void> {
        if (this.state !== 'ready') {
            this.setState('loading')
        }
        try {
            const list = await this.credentials.list()
            if (!list) {
                this.setState('none')
                return
            }
            this.entries = list.map(c => this.toEntry(c))
            this.applyFilter()
            this.setState('ready')
        } catch (e) {
            if (String(e?.message ?? e).includes('cancelled') || !this.credentials.isUnlocked()) {
                this.setState('locked')
            } else {
                this.error = e?.message ?? String(e)
                this.setState('error')
            }
        }
    }

    unlock (): void {
        this.reload()
    }

    async setUp (): Promise<void> {
        try {
            await this.credentials.enable()
        } catch {
            return // passphrase prompt cancelled
        }
        await this.reload()
    }

    private setState (state: VaultState): void {
        this.state = state
        const count = state === 'ready' ? this.entries.length : null
        // The parent binds this in its own template: emit after the current check
        setTimeout(() => this.countChange.emit(count))
    }

    private toEntry (c: Credential): CredentialEntry {
        const kind = c.keyFile ? 'key' : c.url ? 'website' : c.email ? 'email' : 'login'
        return {
            credential: c,
            kind,
            icon: CREDENTIAL_ICONS[kind],
            subtitle: c.username || c.email || c.keyFileName,
            site: siteOf(c.url),
            searchText: [c.name, c.url, c.username, c.email, c.keyFileName, c.notes].join(' ').toLowerCase(),
        }
    }

    applyFilter (): void {
        const terms = this.query.trim().toLowerCase().split(/\s+/).filter(x => x)
        this.filtered = terms.length
            ? this.entries.filter(e => terms.every(t => e.searchText.includes(t)))
            : this.entries
    }

    clearQuery (): void {
        this.query = ''
        this.applyFilter()
    }

    // ---- editing ----

    async view (entry: CredentialEntry): Promise<void> {
        if (this.detailsModal) {
            return
        }
        const modal = this.ngbModal.open(ViewCredentialModalComponent, { scrollable: true, ariaLabelledBy: 'credential-details-title' })
        this.detailsModal = modal
        const details: ViewCredentialModalComponent = modal.componentInstance
        details.credential = entry.credential
        details.icon = entry.icon
        details.copyValue = (value, label, sensitive) => this.copy(value, label, sensitive)
        details.downloadKey = () => this.saveKeyFile(entry.credential)
        const edit = (await modal.result.catch(() => false)) === true
        this.detailsModal = null
        if (edit) {
            await this.edit(entry.credential)
        }
    }

    async add (): Promise<void> {
        await this.edit(emptyCredential())
    }

    async edit (credential: Credential): Promise<void> {
        const modal = this.ngbModal.open(EditCredentialModalComponent, { size: 'lg', scrollable: true, ariaLabelledBy: 'credential-editor-title' })
        modal.componentInstance.credential = credential
        const result: Credential|null = await modal.result.catch(() => null)
        if (!result) {
            return
        }
        try {
            await this.credentials.save(result)
        } catch (e) {
            this.notifications.error(this.translate.instant('Could not save the password'), e?.message ?? String(e))
        }
        await this.zone.run(() => this.reload())
    }

    async remove (credential: Credential): Promise<void> {
        const answer = await this.platform.showMessageBox({
            type: 'warning',
            message: this.translate.instant('Delete "{name}"?', { name: credential.name }),
            detail: this.translate.instant('The saved password and key file are removed from the vault on all your devices.'),
            buttons: [this.translate.instant('Delete'), this.translate.instant('Cancel')],
            defaultId: 1,
            cancelId: 1,
        })
        if (answer.response !== 0) {
            return
        }
        // The native dialog resolves outside Angular, so refresh explicitly inside the zone
        await this.zone.run(async () => {
            try {
                await this.credentials.remove(credential.id)
            } catch (e) {
                this.notifications.error(this.translate.instant('Could not delete the password'), e?.message ?? String(e))
            }
            await this.reload()
        })
    }

    // ---- actions ----

    /** label is an untranslated field name, e.g. "Password" */
    copy (value: string, label: string, sensitive = false): void {
        if (!value) {
            return
        }
        const what = this.translate.instant(label)
        this.platform.setClipboard({ text: value })
        clearTimeout(clipboardTimer)
        if (sensitive) {
            clipboardTimer = setTimeout(() => {
                if (this.platform.readClipboard() === value) {
                    this.platform.setClipboard({ text: '' })
                }
            }, CLIPBOARD_CLEAR_MS)
            this.notifications.notice(this.translate.instant('{what} copied, clears in 30 s', { what }))
        } else {
            this.notifications.notice(this.translate.instant('{what} copied', { what }))
        }
    }

    canOpen (c: Credential): boolean {
        return !!c.url && !!openableUrl(c.url)
    }

    openUrl (c: Credential): void {
        const url = openableUrl(c.url)
        if (url) {
            this.platform.openExternal(url)
        }
    }

    async saveKeyFile (c: Credential): Promise<void> {
        if (!c.keyFile) {
            return
        }
        const data = Buffer.from(c.keyFile, 'base64')
        // 0600: private keys must not be readable by others (ssh refuses them otherwise)
        const download = await this.platform.startDownload(c.keyFileName || 'key', 0o600, data.length)
        if (!download) {
            return
        }
        try {
            await download.write(data)
        } finally {
            download.close()
        }
    }

    contextMenu (entry: CredentialEntry, event: MouseEvent): void {
        event.preventDefault()
        const c = entry.credential
        this.platform.popupContextMenu([
            { type: 'normal', label: this.translate.instant('Copy username'), enabled: !!c.username, click: () => this.copy(c.username, 'Username') },
            { type: 'normal', label: this.translate.instant('Copy email'), enabled: !!c.email, click: () => this.copy(c.email, 'Email') },
            { type: 'normal', label: this.translate.instant('Copy password'), enabled: !!c.password, click: () => this.copy(c.password, 'Password', true) },
            { type: 'normal', label: this.translate.instant('Copy key passphrase'), enabled: !!c.passphrase, click: () => this.copy(c.passphrase, 'Passphrase', true) },
            { type: 'separator' },
            { type: 'normal', label: this.translate.instant('Open website'), enabled: this.canOpen(c), click: () => this.openUrl(c) },
            { type: 'normal', label: this.translate.instant('Save key file…'), enabled: !!c.keyFile, click: () => this.saveKeyFile(c) },
            { type: 'separator' },
            { type: 'normal', label: this.translate.instant('View details'), click: () => this.view(entry) },
            { type: 'normal', label: this.translate.instant('Edit'), click: () => this.edit(c) },
            { type: 'normal', label: this.translate.instant('Delete'), click: () => this.remove(c) },
        ], event)
    }

    // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
    trackById (_, entry: CredentialEntry): string {
        return entry.credential.id
    }
}
