import { Component } from '@angular/core'
import { NgbActiveModal } from '@ng-bootstrap/ng-bootstrap'
import { PlatformService } from 'tabby-core'
import { CloudApiService } from '../api'

const MIN_LENGTH = 10

/** @hidden */
@Component({
    templateUrl: './masterPassphraseModal.component.pug',
    styleUrls: ['./cloudModal.component.scss'],
})
export class MasterPassphraseModalComponent {
    mode: 'create' | 'unlock' = 'unlock'
    email: string|null = null
    /** Set by the sync service: resolves to null on success or to an error message */
    tryPassphrase: (passphrase: string, mode: 'create' | 'unlock') => Promise<string|null>

    passphrase = ''
    confirmPassphrase = ''
    understood = false
    showPassphrase = false
    showConfirm = false
    busy = false
    error: string|null = null
    readonly minLength = MIN_LENGTH

    constructor (
        private modal: NgbActiveModal,
        private api: CloudApiService,
        private platform: PlatformService,
    ) { }

    /** 0-4, a rough guide only */
    get strength (): number {
        const p = this.passphrase
        let score = 0
        if (p.length >= MIN_LENGTH) { score++ }
        if (p.length >= 16) { score++ }
        if (/[a-z]/.test(p) && /[A-Z]/.test(p)) { score++ }
        if (/\d/.test(p) && /[^A-Za-z0-9]/.test(p)) { score++ }
        return score
    }

    get canSubmit (): boolean {
        if (this.busy || !this.passphrase) {
            return false
        }
        if (this.mode === 'create') {
            return this.passphrase.length >= MIN_LENGTH && this.passphrase === this.confirmPassphrase && this.understood
        }
        return true
    }

    async submit (): Promise<void> {
        if (!this.canSubmit) {
            return
        }
        this.busy = true
        this.error = null
        try {
            const error = await this.tryPassphrase(this.passphrase, this.mode)
            if (error) {
                this.error = error
                return
            }
            this.passphrase = ''
            this.confirmPassphrase = ''
            this.modal.close(true)
        } finally {
            this.busy = false
        }
    }

    async resetVault (): Promise<void> {
        const result = await this.platform.showMessageBox({
            type: 'warning',
            message: 'Delete your synced vault?',
            detail: 'Everything stored in your account (hosts, passwords and keys) will be deleted from the server. What is on this computer stays. You can then create a new master passphrase.',
            buttons: ['Delete synced vault', 'Cancel'],
            defaultId: 1,
            cancelId: 1,
        })
        if (result.response !== 0) {
            return
        }
        this.busy = true
        try {
            await this.api.deleteVault()
            delete window.localStorage.tabbyCloudBase
            this.mode = 'create'
            this.passphrase = ''
            this.error = null
        } catch (e) {
            this.error = e.message ?? String(e)
        } finally {
            this.busy = false
        }
    }

    async logout (): Promise<void> {
        await this.api.logout()
        this.modal.close(false)
    }
}
