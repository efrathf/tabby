import { Component, Input } from '@angular/core'
import { NgbActiveModal } from '@ng-bootstrap/ng-bootstrap'
import { PlatformService } from '../api/platform'
import { NotificationsService } from '../services/notifications.service'
import { Credential, emptyCredential, generatePassword } from '../services/credentials.service'

/** Key files are small; anything bigger is almost certainly the wrong file. */
const MAX_KEY_FILE_BYTES = 256 * 1024

/** @hidden */
@Component({
    templateUrl: './editCredentialModal.component.pug',
    styleUrls: ['./credentialModal.component.scss'],
})
export class EditCredentialModalComponent {
    @Input() credential: Credential = emptyCredential()
    model: Credential = emptyCredential()
    showPassword = false
    showPassphrase = false
    error: string|null = null

    constructor (
        private modalInstance: NgbActiveModal,
        private platform: PlatformService,
        private notifications: NotificationsService,
    ) { }

    ngOnInit (): void {
        this.model = { ...emptyCredential(), ...this.credential }
    }

    get isNew (): boolean {
        return !this.credential.id
    }

    get keyFileSize (): string {
        const bytes = Math.floor(this.model.keyFile.length * 3 / 4)
        return bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(1)} KB`
    }

    generate (): void {
        this.model.password = generatePassword()
        this.showPassword = true
    }

    async chooseKeyFile (): Promise<void> {
        const transfers = await this.platform.startUpload({ multiple: false })
        if (!transfers.length) {
            return
        }
        const transfer = transfers[0]
        try {
            if (transfer.getSize() > MAX_KEY_FILE_BYTES) {
                this.notifications.error('This file is too large to be a key file')
                return
            }
            const data = await transfer.readAll()
            this.model.keyFile = Buffer.from(data).toString('base64')
            this.model.keyFileName = transfer.getName()
        } finally {
            transfer.close()
        }
    }

    removeKeyFile (): void {
        this.model.keyFile = ''
        this.model.keyFileName = ''
        this.model.passphrase = ''
    }

    save (): void {
        const m = this.model
        for (const f of ['name', 'url', 'username', 'email', 'keyFileName'] as const) {
            m[f] = m[f].trim()
        }
        if (!m.name) {
            m.name = m.url || m.username || m.email || m.keyFileName
        }
        if (!m.name) {
            this.error = 'Enter a name for this entry'
            return
        }
        if (!m.password && !m.keyFile && !m.username && !m.email) {
            this.error = 'Add at least a username, email, password or key file'
            return
        }
        this.modalInstance.close(m)
    }

    cancel (): void {
        this.modalInstance.dismiss()
    }
}
