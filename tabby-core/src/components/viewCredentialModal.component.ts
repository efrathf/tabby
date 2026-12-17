import { Component, Input } from '@angular/core'
import { NgbActiveModal } from '@ng-bootstrap/ng-bootstrap'
import { Credential, emptyCredential } from '../services/credentials.service'

interface CredentialField {
    key: 'url' | 'username' | 'email' | 'password' | 'passphrase' | 'notes'
    label: string
    secret?: boolean
}

/** @hidden */
@Component({
    templateUrl: './viewCredentialModal.component.pug',
    styleUrls: ['./credentialModal.component.scss'],
})
export class ViewCredentialModalComponent {
    @Input() credential: Credential = emptyCredential()
    @Input() icon = 'fa-lock'
    @Input() copyValue?: (value: string, label: string, sensitive?: boolean) => void
    @Input() downloadKey?: () => Promise<void>

    readonly fields: readonly CredentialField[] = [
        { key: 'url', label: 'Website or host' },
        { key: 'username', label: 'Username' },
        { key: 'email', label: 'Email' },
        { key: 'password', label: 'Password', secret: true },
        { key: 'passphrase', label: 'Key passphrase', secret: true },
        { key: 'notes', label: 'Notes' },
    ]

    readonly revealed = new Set<CredentialField['key']>()

    constructor (private modalInstance: NgbActiveModal) { }

    toggleReveal (key: CredentialField['key']): void {
        if (!this.revealed.delete(key)) {
            this.revealed.add(key)
        }
    }

    edit (): void {
        this.modalInstance.close(true)
    }

    close (): void {
        this.modalInstance.dismiss()
    }
}
