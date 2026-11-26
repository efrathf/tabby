import { Component } from '@angular/core'
import { NgbActiveModal } from '@ng-bootstrap/ng-bootstrap'
import { ConfigService } from 'tabby-core'
import { CloudApiService } from '../api'

type Step = 'login' | 'register' | 'verify-email' | 'totp'

/** @hidden */
@Component({
    templateUrl: './loginModal.component.pug',
    styleUrls: ['./cloudModal.component.scss'],
})
export class LoginModalComponent {
    step: Step = 'login'
    email = ''
    password = ''
    confirmPassword = ''
    code = ''
    busy = false
    error: string|null = null
    showServer = false
    showPassword = false
    showConfirm = false
    server: string
    apiKey: string

    private otpSecret = ''
    private totpSession = ''

    constructor (
        private modal: NgbActiveModal,
        private api: CloudApiService,
        private config: ConfigService,
    ) {
        this.email = config.store.cloud.email ?? ''
        this.server = config.store.cloud.server
        this.apiKey = config.store.cloud.apiKey
        this.showServer = !this.apiKey
    }

    setStep (step: Step): void {
        this.step = step
        this.error = null
        this.code = ''
    }

    get canSubmit (): boolean {
        if (this.busy) {
            return false
        }
        switch (this.step) {
            case 'login':
                return !!this.email && this.password.length >= 8
            case 'register':
                return !!this.email && this.password.length >= 8 && this.password === this.confirmPassword
            default:
                return /^\d{6}$/.test(this.code)
        }
    }

    async submit (): Promise<void> {
        if (!this.canSubmit) {
            return
        }
        this.busy = true
        this.error = null
        try {
            await this.saveServer()
            const email = this.email.trim()
            switch (this.step) {
                case 'login': {
                    const result = await this.api.login(email, this.password)
                    if (result.session_id && !result.access_token) {
                        this.totpSession = result.session_id
                        this.setStep('totp')
                        return
                    }
                    break
                }
                case 'register':
                    this.otpSecret = await this.api.register(email, this.password)
                    this.setStep('verify-email')
                    return
                case 'verify-email':
                    await this.api.verifyRegister(this.otpSecret, this.code, email)
                    break
                case 'totp':
                    await this.api.verifyTotp(this.totpSession, this.code, email)
                    break
            }
            this.password = ''
            this.confirmPassword = ''
            this.modal.close(true)
        } catch (e) {
            this.error = e.message ?? String(e)
        } finally {
            this.busy = false
        }
    }

    async continueOffline (): Promise<void> {
        this.config.store.cloud.offline = true
        await this.config.save()
        this.modal.close(false)
    }

    private async saveServer (): Promise<void> {
        const server = this.server.trim()
        const apiKey = this.apiKey.trim()
        if (server !== this.config.store.cloud.server || apiKey !== this.config.store.cloud.apiKey) {
            this.config.store.cloud.server = server
            this.config.store.cloud.apiKey = apiKey
            await this.config.save()
        }
    }
}
