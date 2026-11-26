import { Component } from '@angular/core'
import { BaseComponent, ConfigService } from 'tabby-core'
import { CloudApiService } from '../api'
import { CloudSyncService, SyncStatus } from '../sync.service'

/** @hidden */
@Component({
    templateUrl: './accountSettingsTab.component.pug',
})
export class AccountSettingsTabComponent extends BaseComponent {
    status: SyncStatus = { state: 'offline' }

    constructor (
        public config: ConfigService,
        public api: CloudApiService,
        public sync: CloudSyncService,
    ) {
        super()
        this.subscribeUntilDestroyed(sync.status$, s => { this.status = s })
    }

    signIn (): void {
        this.sync.signIn(true)
    }

    unlock (): void {
        this.sync.unlock()
    }

    syncNow (): void {
        this.sync.sync()
    }

    lock (): void {
        this.sync.lock()
    }

    logout (): void {
        this.sync.logout()
    }

    saveConfig (): void {
        this.config.save()
    }
}
