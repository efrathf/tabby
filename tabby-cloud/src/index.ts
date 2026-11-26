/* eslint-disable @typescript-eslint/no-extraneous-class */
import { NgModule } from '@angular/core'
import { CommonModule } from '@angular/common'
import { FormsModule } from '@angular/forms'
import { NgbModule } from '@ng-bootstrap/ng-bootstrap'
import TabbyCorePlugin, { AppService, ConfigProvider, ConfigService } from 'tabby-core'
import { SettingsTabProvider } from 'tabby-settings'

import { CloudConfigProvider } from './config'
import { AccountSettingsTabProvider } from './settings'
import { CloudSyncService } from './sync.service'
import { LoginModalComponent } from './components/loginModal.component'
import { MasterPassphraseModalComponent } from './components/masterPassphraseModal.component'
import { AccountSettingsTabComponent } from './components/accountSettingsTab.component'

/** @hidden */
@NgModule({
    imports: [
        CommonModule,
        FormsModule,
        NgbModule,
        TabbyCorePlugin,
    ],
    providers: [
        { provide: ConfigProvider, useClass: CloudConfigProvider, multi: true },
        { provide: SettingsTabProvider, useClass: AccountSettingsTabProvider, multi: true },
    ],
    declarations: [
        LoginModalComponent,
        MasterPassphraseModalComponent,
        AccountSettingsTabComponent,
    ],
})
export default class CloudModule {
    constructor (app: AppService, config: ConfigService, sync: CloudSyncService) {
        // Wait for both the UI and the config before asking the user anything
        app.ready$.subscribe(() => {
            config.ready$.toPromise().then(() => sync.start())
        })
    }
}

export { CloudSyncService } from './sync.service'
export { CloudApiService } from './api'
