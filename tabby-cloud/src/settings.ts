import { Injectable } from '@angular/core'
import { SettingsTabProvider } from 'tabby-settings'
import { AccountSettingsTabComponent } from './components/accountSettingsTab.component'

/** @hidden */
@Injectable()
export class AccountSettingsTabProvider extends SettingsTabProvider {
    id = 'account'
    icon = 'user'
    title = 'Account'
    prioritized = true

    getComponentType (): any {
        return AccountSettingsTabComponent
    }
}
