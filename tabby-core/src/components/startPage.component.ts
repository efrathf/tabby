import { Component, Injector } from '@angular/core'
import { TranslateService } from '@ngx-translate/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import deepClone from 'clone-deep'
import { HomeBaseService } from '../services/homeBase.service'
import { ConfigService } from '../services/config.service'
import { ProfilesService } from '../services/profiles.service'
import { AppService } from '../services/app.service'
import { PlatformService } from '../api/platform'
import { PartialProfile, Profile } from '../api/profileProvider'
import { BaseComponent } from './base.component'
import { OS_ICONS, osIconForeground } from '../osIcons'
import { SplitTabComponent } from './splitTab.component'
import { BaseTabComponent } from './baseTab.component'

interface HostEntry {
    profile: PartialProfile<Profile>
    name: string
    address: string
    typeLabel: string
    groupId: string
    groupName: string
    searchText: string
    isSSH: boolean
    initials: string
    avatarColor: string
    iconClass: string
    lastUsed: number | null
    /** Logo of the OS found at the last connection, shown instead of the type icon */
    os: { name: string, path: string, color: string, foreground: string } | null
}

const AVATAR_COLORS = ['#3b82f6', '#8b5cf6', '#ec4899', '#f97316', '#10b981', '#06b6d4', '#eab308', '#ef4444', '#6366f1', '#14b8a6']

const TYPE_ICONS: Record<string, string> = {
    ssh: 'fas fa-server',
    telnet: 'fas fa-network-wired',
    serial: 'fas fa-microchip',
    local: 'fas fa-terminal',
}

export type HomeView = 'hosts' | 'sftp' | 'passwords'

const HOME_VIEWS: HomeView[] = ['hosts', 'sftp', 'passwords']

function hashString(value: string): number {
    let h = 0
    for (let i = 0; i < value.length; i++) {
        h = (h * 31 + value.charCodeAt(i)) >>> 0
    }
    return h
}

function initialsOf(name: string): string {
    const words = name.replace(/[^\p{L}\p{N}]+/gu, ' ').trim().split(' ').filter(x => x)
    if (!words.length) {
        return '?'
    }
    return (words.length > 1 ? words[0][0] + words[1][0] : words[0].slice(0, 2)).toUpperCase()
}

interface SyncStatusView {
    email: string | null
    state: string
    message?: string
}

interface GroupChip {
    id: string
    name: string
    count: number
}

const ALL = '__all__'
const RECENT = '__recent__'

/** @hidden */
@Component({
    selector: 'start-page',
    templateUrl: './startPage.component.pug',
    styleUrls: ['./startPage.component.scss'],
})
export class StartPageComponent extends BaseComponent {
    readonly ALL = ALL
    readonly RECENT = RECENT

    hosts: HostEntry[] = []
    recent: HostEntry[] = []
    groups: GroupChip[] = []
    filtered: HostEntry[] = []

    view: HomeView = HOME_VIEWS.includes(window.localStorage.startPageView) ? window.localStorage.startPageView : 'hosts'
    /** Saved password count, once the vault has been opened on this page */
    passwordCount: number|null = null
    connectedIds = new Set<string>()
    sync: SyncStatusView | null = null
    now = Date.now()

    query = ''
    activeGroup = ALL
    layout: 'grid' | 'list' = window.localStorage.startPageLayout === 'list' ? 'list' : 'grid'
    showBuiltin = window.localStorage.startPageShowBuiltin === '1'
    builtinCount = 0
    private lastUsed: Record<string, number> = {}

    constructor(
        private profiles: ProfilesService,
        private config: ConfigService,
        private platform: PlatformService,
        private translate: TranslateService,
        private ngbModal: NgbModal,
        private app: AppService,
        private injector: Injector,
        public homeBase: HomeBaseService,
    ) {
        super()
    }

    async ngOnInit(): Promise<void> {
        await this.reload()
        this.subscribeUntilDestroyed(this.config.changed$, () => this.reload())
        this.updateConnected()
        this.subscribeUntilDestroyed(this.app.tabsChanged$, () => this.updateConnected())
        this.watchSync()
        // keep "last connected 5 min ago" fresh
        const timer = setInterval(() => { this.now = Date.now() }, 60000)
        this.subscribeUntilDestroyed(this.app.tabsChanged$, () => { this.now = Date.now() })
        this.destroyed$.subscribe(() => clearInterval(timer))
    }

    private async reload(): Promise<void> {
        const all = await this.profiles.getProfiles({ includeBuiltin: this.config.store.terminal.showBuiltinProfiles })
        const visible = all.filter(p => !p.isTemplate && p.id && !this.config.store.profileBlacklist.includes(p.id))
        this.builtinCount = visible.filter(p => p.isBuiltin).length
        this.lastUsed = this.profiles.getProfilesLastUsed()
        this.hosts = visible.filter(p => this.showBuiltin || !p.isBuiltin).map(p => this.toEntry(p))

        const recentIds = new Set(this.profiles.getRecentProfiles().map(p => p.id))
        this.recent = this.hosts.filter(h => recentIds.has(h.profile.id))

        const counts = new Map<string, GroupChip>()
        for (const h of this.hosts) {
            const chip = counts.get(h.groupId) ?? { id: h.groupId, name: h.groupName, count: 0 }
            chip.count++
            counts.set(h.groupId, chip)
        }
        this.groups = [...counts.values()].sort((a, b) => {
            // ungrouped first, built-in last
            const rank = (g: GroupChip) => g.id === '' ? 0 : g.id === 'built-in' ? 2 : 1
            return rank(a) - rank(b) || a.name.localeCompare(b.name)
        })
        if (this.groups.length <= 1) {
            this.groups = []
        }
        if (![ALL, RECENT].includes(this.activeGroup) && !counts.has(this.activeGroup)) {
            this.activeGroup = ALL
        }
        this.applyFilter()
    }

    private toEntry(profile: PartialProfile<Profile>): HostEntry {
        const provider = this.profiles.providerForProfile(profile)
        const o: any = this.profiles.getConfigProxyForProfile(profile).options ?? {}
        const address = o.host
            ? `${o.user ? o.user + '@' : ''}${o.host}${o.port && ![22, 23].includes(o.port) ? ':' + o.port : ''}`
            : this.profiles.getDescription(profile) ?? ''
        const groupId = profile.isBuiltin ? 'built-in' : profile.group ?? ''
        const groupName = profile.isBuiltin
            ? this.translate.instant('Built-in')
            : profile.group ? this.profiles.resolveProfileGroupName(profile.group) : this.translate.instant('Ungrouped')
        const typeLabel = provider?.name ?? profile.type
        const name = profile.name || address
        return {
            profile,
            name: profile.name,
            address,
            typeLabel,
            groupId,
            groupName,
            searchText: [profile.name, address, typeLabel, groupName, o.user, o.host, profile.detectedOs?.name].filter(x => x).join(' ').toLowerCase(),
            isSSH: profile.type === 'ssh',
            initials: initialsOf(name),
            avatarColor: profile.color ?? AVATAR_COLORS[hashString(profile.id ?? name) % AVATAR_COLORS.length],
            iconClass: profile.icon?.startsWith('fa') ? profile.icon : TYPE_ICONS[profile.type] ?? 'fas fa-server',
            lastUsed: profile.id ? this.lastUsed[profile.id] ?? null : null,
            os: this.osOf(profile),
        }
    }

    private osOf (profile: PartialProfile<Profile>): HostEntry['os'] {
        const detected = profile.detectedOs
        const icon = detected?.id && Object.prototype.hasOwnProperty.call(OS_ICONS, detected.id) ? OS_ICONS[detected.id] : null
        if (!icon) {
            return null
        }
        return {
            name: detected!.name || icon.title,
            path: icon.path,
            color: icon.color,
            foreground: osIconForeground(icon.color),
        }
    }

    applyFilter(): void {
        let list = this.activeGroup === ALL ? this.hosts
            : this.activeGroup === RECENT ? this.recent
                : this.hosts.filter(h => h.groupId === this.activeGroup)

        if (this.view === 'sftp') {
            list = list.filter(h => h.isSSH)
        }
        const terms = this.query.trim().toLowerCase().split(/\s+/).filter(x => x)
        if (terms.length) {
            list = list.filter(h => terms.every(t => h.searchText.includes(t)))
        }
        if (this.activeGroup !== RECENT) {
            list = [...list].sort((a, b) => a.name.localeCompare(b.name))
        }
        this.filtered = list
    }

    selectGroup(id: string): void {
        this.activeGroup = id
        this.applyFilter()
    }

    toggleBuiltin(): void {
        this.showBuiltin = !this.showBuiltin
        window.localStorage.startPageShowBuiltin = this.showBuiltin ? '1' : '0'
        this.reload()
    }

    setLayout(layout: 'grid' | 'list'): void {
        this.layout = layout
        window.localStorage.startPageLayout = layout
    }

    async onSearchEnter(): Promise<void> {
        if (this.filtered.length) {
            await this.connect(this.filtered[0])
            return
        }
        const q = this.query.trim()
        if (!q) { return }
        const profile = await this.profiles.quickConnect(q)
        if (profile) {
            await this.profiles.launchProfile(profile)
        }
    }

    async connect(host: HostEntry): Promise<void> {
        await this.profiles.launchProfile(host.profile)
    }

    setView(view: HomeView): void {
        this.view = view
        window.localStorage.startPageView = view
        this.applyFilter()
    }

    async openSFTP(host: HostEntry): Promise<void> {
        const { SFTPTabComponent } = window['nodeRequire']('tabby-ssh')
        const profile = this.profiles.getConfigProxyForProfile(host.profile)
        this.app.openNewTabRaw({ type: SFTPTabComponent, inputs: { profile } })
        this.profiles.markProfileUsed(host.profile)
    }

    openLocalTerminal(): void {
        const { TerminalService } = window['nodeRequire']('tabby-local')
        this.injector.get(TerminalService).openTab()
    }

    openSettings(section?: string): void {
        const { SettingsTabComponent } = window['nodeRequire']('tabby-settings')
        const existing = this.app.tabs.find(tab => tab instanceof SettingsTabComponent) as any
        if (existing) {
            if (section) {
                existing.activeTab = section
            }
            this.app.selectTab(existing)
        } else {
            this.app.openNewTabRaw({ type: SettingsTabComponent, inputs: section ? { activeTab: section } : {} })
        }
    }

    signInToSync(): void {
        const cloud = this.cloudSync()
        if (cloud) {
            cloud.signIn(true)
        } else {
            this.openSettings('account')
        }
    }

    lastUsedLabel(host: HostEntry): string {
        if (!host.lastUsed) {
            return this.translate.instant('Never connected')
        }
        const minutes = Math.floor((this.now - host.lastUsed) / 60000)
        if (minutes < 1) {
            return this.translate.instant('Just now')
        }
        if (minutes < 60) {
            return this.translate.instant('{n} min ago', { n: minutes })
        }
        const hours = Math.floor(minutes / 60)
        if (hours < 24) {
            return this.translate.instant('{n} h ago', { n: hours })
        }
        const days = Math.floor(hours / 24)
        if (days < 30) {
            return this.translate.instant('{n} d ago', { n: days })
        }
        return new Date(host.lastUsed).toLocaleDateString()
    }

    isConnected(host: HostEntry): boolean {
        return !!host.profile.id && this.connectedIds.has(host.profile.id)
    }

    get sshCount(): number {
        return this.hosts.filter(h => h.isSSH).length
    }

    get connectedCount(): number {
        return this.hosts.filter(h => this.isConnected(h)).length
    }

    private updateConnected(): void {
        const ids = new Set<string>()
        const visit = (tab: BaseTabComponent) => {
            if (tab instanceof SplitTabComponent) {
                tab.getAllTabs().forEach(visit)
                return
            }
            const id = (tab as any).profile?.id
            if (id) {
                ids.add(id)
            }
        }
        this.app.tabs.forEach(visit)
        this.connectedIds = ids
    }

    /** The cloud plugin is optional; show its status in the sidebar when present. */
    private cloudSync(): any {
        try {
            const { CloudSyncService } = window['nodeRequire']('tabby-cloud')
            return this.injector.get(CloudSyncService)
        } catch {
            return null
        }
    }

    private watchSync(): void {
        const cloud = this.cloudSync()
        if (!cloud) {
            return
        }
        this.subscribeUntilDestroyed(cloud.status$, (status: any) => {
            this.sync = { email: cloud.email, state: status.state, message: status.message }
        })
    }

    canEdit(host: HostEntry): boolean {
        return !(host.profile.isBuiltin ?? host.profile.isTemplate)
    }

    async edit(host: HostEntry): Promise<void> {
        const result = await this.openEditor(host.profile)
        if (!result) { return }
        await this.profiles.writeProfile(result)
        await this.config.save()
    }

    async newHost(): Promise<void> {
        const all = await this.profiles.getProfiles({ includeBuiltin: true })
        const template = all.find(p => p.isTemplate && p.type === 'ssh') ?? all.find(p => p.isTemplate)
        if (!template) { return }
        const base: PartialProfile<Profile> = deepClone(template)
        delete base.id
        base.name = ''
        base.isTemplate = false
        base.isBuiltin = false
        const result = await this.openEditor(base)
        if (!result) { return }
        if (!result.name) {
            const cfg = this.profiles.getConfigProxyForProfile(result)
            result.name = this.profiles.providerForProfile(result)?.getSuggestedName(cfg) ?? this.translate.instant('New host')
        }
        await this.profiles.newProfile(result)
        await this.config.save()
    }

    private async openEditor(profile: PartialProfile<Profile>): Promise<PartialProfile<Profile> | null> {
        const { EditProfileModalComponent } = window['nodeRequire']('tabby-settings')
        const provider = this.profiles.providerForProfile(profile)
        if (!provider) { return null }
        const modal = this.ngbModal.open(EditProfileModalComponent, { size: 'lg' })
        modal.componentInstance.partialProfile = deepClone({ ...profile })
        modal.componentInstance.profileProvider = provider
        const result = await modal.result.catch(() => null)
        if (result) {
            result.type = provider.id
        }
        return result
    }

    contextMenu(host: HostEntry, event: MouseEvent): void {
        event.preventDefault()
        this.platform.popupContextMenu([
            {
                type: 'normal',
                label: this.translate.instant('Connect'),
                click: () => this.connect(host),
            },
            ...host.isSSH ? [{
                type: 'normal' as const,
                label: this.translate.instant('Open SFTP'),
                click: () => this.openSFTP(host),
            }] : [],
            {
                type: 'normal',
                label: this.translate.instant('Edit profile'),
                click: () => this.edit(host),
                enabled: this.canEdit(host),
            },
            {
                type: 'normal',
                label: this.translate.instant('Copy address'),
                click: () => this.platform.setClipboard({ text: host.address }),
                enabled: !!host.address,
            },
        ])
    }

    // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
    hostTrackBy(_, host: HostEntry): any {
        return host.profile.id
    }
}
