/* eslint-disable @typescript-eslint/explicit-module-boundary-types */
import { Observable, OperatorFunction, debounceTime, map, distinctUntilChanged } from 'rxjs'
import { Component, ElementRef, Input, ViewChild, ViewContainerRef, ComponentFactoryResolver, Injector } from '@angular/core'
import { NgbActiveModal } from '@ng-bootstrap/ng-bootstrap'
import { PartialProfileGroup, Profile, ProfileProvider, ProfileSettingsComponent, ProfilesService, TAB_COLORS, ProfileGroup, ConnectableProfileProvider, FullyDefined, ConfigProxy } from 'tabby-core'

const iconsData = require('../../../tabby-core/src/icons.json')
const iconsClassList = Array.from(Object.keys(iconsData)).sort().map(
    icon => iconsData[icon].map(
        style => `fa${style[0]} fa-${icon}`,
    ),
).flat()

/** @hidden */
@Component({
    templateUrl: './editProfileModal.component.pug',
    styleUrls: ['./editProfileModal.component.scss'],
})
export class EditProfileModalComponent<P extends Profile, PP extends ProfileProvider<P>> {
    @Input('profile') partialProfile: P
    @Input() profileProvider: PP
    @Input() settingsComponent: new () => ProfileSettingsComponent<P, PP>
    @Input() defaultsMode: 'enabled'|'group'|'disabled' = 'disabled'
    @Input() profileGroup: PartialProfileGroup<ProfileGroup> | undefined
    groups: PartialProfileGroup<ProfileGroup>[] = []
    @ViewChild('placeholder', { read: ViewContainerRef }) placeholder: ViewContainerRef

    @ViewChild('groupSearch') groupSearch?: ElementRef<HTMLInputElement>
    groupQuery = ''
    /** Created in this editor; added to the config only when the host is saved */
    private pendingGroup: PartialProfileGroup<ProfileGroup> | null = null

    iconBrowserOpen = false
    iconBrowserSearch = ''
    visibleIcons: string[] = iconsClassList

    protected profile: FullyDefined<P> & ConfigProxy<FullyDefined<P>>
    private settingsComponentInstance?: ProfileSettingsComponent<P, PP>

    constructor (
        private injector: Injector,
        private componentFactoryResolver: ComponentFactoryResolver,
        private profilesService: ProfilesService,
        private modalInstance: NgbActiveModal,
    ) {
        if (this.defaultsMode === 'disabled') {
            this.profilesService.getProfileGroups().then(groups => {
                this.groups = groups
                this.profileGroup = groups.find(g => g.id === this.partialProfile.group)
            })
        }
    }

    colorsAutocomplete = text$ => text$.pipe(
        debounceTime(200),
        distinctUntilChanged(),
        map((q: string) =>
            TAB_COLORS
                .filter(x => !q || x.name.toLowerCase().startsWith(q.toLowerCase()))
                .map(x => x.value),
        ),
    )

    colorsFormatter = value => {
        return TAB_COLORS.find(x => x.value === value)?.name ?? value
    }

    ngOnInit () {
        this.profile = this.profilesService.getConfigProxyForProfile<P>(this.partialProfile, { skipGlobalDefaults: this.defaultsMode === 'enabled', skipGroupDefaults: this.defaultsMode === 'group' })
    }

    ngAfterViewInit () {
        const componentType = this.profileProvider.settingsComponent
        if (componentType) {
            setTimeout(() => {
                const componentFactory = this.componentFactoryResolver.resolveComponentFactory(componentType)
                const componentRef = componentFactory.create(this.injector)
                this.settingsComponentInstance = componentRef.instance
                this.settingsComponentInstance.profile = this.profile
                this.placeholder.insert(componentRef.hostView)
            })
        }
    }

    // ---- group picker: choose a group, or type a new name to create one ----

    get filteredGroups (): PartialProfileGroup<ProfileGroup>[] {
        const q = this.groupQuery.trim().toLowerCase()
        return this.groups
            .filter(g => !q || g.name.toLowerCase().includes(q))
            .sort((a, b) => a.name.localeCompare(b.name))
    }

    get canCreateGroup (): boolean {
        const q = this.groupQuery.trim().toLowerCase()
        return !!q && !this.groups.some(g => g.name.trim().toLowerCase() === q)
    }

    onGroupPickerOpen (open: boolean) {
        this.groupQuery = ''
        if (open) {
            setTimeout(() => this.groupSearch?.nativeElement.focus())
        }
    }

    selectGroup (group: PartialProfileGroup<ProfileGroup> | null) {
        this.profileGroup = group ?? undefined
        this.groupQuery = ''
    }

    createGroup () {
        const name = this.groupQuery.trim()
        if (!name) {
            return
        }
        const existing = this.groups.find(g => g.name.trim().toLowerCase() === name.toLowerCase())
        if (existing) {
            this.selectGroup(existing)
            return
        }
        // Only one new group per editor session: replace an earlier unsaved one
        const group: PartialProfileGroup<ProfileGroup> = { id: crypto.randomUUID(), name }
        this.groups = [...this.groups.filter(g => g !== this.pendingGroup), group]
        this.pendingGroup = group
        this.selectGroup(group)
    }

    /** Enter: create the typed group, or pick the only/first match. */
    onGroupEnter () {
        if (this.canCreateGroup) {
            this.createGroup()
        } else if (this.filteredGroups.length) {
            this.selectGroup(this.filteredGroups[0])
        }
    }

    iconSearch: OperatorFunction<string, string[]> = (text$: Observable<string>) =>
        text$.pipe(
            debounceTime(200),
            map(term => iconsClassList.filter(v => v.toLowerCase().includes(term.toLowerCase())).slice(0, 10)),
        )

    toggleIconBrowser () {
        this.iconBrowserOpen = !this.iconBrowserOpen
    }

    filterIcons () {
        const query = this.iconBrowserSearch.trim().toLowerCase()
        this.visibleIcons = query
            ? iconsClassList.filter(icon => icon.toLowerCase().includes(query))
            : iconsClassList
    }

    selectIcon (icon: string) {
        this.profile.icon = icon
        this.iconBrowserOpen = false
    }

    save () {
        if (!this.profileGroup) {
            this.profile.group = ''
        } else {
            if (this.pendingGroup && this.profileGroup.id === this.pendingGroup.id) {
                this.profilesService.newProfileGroup({ id: this.pendingGroup.id, name: this.pendingGroup.name }, { genId: false })
            }
            this.profile.group = this.profileGroup.id
        }

        this.settingsComponentInstance?.save?.()
        this.profile.__cleanup()
        this.modalInstance.close(this.partialProfile)
    }

    cancel () {
        this.modalInstance.dismiss()
    }

    isConnectable (): boolean {
        return this.profileProvider instanceof ConnectableProfileProvider
    }

}
