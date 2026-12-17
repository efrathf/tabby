/* eslint-disable @typescript-eslint/explicit-module-boundary-types */
import { marker as _ } from '@biesbjerg/ngx-translate-extract-marker'
import { marked } from '../../node_modules/marked/lib/marked.esm.js'
import { Component, Injector, SecurityContext } from '@angular/core'
import { DomSanitizer } from '@angular/platform-browser'
import { BaseTabComponent, TranslateService, PlatformService, BRAND, BRAND_RELEASES_API } from 'tabby-core'

export interface Release {
    name: string
    version: string
    content: string
    date: Date
}

/** @hidden */
@Component({
    selector: 'release-notes-tab',
    templateUrl: './releaseNotesTab.component.pug',
    styleUrls: ['./releaseNotesTab.component.scss'],
})
export class ReleaseNotesComponent extends BaseTabComponent {
    releases: Release[] = []
    lastPage = 1
    loaded = false
    noMore = false

    constructor (translate: TranslateService, injector: Injector, private domSanitizer: DomSanitizer, private platform: PlatformService) {
        super(injector)
        this.setTitle(translate.instant(_('Release notes')))
        this.loadReleases(1)
    }

    async loadReleases (page) {
        console.log('Loading releases page', page)
        if (this.noMore) {
            return
        }
        let releases: any[] = []
        try {
            const response = await fetch(`${BRAND_RELEASES_API}?page=${page}`, {
                headers: { Accept: 'application/vnd.github.v3+json' },
            })
            const json = response.ok ? await response.json() : []
            releases = Array.isArray(json) ? json : []
        } catch (e) {
            console.warn('Could not load release notes', e)
        }
        if (!releases.length) {
            this.noMore = true
        }
        this.releases = this.releases.concat(releases.map(r => ({
            name: r.name || r.tag_name,
            version: r.tag_name,
            content: this.domSanitizer.sanitize(SecurityContext.HTML, marked(r.body ?? '')) ?? '',
            date: new Date(r.created_at),
        })))
        this.lastPage = page
        this.loaded = true
    }

    onScrolled () {
        this.loadReleases(this.lastPage + 1)
    }

    openRepo () {
        this.platform.openExternal(BRAND.repoUrl)
    }

}
