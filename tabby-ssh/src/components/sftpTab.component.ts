import { Component, Injector, Input } from '@angular/core'
import { BaseTabComponent, NotificationsService } from 'tabby-core'
import { SSHProfile } from '../api'
import { KeyboardInteractivePrompt, SSHSession } from '../session/ssh'
import { SSHMultiplexerService } from '../services/sshMultiplexer.service'

/**
 * A tab with only a file browser for a host, no terminal. Reuses an open SSH
 * connection to the same host when one exists.
 */
@Component({
    selector: 'sftp-tab',
    templateUrl: './sftpTab.component.pug',
    styleUrls: ['./sftpTab.component.scss'],
})
export class SFTPTabComponent extends BaseTabComponent {
    @Input() profile: SSHProfile
    sshSession: SSHSession|null = null
    state: 'connecting'|'ready'|'error' = 'connecting'
    error = ''
    messages: string[] = []
    path = '/'
    activeKIPrompt: KeyboardInteractivePrompt|null = null

    constructor (
        private sessionInjector: Injector,
        private sshMultiplexer: SSHMultiplexerService,
        private notifications: NotificationsService,
    ) {
        super(sessionInjector)
        this.icon = 'fas fa-folder-open'
    }

    ngOnInit (): void {
        this.setTitle(`SFTP · ${this.profile.name}`)
        this.connect()
    }

    async connect (): Promise<void> {
        this.state = 'connecting'
        this.error = ''
        this.messages = []
        this.releaseSession()
        try {
            if (this.profile.options.jumpHost) {
                throw new Error('This host connects through a jump host. Open it in a terminal tab and use its SFTP button instead.')
            }
            let session = await this.sshMultiplexer.getSession(this.profile)
            if (!session || !this.profile.options.reuseSession) {
                session = new SSHSession(this.sessionInjector, this.profile)
            }
            this.subscribeUntilDestroyed(session.serviceMessage$, msg => {
                this.messages = [...this.messages.slice(-6), msg.replace(/\x1b\[[0-9;]*m/g, '')]
            })
            this.subscribeUntilDestroyed(session.keyboardInteractivePrompt$, prompt => {
                this.activeKIPrompt = prompt
            })
            this.subscribeUntilDestroyed(session.willDestroy$, () => {
                if (this.sshSession === session) {
                    this.sshSession = null
                    this.state = 'error'
                    this.error = 'The connection was closed.'
                }
            })
            if (!session.open) {
                await session.start()
                this.sshMultiplexer.addSession(session)
            }
            session.ref()
            this.sshSession = session
            this.path = await this.homeDirectory(session)
            this.state = 'ready'
        } catch (e) {
            this.state = 'error'
            this.error = e?.message ?? String(e)
        } finally {
            this.activeKIPrompt = null
        }
    }

    ngOnDestroy (): void {
        this.releaseSession()
        super.ngOnDestroy()
    }

    private releaseSession (): void {
        const session = this.sshSession
        this.sshSession = null
        session?.unref()
    }

    /** Opens in the user's home directory when it can be found, else at /. */
    private async homeDirectory (session: SSHSession): Promise<string> {
        const user = session.authUsername ?? this.profile.options.user
        const candidates = user === 'root' ? ['/root'] : user ? [`/home/${user}`, `/Users/${user}`] : []
        try {
            const sftp = await session.openSFTP()
            for (const dir of candidates) {
                const stat = await sftp.stat(dir).catch(() => null)
                if (stat?.isDirectory) {
                    return dir
                }
            }
        } catch (e) {
            this.notifications.error('Could not start SFTP on this server', e?.message ?? String(e))
            throw e
        }
        return '/'
    }
}
