import './style.css'
import * as api from './api.ts'
import { checkKdfParams, decryptVault, deriveKey, encryptVault, fromBase64, toBase64, VaultKey, WrongPassphraseError } from './crypto.ts'
import { SecureStore, secureErrorCode } from './secure.ts'
import { OS_ICONS, osIconForeground } from './osIcons.ts'
import { addHost, applyHostEdit, deleteHost, findGroupByName, setDetectedOs, groupsFromPayload, Host, HostEdit, PasswordSuggestion, hostsFromPayload, keyProblem, Payload, PAYLOAD_FORMAT, validateEdit } from './hosts.ts'
import { dialog, toast } from './dialog.ts'
import { icon, IconName, setEye } from './icons.ts'
import { App } from '@capacitor/app'
import { Clipboard } from '@capacitor/clipboard'
import { Credential, credentialsFromPayload, deleteCredential, emptyCredential, generatePassword, openableUrl, saveCredential, siteOf, validateCredential } from './credentials.ts'
import { closeAllSessions, hasSessions, hideTerminal, initTerminal, isTerminalVisible, openSession, showTerminal } from './terminal.ts'

// ---------- tiny DOM helper (textContent only: vault data is never parsed as HTML) ----------

type Child = Node|string|null|undefined|false
function el<K extends keyof HTMLElementTagNameMap> (
    tag: K,
    attrs: Record<string, any> = {},
    ...children: Child[]
): HTMLElementTagNameMap[K] {
    const node = document.createElement(tag)
    for (const [k, v] of Object.entries(attrs)) {
        if (k.startsWith('on') && typeof v === 'function') {
            node.addEventListener(k.substring(2), v)
        } else if (k === 'class') {
            node.className = v
        } else if (v === true) {
            node.setAttribute(k, '')
        } else if (v !== false && v != null) {
            node.setAttribute(k, String(v))
        }
    }
    for (const c of children) {
        if (c) {
            node.append(c)
        }
    }
    return node
}

const app = document.getElementById('app')!
function show (...nodes: Node[]): void {
    app.replaceChildren(...nodes)
}

function errorBox (): HTMLDivElement {
    return el('div', { class: 'error', hidden: true })
}
function setError (box: HTMLElement, message: string|null): void {
    box.textContent = message ?? ''
    box.hidden = !message
}

/** Password input with an eye toggle. */
function secretInput (placeholder: string, autocomplete: string): { wrap: HTMLDivElement, input: HTMLInputElement } {
    const input = el('input', { type: 'password', placeholder, autocomplete, autocapitalize: 'off', spellcheck: 'false' })
    const eye = el('button', { type: 'button', class: 'eye' })
    setEye(eye, false)
    eye.addEventListener('click', () => {
        const show = input.type === 'password'
        input.type = show ? 'text' : 'password'
        setEye(eye, show)
    })
    return { wrap: el('div', { class: 'secret' }, input, eye), input }
}

async function busy (button: HTMLButtonElement, label: string, fn: () => Promise<void>): Promise<void> {
    const original = button.textContent
    button.disabled = true
    button.textContent = label
    try {
        await fn()
    } finally {
        button.disabled = false
        button.textContent = original
    }
}

function authHeading (title: string, mark: IconName, subtitle?: string): HTMLElement {
    return el('div', { class: 'brand' },
        el('div', { class: 'logo' }, icon(mark, 32)),
        el('h1', {}, title),
        subtitle && el('p', { class: 'muted' }, subtitle),
    )
}

// ---------- login ----------

function loginScreen (): void {
    const err = errorBox()
    const server = el('input', { id: 'server-address', type: 'url', value: api.settings.server, autocapitalize: 'off', spellcheck: 'false' })
    const apiKey = secretInput('API key', 'off')
    apiKey.input.id = 'server-api-key'
    apiKey.input.value = api.settings.apiKey
    const email = el('input', { id: 'login-email', type: 'email', placeholder: 'Email', autocomplete: 'username', autocapitalize: 'off', value: api.settings.email ?? '' })
    const password = secretInput('Password', 'current-password')
    password.input.id = 'login-password'
    const submit = el('button', { type: 'submit', class: 'primary' }, 'Log in')
    const insecure = el('div', { class: 'warn', hidden: true }, 'Plain http:// — fine for testing on your Wi-Fi, use https:// in production.')
    const updateInsecure = (): void => { insecure.hidden = !api.checkServer(server.value).insecure }
    server.addEventListener('input', updateInsecure)
    updateInsecure()

    const form = el('form', { class: 'card' },
        el('label', { for: email.id }, 'Email'), email,
        el('label', { for: password.input.id }, 'Password'), password.wrap,
        err,
        submit,
        el('details', { class: 'server' },
            el('summary', {}, el('span', {}, 'Server settings'), icon('chevronDown', 16)),
            el('label', { for: server.id }, 'Server address'), server,
            insecure,
            el('label', { for: apiKey.input.id }, 'API key'), apiKey.wrap,
        ),
    )
    form.addEventListener('submit', e => {
        e.preventDefault()
        setError(err, null)
        const check = api.checkServer(server.value)
        if (!check.url) {
            setError(err, check.error!)
            return
        }
        if (!email.value || !password.input.value) {
            setError(err, 'Enter your email and password')
            return
        }
        api.settings.server = server.value
        api.settings.apiKey = apiKey.input.value
        void busy(submit, 'Logging in…', async () => {
            try {
                const result = await api.login(email.value.trim(), password.input.value)
                if (result.session_id) {
                    totpScreen(result.session_id, email.value.trim())
                } else {
                    unlockScreen()
                }
            } catch (e: any) {
                setError(err, e.message)
            }
        })
    })
    show(el('main', { class: 'center' }, authHeading('Sign in to Tabby', 'terminal'), form,
        el('p', { class: 'muted small' }, 'No account yet? Create one in the Tabby desktop app.')))
}

function totpScreen (sessionId: string, email: string): void {
    const err = errorBox()
    const code = el('input', { id: 'verification-code', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6, placeholder: '123456', class: 'code' })
    const submit = el('button', { type: 'submit', class: 'primary' }, 'Verify')
    const form = el('form', { class: 'card' },
        el('label', { for: code.id }, 'Code from your authenticator app'), code, err, submit,
        el('button', { type: 'button', class: 'link', onclick: loginScreen }, 'Back'),
    )
    form.addEventListener('submit', e => {
        e.preventDefault()
        setError(err, null)
        void busy(submit, 'Verifying…', async () => {
            try {
                await api.verifyTotp(sessionId, code.value.trim(), email)
                unlockScreen()
            } catch (e: any) {
                setError(err, e.message)
            }
        })
    })
    show(el('main', { class: 'center' }, authHeading('Two-factor authentication', 'lock', email), form))
    code.focus()
}

// ---------- unlock ----------

/** Decrypted state lives only in memory and is dropped on lock. */
let hosts: Host[] = []
let vaultKey: VaultKey|null = null
let groups: { id: string, name: string }[] = []
let credentials: Credential[] = []

type HomeView = 'hosts' | 'passwords'
let view: HomeView = localStorage.mobileHomeView === 'passwords' ? 'passwords' : 'hosts'

function forget (): void {
    closeAllSessions()
    hosts = []
    credentials = []
    vaultKey?.key.fill(0)
    vaultKey = null
    document.querySelectorAll('.overlay').forEach(o => o.remove())
}

// ---------- fingerprint / Face ID ----------

/** The derived vault key (never the passphrase), readable only after a biometric check. */
const BIO_ENTRY = 'vaultKey'

/** How this phone's biometric is named in the UI: Face ID on iPhones that have it, else fingerprint. */
let bioKind = { name: 'fingerprint', Name: 'Fingerprint', icon: 'fingerprint' as IconName, changed: 'Fingerprints changed' }

async function loadBiometricKind (): Promise<void> {
    try {
        if ((await SecureStore.isBiometricAvailable()).type === 'face') {
            bioKind = { name: 'Face ID', Name: 'Face ID', icon: 'faceId', changed: 'Face ID changed' }
        }
    } catch {
        // keep the fingerprint wording
    }
}

async function biometricEnabled (): Promise<boolean> {
    try {
        return (await SecureStore.has({ key: BIO_ENTRY, biometric: true })).exists
    } catch {
        return false
    }
}

async function biometricAvailable (): Promise<boolean> {
    try {
        return (await SecureStore.isBiometricAvailable()).available
    } catch {
        return false
    }
}

async function disableBiometric (): Promise<void> {
    await SecureStore.remove({ key: BIO_ENTRY }).catch(() => null)
}

/** Throws with a BIOMETRIC_* code on cancel / failure. */
async function enableBiometric (): Promise<void> {
    const k = vaultKey
    if (!k) {
        throw new Error('The app is locked')
    }
    await SecureStore.set({
        key: BIO_ENTRY,
        biometric: true,
        title: `Turn on ${bioKind.name} unlock`,
        value: JSON.stringify({ email: api.settings.email, salt: k.salt, params: k.params, key: toBase64(k.key) }),
    })
}

class PassphraseNeeded extends Error {}

async function unlockWithBiometric (): Promise<void> {
    const { value } = await SecureStore.get({ key: BIO_ENTRY, biometric: true, title: 'Unlock Tabby' })
    if (!value) {
        throw new PassphraseNeeded(`${bioKind.Name} unlock is not set up. Enter your passphrase.`)
    }
    const saved = JSON.parse(value)
    if (saved.email !== api.settings.email) {
        await disableBiometric()
        throw new PassphraseNeeded('Enter your passphrase.')
    }
    const vault = await api.getVault()
    if (!vault) {
        throw new Error('Nothing synced yet.')
    }
    const changed = `The master passphrase was changed on another device. Enter the new one, then you can turn ${bioKind.name} unlock on again.`
    if (vault.salt !== saved.salt) {
        await disableBiometric()
        throw new PassphraseNeeded(changed)
    }
    const key = fromBase64(saved.key)
    let payload: Payload
    try {
        payload = await decryptVault<Payload>(vault, key)
    } catch (e) {
        key.fill(0)
        if (e instanceof WrongPassphraseError) {
            await disableBiometric()
            throw new PassphraseNeeded(changed)
        }
        throw e
    }
    applyPayload(payload)
    vaultKey = { key, salt: vault.salt, params: checkKdfParams(vault.kdf_params) }
}

/** After a passphrase unlock: offer biometric unlock once. */
async function offerBiometric (): Promise<void> {
    if (localStorage.getItem('tm.bioAsked') === '1' || !await biometricAvailable() || await biometricEnabled()) {
        return
    }
    localStorage.setItem('tm.bioAsked', '1')
    const ok = await dialog({
        title: `Unlock with ${bioKind.name}?`,
        message: `Next time, open Tabby with ${bioKind.name} instead of typing the master passphrase. The vault key stays in this phone's secure hardware and is only released after ${bioKind.name}. You can turn it off in Account.`,
        ok: 'Turn on',
        cancel: 'Not now',
    })
    if (!ok) {
        return
    }
    try {
        await enableBiometric()
        toast(`${bioKind.Name} unlock on`)
    } catch (e) {
        if (secureErrorCode(e) !== 'BIOMETRIC_CANCELLED') {
            toast(`Could not turn on ${bioKind.name} unlock`)
        }
    }
}

// ---------- unlock ----------

function unlockScreen (autoBiometric = true): void {
    forget()
    const err = errorBox()
    const pass = secretInput('Master passphrase', 'current-password')
    pass.input.id = 'vault-passphrase'
    const progress = el('div', { class: 'progress', hidden: true }, el('div', { class: 'bar' }))
    const submit = el('button', { type: 'submit', class: 'primary' }, 'Unlock')
    const bio = el('button', { type: 'button', class: 'secondary bio', hidden: true }, icon(bioKind.icon, 20), `Unlock with ${bioKind.name}`)
    const form = el('form', { class: 'card' },
        bio,
        el('label', { for: pass.input.id }, 'Master passphrase'), pass.wrap, progress, err, submit,
        el('button', { type: 'button', class: 'link', onclick: () => void doLogout() }, 'Log out'),
    )
    const bioUnlock = async (): Promise<void> => {
        setError(err, null)
        bio.disabled = true
        try {
            await unlockWithBiometric()
            home()
        } catch (e: any) {
            const code = secureErrorCode(e)
            if (code === 'BIOMETRIC_CANCELLED') {
                pass.input.focus()
            } else if (code === 'BIOMETRIC_INVALIDATED') {
                bio.hidden = true
                setError(err, `${bioKind.changed} on this phone, so ${bioKind.name} unlock was turned off. Enter your passphrase; you can turn it on again.`)
            } else if (e instanceof PassphraseNeeded) {
                bio.hidden = !await biometricEnabled()
                setError(err, e.message)
            } else {
                setError(err, code.startsWith('BIOMETRIC_') ? `${bioKind.Name} did not work. Enter your passphrase.` : e.message)
            }
        } finally {
            bio.disabled = false
        }
    }
    bio.addEventListener('click', () => void bioUnlock())
    form.addEventListener('submit', e => {
        e.preventDefault()
        setError(err, null)
        if (!pass.input.value) {
            setError(err, 'Enter your master passphrase')
            return
        }
        void busy(submit, 'Unlocking…', async () => {
            try {
                const vault = await api.getVault()
                if (!vault) {
                    setError(err, 'Nothing synced yet. Sign in on the Tabby desktop app and set a master passphrase first.')
                    return
                }
                progress.hidden = false
                const bar = progress.firstElementChild as HTMLElement
                const key = await deriveKey(pass.input.value, vault.salt, vault.kdf_params, f => { bar.style.width = `${Math.round(f * 100)}%` })
                let payload: Payload
                try {
                    payload = await decryptVault<Payload>(vault, key)
                } catch (e) {
                    key.fill(0)
                    throw e
                }
                applyPayload(payload)
                vaultKey = { key, salt: vault.salt, params: checkKdfParams(vault.kdf_params) }
                pass.input.value = ''
                home()
                void offerBiometric()
            } catch (e: any) {
                progress.hidden = true
                setError(err, e instanceof WrongPassphraseError ? 'Wrong master passphrase' : e.message)
            }
        })
    })
    show(el('main', { class: 'center' },
        authHeading('Unlock your vault', 'lock', api.settings.email ?? undefined),
        form,
        el('p', { class: 'muted small' }, 'Your passphrase never leaves this phone. Hosts, passwords and keys are decrypted here.'),
    ))
    void biometricEnabled().then(on => {
        if (!on) {
            pass.input.focus()
            return
        }
        bio.hidden = false
        if (autoBiometric) {
            void bioUnlock()
        }
    })
}

async function doLogout (): Promise<void> {
    forget()
    await disableBiometric()
    localStorage.removeItem('tm.bioAsked')
    await api.logout()
    loginScreen()
}

// ---------- account ----------

function sheetHeading (title: string, subtitle: string, avatar: HTMLElement, close: () => void): HTMLElement {
    return el('div', { class: 'sheet-head' },
        avatar,
        el('div', { class: 'sheet-title' }, el('h3', {}, title), el('div', { class: 'muted small' }, subtitle)),
        el('button', { type: 'button', class: 'icon sheet-close', 'aria-label': 'Close', onclick: close }, icon('x', 18)),
    )
}

function accountSheet (): void {
    const close = (): void => overlay.remove()
    const toggle = el('input', { type: 'checkbox', class: 'switch', 'aria-label': `${bioKind.Name} unlock` })
    const bioRow = el('div', { class: 'row', hidden: true },
        el('span', {}, icon(bioKind.icon, 16), ` ${bioKind.Name} unlock`), toggle)
    void Promise.all([biometricAvailable(), biometricEnabled()]).then(([available, on]) => {
        toggle.checked = on
        bioRow.hidden = !available && !on
    })
    toggle.addEventListener('change', () => {
        toggle.disabled = true
        const want = toggle.checked
        ;(want ? enableBiometric() : disableBiometric())
            .then(() => toast(`${bioKind.Name} unlock ${want ? 'on' : 'off'}`))
            .catch(() => { toggle.checked = !want })
            .finally(() => { toggle.disabled = false })
    })
    const row = (label: string, value: string): HTMLElement =>
        el('div', { class: 'row' }, el('span', { class: 'muted' }, label), el('span', { class: 'val mono' }, value))
    const email = api.settings.email ?? ''
    const avatar = el('span', { class: 'avatar big account-avatar', 'aria-hidden': 'true' }, (email[0] ?? '?').toUpperCase())
    const sheet = el('div', { class: 'sheet', role: 'dialog', 'aria-label': 'Account' },
        sheetHeading('Account', email, avatar, close),
        el('div', { class: 'sheet-details' }, row('Server', api.settings.server), bioRow),
        el('button', { class: 'secondary danger-text', onclick: () => { close(); void doLogout() } }, 'Log out'),
    )
    const overlay = el('div', { class: 'overlay', onclick: (e: Event) => { if (e.target === overlay) { close() } } }, sheet)
    document.body.append(overlay)
}

// ---------- hosts ----------

const PALETTE = ['#3b82f6', '#8b5cf6', '#ec4899', '#f59e0b', '#10b981', '#06b6d4', '#ef4444', '#6366f1']
function colorFor (s: string): string {
    let h = 0
    for (const c of s) {
        h = (h * 31 + c.charCodeAt(0)) | 0
    }
    return PALETTE[Math.abs(h) % PALETTE.length]
}

/** The OS logo once the host has been connected to (like Termius), else the first letter. */
function hostAvatar (h: Host, big = false): HTMLElement {
    const os = h.os ? OS_ICONS[h.os.id] : undefined
    if (!os) {
        return el('span', { class: big ? 'avatar big' : 'avatar', style: `background:${colorFor(h.name)}` }, (h.name[0] ?? '?').toUpperCase())
    }
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
    svg.setAttribute('viewBox', '0 0 24 24')
    svg.setAttribute('width', big ? '28' : '22')
    svg.setAttribute('height', big ? '28' : '22')
    svg.setAttribute('fill', osIconForeground(os.color))
    svg.setAttribute('aria-hidden', 'true')
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path')
    path.setAttribute('d', os.path)
    svg.append(path)
    return el('span', { class: big ? 'avatar big os' : 'avatar os', style: `background:${os.color}`, title: h.os!.name }, svg)
}

function address (h: Host): string {
    return `${h.user ? h.user + '@' : ''}${h.host}${h.port !== 22 ? ':' + h.port : ''}`
}

function homeHeader (title: string, addLabel: string, add: () => void, search: HTMLInputElement): HTMLElement {
    const sessionCount = hasSessions()
    return el('header', { class: 'home-header' },
        el('div', { class: 'home-heading' },
            el('div', { class: 'home-title' },
                el('h2', {}, title),
                el('button', { class: 'account-link muted small', onclick: accountSheet }, el('span', {}, api.settings.email || 'Account'), icon('chevronDown', 14)),
            ),
            el('div', { class: 'top-actions' },
                sessionCount > 0 && el('button', { class: 'sessions', onclick: showTerminal, 'aria-label': `${sessionCount} active sessions` }, icon('terminal', 18), `${sessionCount}`),
                refreshButton(),
                el('button', { class: 'icon add-item', title: addLabel, 'aria-label': addLabel, onclick: add }, icon('plus', 20)),
                el('button', { class: 'icon', title: 'Lock', 'aria-label': 'Lock', onclick: () => unlockScreen(false) }, icon('lock', 20)),
            ),
        ),
        el('div', { class: 'home-search' }, icon('search', 18), search),
    )
}

function hostsScreen (): void {
    const search = el('input', { type: 'search', placeholder: 'Search hosts', 'aria-label': 'Search hosts', autocapitalize: 'off', spellcheck: 'false' })
    const list = el('main', { class: 'list home-list', 'aria-label': 'Hosts' })

    const render = (): void => {
        const q = search.value.trim().toLowerCase()
        const shown = hosts.filter(h => !q || [h.name, h.host, h.user, h.group].some(v => v.toLowerCase().includes(q)))
        const nodes: Node[] = []
        let lastGroup: string|null = null
        for (const h of shown) {
            if (h.group !== lastGroup) {
                lastGroup = h.group
                nodes.push(el('h3', { class: 'group' }, h.group || 'Ungrouped'))
            }
            nodes.push(el('div', { class: 'host' },
                el('button', { class: 'host-open', onclick: () => connectOrDetails(h) },
                    hostAvatar(h),
                    el('span', { class: 'info' },
                        el('span', { class: 'name' }, h.name),
                        el('span', { class: 'addr' }, address(h)),
                    ),
                    el('span', { class: 'badges' },
                        h.password && el('span', { class: 'badge', title: 'Password saved', 'aria-label': 'Password saved', role: 'img' }, icon('lock', 16)),
                        h.keys.length > 0 && el('span', { class: 'badge', title: 'Key saved', 'aria-label': 'Key saved', role: 'img' }, icon('key', 16)),
                    ),
                ),
                el('button', { class: 'more', 'aria-label': `Details for ${h.name}`, onclick: () => hostSheet(h) }, icon('more', 18)),
            ))
        }
        if (!shown.length) {
            nodes.push(el('div', { class: 'empty' },
                el('p', {}, q ? 'No hosts match your search' : 'No hosts yet'),
                q ? el('button', { class: 'link', onclick: () => { search.value = ''; render(); search.focus() } }, 'Clear search')
                    : el('button', { class: 'primary', onclick: () => editScreen(null) }, 'Add a host'),
            ))
        }
        list.replaceChildren(...nodes)
    }
    search.addEventListener('input', render)
    render()

    show(homeHeader('Hosts', 'New host', () => editScreen(null), search), list, tabBar())
}

function refreshButton (): HTMLButtonElement {
    const b = el('button', { class: 'icon', title: 'Refresh', 'aria-label': 'Refresh' }, icon('refresh', 20))
    b.addEventListener('click', () => {
        b.classList.add('spinning')
        b.disabled = true
        refreshVault()
            .then(() => {
                home()
                toast('Up to date')
            })
            .catch(e => {
                b.classList.remove('spinning')
                b.disabled = false
                toast(`Refresh failed: ${e.message}`)
            })
    })
    return b
}

function connectProblem (h: Host): string|null {
    if (h.type !== 'ssh') {
        return `${h.type} connections are only available on desktop.`
    }
    if (h.jumpHost) {
        return 'This host uses a jump host, which the mobile app does not support yet.'
    }
    return null
}

function canConnect (h: Host): boolean {
    return !connectProblem(h)
}

/** Tap on a host: connect right away (like Termius), or show why it cannot. */
function connectOrDetails (h: Host): void {
    const needsConfirm = h.suggestions.some(sg => sg.reason === 'other-server') && !h.password && !h.keys.length
    if (canConnect(h) && !needsConfirm) {
        void openSession(h)
    } else {
        hostSheet(h)
    }
}

function hostSheet (h: Host): void {
    const close = (): void => overlay.remove()
    const passwordRow = (): HTMLElement|null => {
        if (!h.password) {
            return null
        }
        const value = el('span', { class: 'mono' }, '••••••••')
        let visible = false
        const eye = el('button', { class: 'eye inline' })
        setEye(eye, false, 16)
        eye.addEventListener('click', () => {
            visible = !visible
            value.textContent = visible ? h.password! : '••••••••'
            setEye(eye, visible, 16)
        })
        return el('div', { class: 'row' }, el('span', { class: 'muted' }, 'Password'), el('span', { class: 'val' }, value, eye))
    }
    const keyRow = (description: string): HTMLElement =>
        el('div', { class: 'row' }, el('span', { class: 'muted' }, 'Key'), el('span', { class: 'val' }, el('span', { class: 'key-icon' }, icon('key', 15)), description))
    const row = (label: string, value: string): HTMLElement =>
        el('div', { class: 'row' }, el('span', { class: 'muted' }, label), el('span', { class: 'val mono' }, value))

    const sheet = el('div', { class: 'sheet', role: 'dialog', 'aria-label': h.name },
        sheetHeading(h.name, h.group || h.type.toUpperCase(), hostAvatar(h, true), close),
        el('div', { class: 'sheet-details' },
            row('Host', h.host),
            row('Port', String(h.port)),
            h.os && row('System', h.os.name),
            h.user && row('User', h.user),
            passwordRow(),
            ...h.keys.map(k => keyRow(k.description)),
        ),
        h.missingKeys > 0 && el('div', { class: 'warn' }, `${h.missingKeys} key file(s) exist only on a desktop. Open Tabby desktop with sync on to upload them.`),
        connectProblem(h) && el('div', { class: 'warn' }, connectProblem(h)!),
        suggestionBox(h, close),
        el('div', { class: 'actions' },
            el('button', { class: 'secondary', onclick: () => { close(); editScreen(h) } }, icon('pencil', 16), 'Edit'),
            el('button', { class: 'primary', disabled: !canConnect(h), onclick: () => { close(); void openSession(h) } }, icon('terminal', 16), 'Connect'),
        ),
    )
    const overlay = el('div', { class: 'overlay', onclick: (e: Event) => { if (e.target === overlay) { close() } } }, sheet)
    document.body.append(overlay)
}

/** Confirm-only: link a saved password that could not be matched automatically. */
function suggestionBox (h: Host, closeSheet: () => void): HTMLElement|null {
    if (!h.suggestions.length) {
        return null
    }
    const err = errorBox()
    const use = (sg: PasswordSuggestion, button: HTMLButtonElement): void => {
        void busy(button, 'Saving…', async () => {
            try {
                await saveEdit(h.id, {
                    name: h.name,
                    host: h.host,
                    port: h.port,
                    user: sg.reason === 'choose-user' ? sg.user : h.user,
                    password: sg.password,
                    privateKey: h.keys[0]?.data ?? '',
                })
                closeSheet()
                hostsScreen()
                const updated = hosts.find(x => x.id === h.id)
                if (updated) {
                    hostSheet(updated)
                }
                toast('Password linked')
            } catch (e: any) {
                setError(err, e.message)
            }
        })
    }
    const choose = h.suggestions[0].reason === 'choose-user'
    const items = h.suggestions.map(sg => {
        const b = el('button', { type: 'button', class: 'secondary' }, choose ? `Use ${sg.user}` : 'Use it')
        b.addEventListener('click', () => use(sg, b))
        return choose
            ? b
            : el('div', { class: 'suggestion-row' },
                el('div', { class: 'small' }, 'Saved for ', el('span', { class: 'mono' }, sg.host ? `${sg.user}@${sg.host}${sg.port !== 22 ? ':' + sg.port : ''}` : sg.user), sg.host ? '' : ' (no server recorded)'),
                b)
    })
    return el('div', { class: 'suggestion' },
        el('div', { class: 'suggestion-title' }, icon('key', 15), choose ? 'Choose the user' : 'Saved password found'),
        el('p', { class: 'muted small' }, choose
            ? `This host has no username. Passwords are saved for ${h.suggestions.length} users on this server:`
            : 'A password for this user is saved without this server address (under another name, or with no server recorded). If it belongs to this server, link it:'),
        el('div', { class: choose ? 'suggestion-users' : '' }, ...items),
        err,
    )
}

// ---------- edit ----------

/**
 * Every change goes to the latest vault: download, decrypt, apply, encrypt,
 * upload with base_version. If another device saved in between (409) we start
 * again, so nothing they wrote is overwritten.
 */
async function saveChange (change: (items: Record<string, any>) => Record<string, any>): Promise<void> {
    for (let attempt = 0; attempt < 3; attempt++) {
        const key = vaultKey
        if (!key) {
            throw new Error('The app is locked')
        }
        const remote = await api.getVault()
        if (!remote) {
            throw new Error('The synced data was deleted on another device')
        }
        if (remote.salt !== key.salt) {
            await disableBiometric()
            unlockScreen(false)
            throw new Error('The master passphrase was changed on another device. Unlock again.')
        }
        const payload = await decryptVault<Payload>(remote, key.key)
        const updated: Payload = { format: PAYLOAD_FORMAT, items: change(payload.items) }
        const encrypted = await encryptVault(updated, key)
        try {
            await api.saveVault(remote.version, encrypted)
            applyPayload(updated)
            return
        } catch (e) {
            if (!(e instanceof api.ApiError && e.status === 409)) {
                throw e
            }
        }
    }
    throw new Error('Another device keeps saving at the same time. Try again.')
}

async function saveEdit (id: string, edit: HostEdit): Promise<void> {
    await saveChange(items => applyHostEdit(items, id, edit))
}

function applyPayload (payload: Payload): void {
    hosts = hostsFromPayload(payload)
    groups = groupsFromPayload(payload)
    credentials = credentialsFromPayload(payload)
}

/** Pull the latest hosts from sync (button, and when the app comes back). */
let refreshing: Promise<void>|null = null
async function refreshVault (): Promise<void> {
    refreshing ??= (async () => {
        try {
            const key = vaultKey
            const remote = key && await api.getVault()
            if (!key || !remote) {
                return
            }
            if (remote.salt !== key.salt) {
                await disableBiometric()
                unlockScreen(false)
                throw new Error('The master passphrase was changed on another device. Unlock again.')
            }
            applyPayload(await decryptVault<Payload>(remote, key.key))
        } finally {
            refreshing = null
        }
    })()
    return refreshing
}

function field (label: string, input: HTMLElement): HTMLElement[] {
    return [el('label', {}, label), input]
}

const MAX_KEY_FILE = 64 * 1024

/** h = null: create a new host. */
function editScreen (h: Host|null): void {
    const err = errorBox()
    const name = el('input', { value: h?.name ?? '', autocapitalize: 'off', spellcheck: 'false', placeholder: 'My server' })
    const host = el('input', { value: h?.host ?? '', inputmode: 'url', autocapitalize: 'off', autocorrect: 'off', spellcheck: 'false', placeholder: 'example.com or 192.168.1.10' })
    const port = el('input', { value: String(h?.port ?? 22), inputmode: 'numeric', placeholder: '22' })
    const user = el('input', { value: h?.user ?? '', autocapitalize: 'off', autocorrect: 'off', spellcheck: 'false', placeholder: 'root' })
    const password = secretInput('No saved password', 'new-password')
    password.input.value = h?.password ?? ''

    const NEW_GROUP = '__new__'
    const newGroupOption = el('option', { value: NEW_GROUP }, '+ New group…')
    const group = el('select', {},
        el('option', { value: '' }, 'No group'),
        ...groups.map(g => el('option', { value: g.id }, g.name || 'Unnamed group')),
        newGroupOption,
    )
    group.value = h?.groupId ?? ''
    // A group created here is saved together with the host
    const createdGroups = new Map<string, { id: string, name: string }>()
    let previousGroup = group.value
    group.addEventListener('change', async () => {
        if (group.value !== NEW_GROUP) {
            previousGroup = group.value
            return
        }
        const result = await dialog({
            title: 'New group',
            fields: [{ name: 'name', label: 'Group name', placeholder: 'Production, Clients…' }],
            ok: 'Create',
        })
        const name = result?.values.name?.trim()
        if (!name) {
            group.value = previousGroup
            return
        }
        const existing = findGroupByName([...groups, ...createdGroups.values()], name)
        if (existing) {
            group.value = existing.id
        } else {
            const created = { id: crypto.randomUUID(), name }
            createdGroups.set(created.id, created)
            newGroupOption.before(el('option', { value: created.id }, name))
            group.value = created.id
        }
        previousGroup = group.value
    })

    // ---- SSH key: pick a file (OpenSSH, PEM or PuTTY .ppk) or paste ----
    let keyName: string|undefined
    const keyText = el('textarea', {
        class: 'key masked', rows: 4, autocapitalize: 'off', autocorrect: 'off', spellcheck: 'false',
        placeholder: 'Choose a key file, or paste -----BEGIN OPENSSH PRIVATE KEY----- / PuTTY .ppk',
    })
    keyText.value = h?.keys[0]?.data.trim() ?? ''
    const keyEye = el('button', { type: 'button', class: 'eye' })
    setEye(keyEye, false)
    keyEye.addEventListener('click', () => setEye(keyEye, !keyText.classList.toggle('masked')))
    const keyLabel = el('span', { class: 'key-file muted small' }, h?.keys[0]?.description ?? '')
    const fileInput = el('input', { type: 'file', hidden: true })
    fileInput.addEventListener('change', async () => {
        const file = fileInput.files?.[0]
        fileInput.value = ''
        if (!file) {
            return
        }
        if (file.size > MAX_KEY_FILE) {
            setError(err, 'That file is too large to be an SSH key.')
            return
        }
        const text = (await file.text()).trim()
        const problem = keyProblem(text)
        if (problem) {
            setError(err, `${file.name}: ${problem}`)
            return
        }
        setError(err, null)
        keyText.value = text
        keyName = file.name
        keyLabel.textContent = file.name
    })
    const pickKey = el('button', { type: 'button', class: 'secondary pick', onclick: () => fileInput.click() }, icon('key', 16), 'Choose key file')
    const clearKey = el('button', { type: 'button', class: 'link small', onclick: () => { keyText.value = ''; keyName = undefined; keyLabel.textContent = '' } }, 'Remove')

    const save = el('button', { type: 'submit', class: 'primary' }, h ? 'Save' : 'Add host')
    const close = (): void => overlay.remove()
    const form = el('form', { class: 'sheet edit' },
        el('h3', {}, h ? 'Edit host' : 'New host'),
        ...field('Name', name),
        el('div', { class: 'two' },
            el('div', {}, ...field('Host', host)),
            el('div', { class: 'port' }, ...field('Port', port)),
        ),
        ...field('Username', user),
        ...field('Password', password.wrap),
        el('div', { class: 'label-row' }, el('label', {}, 'SSH private key'), clearKey),
        el('div', { class: 'key-pick' }, pickKey, keyLabel),
        fileInput,
        el('div', { class: 'secret' }, keyText, keyEye),
        ...field('Group', group),
        h && h.missingKeys > 0 && el('div', { class: 'warn' }, 'This host also uses a key file that is only on a desktop. Saving a key here replaces it.'),
        err,
        save,
        h && el('button', { type: 'button', class: 'link danger-text', onclick: () => void removeHost() }, icon('trash', 16), 'Delete host'),
        el('button', { type: 'button', class: 'link', onclick: close }, 'Cancel'),
    )
    const removeHost = async (): Promise<void> => {
        if (!h) {
            return
        }
        const ok = await dialog({
            title: `Delete ${h.name}?`,
            message: 'It is removed on all your devices. Its saved password and key are removed too, unless another host uses them.',
            danger: true,
            ok: 'Delete',
        })
        if (!ok) {
            return
        }
        try {
            await saveChange(items => deleteHost(items, h.id))
            close()
            hostsScreen()
            toast('Host deleted')
        } catch (e: any) {
            setError(err, e.message)
        }
    }
    form.addEventListener('input', () => setError(err, null))
    form.addEventListener('submit', e => {
        e.preventDefault()
        const edit: HostEdit = {
            name: name.value.trim() || host.value.trim(),
            host: host.value.trim(),
            port: Number(port.value.trim() || '22'),
            user: user.value.trim(),
            password: password.input.value,
            privateKey: keyText.value,
            keyName,
            groupId: group.value === NEW_GROUP ? previousGroup : group.value,
            newGroup: createdGroups.get(group.value),
        }
        const problem = validateEdit(edit)
        setError(err, problem)
        if (problem) {
            return
        }
        void busy(save, 'Saving…', async () => {
            try {
                let id = h?.id ?? ''
                if (h) {
                    await saveEdit(h.id, edit)
                } else {
                    await saveChange(items => {
                        const [out, newId] = addHost(items, edit, crypto.randomUUID())
                        id = newId
                        return out
                    })
                }
                close()
                hostsScreen()
                const updated = hosts.find(x => x.id === id)
                if (updated) {
                    hostSheet(updated)
                }
                toast(h ? 'Saved' : 'Host added')
            } catch (e: any) {
                setError(err, e instanceof WrongPassphraseError ? 'The synced data no longer opens with this passphrase. Unlock again.' : e.message)
            }
        })
    })
    const overlay = el('div', { class: 'overlay' }, form)
    document.body.append(overlay)
    if (!h) {
        host.focus()
    }
}

// ---------- home tabs ----------

function home (): void {
    if (view === 'passwords') {
        passwordsScreen()
    } else {
        hostsScreen()
    }
}

function setView (v: HomeView): void {
    view = v
    localStorage.mobileHomeView = v
    home()
}

function tabBar (): HTMLElement {
    const tab = (v: HomeView, label: string, name: IconName): HTMLElement =>
        el('button', { class: `tab${view === v ? ' active' : ''}`, 'aria-current': view === v ? 'page' : null, onclick: () => { if (view !== v) { setView(v) } } }, icon(name, 20), el('span', {}, label))
    return el('nav', { class: 'tabbar' },
        tab('hosts', 'Hosts', 'terminal'),
        tab('passwords', 'Passwords', 'key'),
    )
}

// ---------- passwords ----------

const CLIPBOARD_CLEAR_MS = 30 * 1000
let clipboardTimer = 0

/** Copies; a sensitive value is wiped after 30 s if it is still on the clipboard. */
async function copyValue (value: string, label: string, sensitive = false): Promise<void> {
    if (!value) {
        return
    }
    try {
        await Clipboard.write({ string: value })
    } catch {
        toast('Could not copy')
        return
    }
    window.clearTimeout(clipboardTimer)
    if (sensitive) {
        clipboardTimer = window.setTimeout(() => {
            void Clipboard.read().then(clip => {
                if (clip.value === value) {
                    return Clipboard.write({ string: '' })
                }
            }).catch(() => null)
        }, CLIPBOARD_CLEAR_MS)
        toast(`${label} copied · clears in 30 s`)
    } else {
        toast(`${label} copied`)
    }
}

/** Key file as text when it is text (PEM, OpenSSH, .ppk), otherwise null. */
function keyFileText (c: Credential): string|null {
    try {
        return new TextDecoder('utf-8', { fatal: true }).decode(fromBase64(c.keyFile))
    } catch {
        return null
    }
}

function keyFileSize (c: Credential): string {
    const bytes = Math.floor(c.keyFile.length * 3 / 4)
    return bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(1)} KB`
}

function credentialAvatar (c: Credential, large = false): HTMLElement {
    const mark = c.keyFile ? 'key' : c.url ? 'globe' : c.email ? 'mail' : 'lock'
    return el('span', { class: `avatar credential-avatar${large ? ' big' : ''}`, 'data-kind': mark }, icon(mark, large ? 24 : 20))
}

function passwordsScreen (): void {
    const search = el('input', { type: 'search', placeholder: 'Search passwords', 'aria-label': 'Search passwords', autocapitalize: 'off', spellcheck: 'false' })
    const list = el('main', { class: 'list home-list vault-list', 'aria-label': 'Passwords' })

    const render = (): void => {
        const terms = search.value.trim().toLowerCase().split(/\s+/).filter(x => x)
        const shown = credentials.filter(c => {
            const text = [c.name, c.url, c.username, c.email, c.keyFileName, c.notes].join(' ').toLowerCase()
            return terms.every(t => text.includes(t))
        })
        const nodes: Node[] = shown.map(c => {
            const detail = c.username || c.email || siteOf(c.url) || c.keyFileName
            return el('div', { class: 'host' },
                el('button', { class: 'host-open', onclick: () => credentialSheet(c) },
                    credentialAvatar(c),
                    el('span', { class: 'info' },
                        el('span', { class: 'name' }, c.name),
                        detail && el('span', { class: 'addr' }, detail),
                    ),
                ),
                c.password && el('button', { class: 'more', 'aria-label': `Copy password for ${c.name}`, onclick: () => void copyValue(c.password, 'Password', true) }, icon('copy', 18)),
            )
        })
        if (!shown.length) {
            nodes.push(el('div', { class: 'empty' },
                el('p', {}, terms.length ? 'No passwords match your search' : 'No saved passwords yet'),
                terms.length ? el('button', { class: 'link', onclick: () => { search.value = ''; render(); search.focus() } }, 'Clear search')
                    : el('button', { class: 'primary', onclick: () => credentialEditScreen(null) }, 'Add an entry'),
            ))
        } else {
            nodes.unshift(el('div', { class: 'group', role: 'status' }, `${shown.length} ${shown.length === 1 ? 'entry' : 'entries'}`))
        }
        list.replaceChildren(...nodes)
    }
    search.addEventListener('input', render)
    render()

    show(homeHeader('Passwords', 'New password', () => credentialEditScreen(null), search), list, tabBar())
}

function credentialSheet (c: Credential): void {
    const close = (): void => overlay.remove()
    const copyBtn = (value: string, label: string, sensitive = false): HTMLElement => {
        const b = el('button', { class: 'eye inline', 'aria-label': `Copy ${label.toLowerCase()}` }, icon('copy', 16))
        b.addEventListener('click', () => void copyValue(value, label, sensitive))
        return b
    }
    const row = (label: string, value: string): HTMLElement|null => value
        ? el('div', { class: 'row' }, el('span', { class: 'muted' }, label), el('span', { class: 'val' }, el('span', { class: 'mono' }, value), copyBtn(value, label)))
        : null
    const secretRow = (label: string, value: string): HTMLElement|null => {
        if (!value) {
            return null
        }
        const text = el('span', { class: 'mono' }, '••••••••')
        let visible = false
        const eye = el('button', { class: 'eye inline' })
        setEye(eye, false, 16)
        eye.addEventListener('click', () => {
            visible = !visible
            text.textContent = visible ? value : '••••••••'
            setEye(eye, visible, 16)
        })
        return el('div', { class: 'row' }, el('span', { class: 'muted' }, label), el('span', { class: 'val' }, text, eye, copyBtn(value, label, true)))
    }
    const url = openableUrl(c.url)
    const keyText = c.keyFile ? keyFileText(c) : null

    const sheet = el('div', { class: 'sheet', role: 'dialog', 'aria-label': c.name },
        sheetHeading(c.name, siteOf(c.url) || c.keyFileName || 'Saved login', credentialAvatar(c, true), close),
        el('div', { class: 'sheet-details' },
            row('Username', c.username),
            row('Email', c.email),
            secretRow('Password', c.password),
            c.url && el('div', { class: 'row' }, el('span', { class: 'muted' }, 'Website'),
                el('span', { class: 'val' }, url ? el('a', { href: url, target: '_blank', rel: 'noopener' }, siteOf(c.url)) : el('span', { class: 'mono' }, c.url), copyBtn(c.url, 'Website'))),
            c.keyFile && el('div', { class: 'row' }, el('span', { class: 'muted' }, 'Key file'),
                el('span', { class: 'val' }, el('span', { class: 'key-icon' }, icon('key', 15)), `${c.keyFileName || 'Key file'} · ${keyFileSize(c)}`,
                    keyText !== null && copyBtn(keyText, 'Key file', true))),
            secretRow('Key passphrase', c.passphrase),
        ),
        c.notes && el('div', { class: 'notes' }, c.notes),
        el('div', { class: 'actions' },
            el('button', { class: 'secondary', onclick: () => { close(); credentialEditScreen(c) } }, icon('pencil', 16), 'Edit'),
            c.password && el('button', { class: 'primary', onclick: () => void copyValue(c.password, 'Password', true) }, icon('copy', 16), 'Copy password'),
        ),
    )
    const overlay = el('div', { class: 'overlay', onclick: (e: Event) => { if (e.target === overlay) { close() } } }, sheet)
    document.body.append(overlay)
}

const MAX_CREDENTIAL_FILE = 256 * 1024

/** c = null: add a new entry. */
function credentialEditScreen (c: Credential|null): void {
    const current: Credential = { ...emptyCredential(), ...c }
    const err = errorBox()
    const input = (value: string, attrs: Record<string, any> = {}): HTMLInputElement =>
        el('input', { value, autocapitalize: 'off', autocorrect: 'off', spellcheck: 'false', ...attrs })
    const name = input(current.name, { autocapitalize: 'sentences', placeholder: 'Gmail – work, Prod DB…' })
    const url = input(current.url, { inputmode: 'url', placeholder: 'https://example.com' })
    const username = input(current.username, { placeholder: 'Account name' })
    const email = input(current.email, { type: 'email', placeholder: 'name@example.com' })
    const password = secretInput('Password', 'new-password')
    password.input.value = current.password
    const generate = el('button', { type: 'button', class: 'link small' }, 'Generate')
    generate.addEventListener('click', () => {
        password.input.value = generatePassword()
        if (password.input.type === 'password') {
            password.wrap.querySelector<HTMLButtonElement>('.eye')?.click()
        }
    })
    const passphrase = secretInput('Leave empty if the key has none', 'off')
    passphrase.input.value = current.passphrase
    const notes = el('textarea', { class: 'notes-input', rows: 3, placeholder: 'Notes' })
    notes.value = current.notes

    // ---- key file: any small file, stored inside this entry ----
    let keyFile = current.keyFile
    let keyFileName = current.keyFileName
    const keyLabel = el('span', { class: 'key-file muted small' })
    const passphraseBlock = el('div', { class: 'stack' }, el('label', {}, 'Key passphrase'), passphrase.wrap)
    const clearKey = el('button', { type: 'button', class: 'link small' }, 'Remove')
    const refreshKey = (): void => {
        keyLabel.textContent = keyFile ? `${keyFileName || 'Key file'} · ${keyFileSize({ ...current, keyFile })}` : ''
        clearKey.hidden = !keyFile
        passphraseBlock.hidden = !keyFile
    }
    clearKey.addEventListener('click', () => {
        keyFile = ''
        keyFileName = ''
        passphrase.input.value = ''
        refreshKey()
    })
    const fileInput = el('input', { type: 'file', hidden: true })
    fileInput.addEventListener('change', async () => {
        const file = fileInput.files?.[0]
        fileInput.value = ''
        if (!file) {
            return
        }
        if (file.size > MAX_CREDENTIAL_FILE) {
            setError(err, 'That file is too large to be a key file.')
            return
        }
        setError(err, null)
        keyFile = toBase64(new Uint8Array(await file.arrayBuffer()))
        keyFileName = file.name
        refreshKey()
    })
    const pickKey = el('button', { type: 'button', class: 'secondary pick', onclick: () => fileInput.click() }, icon('key', 16), 'Choose key file')
    refreshKey()

    const save = el('button', { type: 'submit', class: 'primary' }, c ? 'Save' : 'Add password')
    const close = (): void => overlay.remove()
    const remove = async (): Promise<void> => {
        if (!c) {
            return
        }
        const ok = await dialog({
            title: `Delete ${c.name}?`,
            message: 'The saved password and key file are removed on all your devices.',
            danger: true,
            ok: 'Delete',
        })
        if (!ok) {
            return
        }
        try {
            await saveChange(items => deleteCredential(items, c.id))
            close()
            passwordsScreen()
            toast('Password deleted')
        } catch (e: any) {
            setError(err, e.message)
        }
    }
    const form = el('form', { class: 'sheet edit' },
        el('h3', {}, c ? 'Edit password' : 'New password'),
        ...field('Name', name),
        ...field('Website or host', url),
        ...field('Username', username),
        ...field('Email', email),
        el('div', { class: 'label-row' }, el('label', {}, 'Password'), generate),
        password.wrap,
        el('div', { class: 'label-row' }, el('label', {}, 'Key file'), clearKey),
        el('div', { class: 'key-pick' }, pickKey, keyLabel),
        fileInput,
        passphraseBlock,
        ...field('Notes', notes),
        err,
        save,
        c && el('button', { type: 'button', class: 'link danger-text', onclick: () => void remove() }, icon('trash', 16), 'Delete password'),
        el('button', { type: 'button', class: 'link', onclick: close }, 'Cancel'),
    )
    form.addEventListener('input', () => setError(err, null))
    form.addEventListener('submit', e => {
        e.preventDefault()
        const edited: Credential = {
            ...current,
            name: name.value.trim() || url.value.trim() || username.value.trim() || email.value.trim() || keyFileName,
            url: url.value.trim(),
            username: username.value.trim(),
            email: email.value.trim(),
            password: password.input.value,
            keyFile,
            keyFileName,
            passphrase: keyFile ? passphrase.input.value : '',
            notes: notes.value,
        }
        const problem = validateCredential(edited)
        setError(err, problem)
        if (problem) {
            return
        }
        void busy(save, 'Saving…', async () => {
            try {
                let saved = edited
                await saveChange(items => {
                    const [out, result] = saveCredential(items, edited, crypto.randomUUID())
                    saved = result
                    return out
                })
                close()
                passwordsScreen()
                credentialSheet(credentials.find(x => x.id === saved.id) ?? saved)
                toast(c ? 'Saved' : 'Password added')
            } catch (e: any) {
                setError(err, e instanceof WrongPassphraseError ? 'The synced data no longer opens with this passphrase. Unlock again.' : e.message)
            }
        })
    })
    const overlay = el('div', { class: 'overlay' }, form)
    document.body.append(overlay)
    if (!c) {
        name.focus()
    }
}

// ---------- lifecycle ----------

initTerminal({
    onHide: () => {
        if (vaultKey) {
            home()
        }
    },
    onDetectedOs: async (h, os) => {
        await saveChange(items => setDetectedOs(items, h.id, os))
        if (vaultKey && !isTerminalVisible() && !document.querySelector('.overlay')) {
            home()
        }
    },
    onSavePassword: async (h, password, user) => {
        const current = hosts.find(x => x.id === h.id) ?? h
        await saveEdit(h.id, {
            name: current.name,
            host: current.host,
            port: current.port,
            user: current.user || user,
            password,
            privateKey: current.keys[0]?.data ?? '',
        })
    },
})

// Android back button: close the top-most layer, never quit while sessions run
void App.addListener('backButton', () => {
    const dialogCancel = document.querySelector<HTMLButtonElement>('.dialog-overlay .dialog-buttons .secondary')
    const selectPanel = document.querySelector('.select-panel')
    const overlay = document.querySelector('.overlay:not(.dialog-overlay)')
    if (dialogCancel) {
        dialogCancel.click()
    } else if (selectPanel) {
        selectPanel.remove()
    } else if (overlay) {
        overlay.remove()
    } else if (isTerminalVisible()) {
        hideTerminal()
    } else {
        void App.minimizeApp()
    }
}).catch(() => null)

// Lock when the app has been in the background for a while
const AUTO_LOCK_MS = 5 * 60 * 1000
let hiddenAt = 0
document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
        hiddenAt = Date.now()
    } else if (vaultKey && Date.now() - hiddenAt > AUTO_LOCK_MS) {
        unlockScreen()
    } else if (vaultKey && !document.querySelector('.overlay') && !isTerminalVisible()) {
        // Back in the app: pick up changes made on other devices
        refreshVault().then(() => {
            if (vaultKey && !document.querySelector('.overlay') && !isTerminalVisible()) {
                home()
            }
        }).catch(() => null)
    }
})

api.onLoggedOut(() => {
    forget()
    void disableBiometric()
    loginScreen()
})

void loadBiometricKind()
    .then(() => api.isLoggedIn())
    .then(loggedIn => loggedIn ? unlockScreen() : loginScreen())
