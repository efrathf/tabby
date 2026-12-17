import '@xterm/xterm/css/xterm.css'
import '@fontsource/jetbrains-mono/400.css'
import '@fontsource/jetbrains-mono/700.css'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { WebLinksAddon } from '@xterm/addon-web-links'
import { Unicode11Addon } from '@xterm/addon-unicode11'
import { WebglAddon } from '@xterm/addon-webgl'
import { Clipboard } from '@capacitor/clipboard'
import {
    Ssh, parseSshError, base64ToBytes, bytesToBase64, getKnownHostKey, setKnownHostKey,
} from './ssh.ts'
import { type DetectedOs, OS_DETECT_COMMAND, OS_DETECT_MAX_BYTES, detectOs } from './osIcons.ts'
import { dialog, toast } from './dialog.ts'
import { icon } from './icons.ts'
import type { Host } from './hosts.ts'

/**
 * Terminal screen: tabs of SSH sessions, xterm.js (same renderer family as
 * desktop Tabby), an extra-keys bar for phone keyboards, copy / paste / select
 * text, pinch or buttons to zoom.
 */

export interface TerminalCallbacks {
    /** Back to the host list (sessions keep running) */
    onHide: () => void
    /** Save a password the user typed at the prompt into the vault */
    onSavePassword: (host: Host, password: string, user: string) => Promise<void>
    /** The server's operating system was found (or changed) after connecting */
    onDetectedOs: (host: Host, os: DetectedOs) => Promise<void>
}

type State = 'connecting' | 'connected' | 'closed'

interface Session {
    id: string
    host: Host
    term: Terminal
    fit: FitAddon
    pane: HTMLDivElement
    tab: HTMLButtonElement
    status: HTMLDivElement
    state: State
    /** Credentials typed at a prompt for this session only (not saved) */
    password?: string
    passphrase?: string
    /** Username typed at the prompt when the host has none */
    user?: string
    cols: number
    rows: number
}

const THEME = {
    background: '#0f1117',
    foreground: '#e6e8ee',
    cursor: '#60a5fa',
    cursorAccent: '#0f1117',
    selectionBackground: 'rgba(96, 165, 250, .35)',
    black: '#1c1f26',
    red: '#f87171',
    green: '#4ade80',
    yellow: '#facc15',
    blue: '#60a5fa',
    magenta: '#c084fc',
    cyan: '#22d3ee',
    white: '#d4d7de',
    brightBlack: '#5c6370',
    brightRed: '#fca5a5',
    brightGreen: '#86efac',
    brightYellow: '#fde047',
    brightBlue: '#93c5fd',
    brightMagenta: '#d8b4fe',
    brightCyan: '#67e8f9',
    brightWhite: '#ffffff',
}

const FONT_KEY = 'tm.fontSize'
const MIN_FONT = 8
const MAX_FONT = 24

let callbacks: TerminalCallbacks
let screen: HTMLDivElement|null = null
let tabsEl: HTMLDivElement
let panesEl: HTMLDivElement
const sessions: Session[] = []
let active: Session|null = null
let fontSize = Number(localStorage.getItem(FONT_KEY)) || 13
let ctrl: 'off'|'once'|'locked' = 'off'
let alt: 'off'|'once'|'locked' = 'off'
let ctrlBtn: HTMLButtonElement
let altBtn: HTMLButtonElement
let listenersReady: Promise<void>|null = null

function el<K extends keyof HTMLElementTagNameMap> (tag: K, cls = '', ...children: (Node|string|null|false)[]): HTMLElementTagNameMap[K] {
    const node = document.createElement(tag)
    if (cls) {
        node.className = cls
    }
    for (const c of children) {
        if (c) {
            node.append(c)
        }
    }
    return node
}

function address (h: Host): string {
    return `${h.user ? h.user + '@' : ''}${h.host}${h.port !== 22 ? ':' + h.port : ''}`
}

// ---------- native events ----------

function ensureListeners (): Promise<void> {
    listenersReady ??= (async () => {
        await Ssh.addListener('data', e => {
            sessions.find(s => s.id === e.id)?.term.write(base64ToBytes(e.data))
        })
        await Ssh.addListener('close', e => {
            const s = sessions.find(x => x.id === e.id)
            if (s && s.state !== 'closed') {
                setState(s, 'closed', e.reason ? `Disconnected (${e.reason})` : 'Disconnected')
            }
        })
    })()
    return listenersReady
}

// ---------- input ----------

const encoder = new TextEncoder()

function send (s: Session, data: string): void {
    if (s.state !== 'connected') {
        return
    }
    void Ssh.write({ id: s.id, data: bytesToBase64(encoder.encode(data)) })
}

function ctrlChar (ch: string): string|null {
    const c = ch.toLowerCase()
    if (c >= 'a' && c <= 'z') {
        return String.fromCharCode(c.charCodeAt(0) - 96)
    }
    const map: Record<string, string> = { '@': '\x00', ' ': '\x00', '[': '\x1b', '\\': '\x1c', ']': '\x1d', '^': '\x1e', '_': '\x1f', '?': '\x7f', '/': '\x1f' }
    return map[ch] ?? null
}

function refreshModifiers (): void {
    ctrlBtn?.classList.toggle('on', ctrl !== 'off')
    ctrlBtn?.classList.toggle('locked', ctrl === 'locked')
    altBtn?.classList.toggle('on', alt !== 'off')
    altBtn?.classList.toggle('locked', alt === 'locked')
}

/** Applies sticky Ctrl / Alt from the keys bar to text typed on the soft keyboard. */
function applyModifiers (data: string): string {
    if (ctrl === 'off' && alt === 'off') {
        return data
    }
    let out = data
    if (ctrl !== 'off' && data.length === 1) {
        out = ctrlChar(data) ?? data
    }
    if (alt !== 'off') {
        out = '\x1b' + out
    }
    if (ctrl === 'once') {
        ctrl = 'off'
    }
    if (alt === 'once') {
        alt = 'off'
    }
    refreshModifiers()
    return out
}

/** Escape sequences for the special keys of the keys bar, honouring modifiers and cursor mode. */
function keySequence (key: string, term: Terminal): string {
    const app = term.modes.applicationCursorKeysMode
    const mod = ctrl !== 'off' ? 5 : alt !== 'off' ? 3 : 0
    const arrows: Record<string, string> = { up: 'A', down: 'B', right: 'C', left: 'D', home: 'H', end: 'F' }
    if (key in arrows) {
        const letter = arrows[key]
        if (mod) {
            return `\x1b[1;${mod}${letter}`
        }
        return (app ? '\x1bO' : '\x1b[') + letter
    }
    const tilde: Record<string, number> = { pgup: 5, pgdn: 6, del: 3 }
    if (key in tilde) {
        return mod ? `\x1b[${tilde[key]};${mod}~` : `\x1b[${tilde[key]}~`
    }
    if (key === 'esc') {
        return '\x1b'
    }
    if (key === 'tab') {
        return mod === 5 ? '\x1b[9;5u' : '\t'
    }
    return key
}

function pressKey (key: string): void {
    const s = active
    if (!s) {
        return
    }
    const special = ['up', 'down', 'left', 'right', 'home', 'end', 'pgup', 'pgdn', 'del', 'esc', 'tab'].includes(key)
    const data = special ? keySequence(key, s.term) : applyModifiers(key)
    if (special) {
        if (ctrl === 'once') {
            ctrl = 'off'
        }
        if (alt === 'once') {
            alt = 'off'
        }
        refreshModifiers()
    }
    send(s, data)
}

/** Tap = one shot, double tap = lock, tap again = off. */
function toggleModifier (which: 'ctrl'|'alt'): void {
    const now = which === 'ctrl' ? ctrl : alt
    const next = now === 'off' ? 'once' : now === 'once' ? 'locked' : 'off'
    if (which === 'ctrl') {
        ctrl = next
    } else {
        alt = next
    }
    refreshModifiers()
}

// ---------- clipboard ----------

async function copy (): Promise<void> {
    const s = active
    if (!s) {
        return
    }
    if (s.term.hasSelection()) {
        await Clipboard.write({ string: s.term.getSelection() })
        s.term.clearSelection()
        toast('Copied')
        return
    }
    openSelectMode()
}

async function paste (): Promise<void> {
    const s = active
    if (!s || s.state !== 'connected') {
        return
    }
    let text = ''
    try {
        const clip = await Clipboard.read()
        text = clip.type.startsWith('text') ? clip.value : ''
    } catch {
        text = ''
    }
    if (!text) {
        toast('Clipboard is empty')
        return
    }
    const lines = text.replace(/\r?\n$/, '').split(/\r?\n/).length
    if (lines > 1) {
        const ok = await dialog({
            title: `Paste ${lines} lines?`,
            message: 'Each line may run as a command.',
            code: text.length > 400 ? text.slice(0, 400) + '…' : text,
            ok: 'Paste',
        })
        if (!ok) {
            return
        }
    }
    // xterm wraps it in bracketed-paste markers when the shell asks for them
    s.term.paste(text)
    s.term.focus()
}

/** Native text selection over the terminal contents (handles, magnifier, share). */
function openSelectMode (): void {
    const s = active
    if (!s) {
        return
    }
    const buffer = s.term.buffer.active
    const lines: string[] = []
    const start = Math.max(0, buffer.length - 2000)
    for (let i = start; i < buffer.length; i++) {
        lines.push(buffer.getLine(i)?.translateToString(true) ?? '')
    }
    while (lines.length && !lines[lines.length - 1].trim()) {
        lines.pop()
    }
    const text = el('pre', 'select-text', lines.join('\n'))
    text.style.fontSize = `${fontSize}px`
    const close = (): void => panel.remove()
    const copyBtn = el('button', 'primary', 'Copy')
    copyBtn.addEventListener('click', () => {
        const selected = window.getSelection()?.toString() ?? ''
        void Clipboard.write({ string: selected || lines.join('\n') }).then(() => {
            toast(selected ? 'Copied selection' : 'Copied all')
            close()
        })
    })
    const doneBtn = el('button', 'secondary', 'Done')
    doneBtn.addEventListener('click', close)
    const panel = el('div', 'select-panel',
        el('div', 'select-head', el('span', '', 'Select text, then Copy'), doneBtn, copyBtn),
        text,
    )
    screen!.append(panel)
    text.scrollTop = text.scrollHeight
}

// ---------- font size ----------

function setFontSize (size: number): void {
    fontSize = Math.max(MIN_FONT, Math.min(MAX_FONT, Math.round(size)))
    localStorage.setItem(FONT_KEY, String(fontSize))
    for (const s of sessions) {
        s.term.options.fontSize = fontSize
    }
    refit()
}

function attachPinch (target: HTMLElement): void {
    let startDist = 0
    let startSize = fontSize
    const dist = (t: TouchList): number => Math.hypot(t[0].clientX - t[1].clientX, t[0].clientY - t[1].clientY)
    target.addEventListener('touchstart', e => {
        if (e.touches.length === 2) {
            startDist = dist(e.touches)
            startSize = fontSize
        }
    }, { passive: true })
    target.addEventListener('touchmove', e => {
        if (e.touches.length === 2 && startDist) {
            const next = Math.round(startSize * dist(e.touches) / startDist)
            if (next !== fontSize) {
                setFontSize(next)
            }
        }
    }, { passive: true })
    target.addEventListener('touchend', () => { startDist = 0 }, { passive: true })
}

// ---------- layout ----------

let fitQueued = false
function refit (): void {
    if (fitQueued) {
        return
    }
    fitQueued = true
    requestAnimationFrame(() => {
        fitQueued = false
        const s = active
        if (!s || !screen || screen.hidden) {
            return
        }
        try {
            s.fit.fit()
        } catch {
            return
        }
        if (s.term.cols !== s.cols || s.term.rows !== s.rows) {
            s.cols = s.term.cols
            s.rows = s.term.rows
            if (s.state === 'connected') {
                void Ssh.resize({ id: s.id, cols: s.cols, rows: s.rows })
            }
        }
    })
}

/** Keep the screen above the soft keyboard. */
function trackViewport (): void {
    const vv = window.visualViewport
    if (!vv) {
        return
    }
    const apply = (): void => {
        if (screen) {
            screen.style.height = `${vv.height}px`
            screen.style.transform = `translateY(${vv.offsetTop}px)`
        }
        refit()
    }
    vv.addEventListener('resize', apply)
    vv.addEventListener('scroll', apply)
    apply()
}

function keyButton (label: string|Node, key: string, cls = ''): HTMLButtonElement {
    const b = el('button', 'k ' + cls, label)
    b.type = 'button'
    // pointerdown + preventDefault keeps focus (and the keyboard) on the terminal
    b.addEventListener('pointerdown', e => {
        e.preventDefault()
        pressKey(key)
    })
    return b
}

function toolButton (child: Node|string, title: string, fn: () => void, cls = ''): HTMLButtonElement {
    const b = el('button', 'k tool ' + cls, child)
    b.type = 'button'
    b.title = title
    b.setAttribute('aria-label', title)
    b.addEventListener('pointerdown', e => {
        e.preventDefault()
        fn()
    })
    return b
}

function buildScreen (): void {
    tabsEl = el('div', 'term-tabs')
    panesEl = el('div', 'term-panes')

    const back = el('button', 'term-back', icon('chevronLeft', 20), 'Hosts')
    back.addEventListener('click', hideTerminal)
    const add = el('button', 'term-add', icon('plus', 18))
    add.setAttribute('aria-label', 'New session')
    add.addEventListener('click', hideTerminal)

    ctrlBtn = el('button', 'k mod', 'Ctrl')
    ctrlBtn.addEventListener('pointerdown', e => { e.preventDefault(); toggleModifier('ctrl') })
    altBtn = el('button', 'k mod', 'Alt')
    altBtn.addEventListener('pointerdown', e => { e.preventDefault(); toggleModifier('alt') })

    const keys = el('div', 'keys',
        keyButton('Esc', 'esc'), keyButton('Tab', 'tab'), ctrlBtn, altBtn,
        keyButton('←', 'left', 'arrow'), keyButton('↑', 'up', 'arrow'), keyButton('↓', 'down', 'arrow'), keyButton('→', 'right', 'arrow'),
        keyButton('|', '|'), keyButton('/', '/'), keyButton('-', '-'), keyButton('~', '~'),
        keyButton('Home', 'home'), keyButton('End', 'end'), keyButton('PgUp', 'pgup'), keyButton('PgDn', 'pgdn'),
        keyButton(':', ':'), keyButton('_', '_'), keyButton('*', '*'), keyButton('$', '$'), keyButton('&', '&'), keyButton('Del', 'del'),
    )
    const tools = el('div', 'tools',
        toolButton(icon('copy', 18), 'Copy', () => void copy()),
        toolButton(icon('paste', 18), 'Paste', () => void paste()),
        toolButton(icon('select', 18), 'Select text', openSelectMode),
        toolButton('A−', 'Smaller text', () => setFontSize(fontSize - 1), 'font'),
        toolButton('A+', 'Larger text', () => setFontSize(fontSize + 1), 'font'),
        toolButton(icon('keyboard', 18), 'Keyboard', toggleKeyboard),
    )

    screen = el('div', 'term-screen',
        el('div', 'term-top', back, tabsEl, add),
        panesEl,
        el('div', 'term-bar', tools, keys),
    )
    screen.hidden = true
    attachPinch(panesEl)
    document.body.append(screen)
    new ResizeObserver(refit).observe(panesEl)
    trackViewport()
}

function toggleKeyboard (): void {
    const ta = active?.pane.querySelector('textarea')
    if (!ta) {
        return
    }
    if (document.activeElement === ta) {
        ta.blur()
    } else {
        active!.term.focus()
    }
}

// ---------- sessions ----------

function setState (s: Session, state: State, message = ''): void {
    s.state = state
    s.tab.dataset.state = state
    s.status.replaceChildren()
    s.status.hidden = state === 'connected'
    if (state === 'connecting') {
        s.status.append(el('div', 'spinner'), el('div', 'status-text', message || `Connecting to ${address(s.host)}…`))
    } else if (state === 'closed') {
        const reconnect = el('button', 'primary', icon('refresh', 16), 'Reconnect')
        reconnect.addEventListener('click', () => void connect(s))
        const close = el('button', 'secondary', 'Close tab')
        close.addEventListener('click', () => closeSession(s))
        s.status.append(el('div', 'status-text', message || 'Disconnected'), el('div', 'status-buttons', close, reconnect))
    }
}

function activate (s: Session): void {
    active = s
    for (const x of sessions) {
        x.pane.hidden = x !== s
        x.tab.classList.toggle('active', x === s)
    }
    s.tab.scrollIntoView({ inline: 'nearest', block: 'nearest' })
    refit()
    if (s.state === 'connected') {
        s.term.focus()
    }
}

function closeSession (s: Session): void {
    if (s.state !== 'closed') {
        void Ssh.disconnect({ id: s.id })
    }
    s.state = 'closed'
    s.term.dispose()
    s.pane.remove()
    s.tab.remove()
    sessions.splice(sessions.indexOf(s), 1)
    if (active === s) {
        active = null
        if (sessions.length) {
            activate(sessions[sessions.length - 1])
        } else {
            hideTerminal()
        }
    }
}

/** Like desktop: a host without username asks for one; saved users are one tap away. */
async function askUsername (s: Session): Promise<boolean> {
    const result = await dialog({
        title: 'Username',
        message: `Username for ${s.host.host}`,
        fields: [{ name: 'user', label: 'Username', value: s.host.logins.length === 1 ? s.host.logins[0].user : '' }],
        choices: s.host.logins.map(l => l.user),
        ok: 'Continue',
    })
    const user = result?.values.user?.trim()
    if (!user) {
        return false
    }
    s.user = user
    return true
}

/** Saved password for this session's user, using desktop's lookup rules. */
function savedPassword (s: Session): string {
    if (s.host.user) {
        return s.host.password ?? ''
    }
    return s.host.logins.find(l => l.user === s.user)?.password ?? ''
}

async function askPassword (s: Session, failed: boolean): Promise<boolean> {
    const needUser = !s.host.user && !s.user
    const target = `${s.user ?? s.host.user ? (s.user ?? s.host.user) + '@' : ''}${s.host.host}`
    const result = await dialog({
        title: failed ? 'Authentication failed' : 'Password',
        message: failed ? `The server rejected the login for ${target}.` : `Log in to ${target}.`,
        fields: [
            ...(needUser ? [{ name: 'user', label: 'Username', value: s.user ?? '' }] : []),
            { name: 'password', label: 'Password', secret: true },
        ],
        checkbox: { name: 'save', label: 'Save to vault (synced, encrypted)', checked: true },
        ok: 'Connect',
    })
    if (!result || !result.values.password || (needUser && !result.values.user?.trim())) {
        return false
    }
    if (needUser) {
        s.user = result.values.user.trim()
    }
    s.password = result.values.password
    if (result.checked) {
        // Saved only after it works, so a typo is never synced
        pendingSave.set(s.id, s.password)
    }
    return true
}

const pendingSave = new Map<string, string>()

/** Connects, handling host-key trust, missing / wrong password and key passphrase. */
async function connect (s: Session): Promise<void> {
    await ensureListeners()
    const h = s.host
    if (!h.user && !s.user && !await askUsername(s)) {
        setState(s, 'closed', 'No username')
        return
    }
    if (!s.password && !savedPassword(s) && !h.keys.length) {
        if (!await askPassword(s, false)) {
            setState(s, 'closed', 'No password or key for this host')
            return
        }
    }
    for (let attempt = 0; attempt < 6; attempt++) {
        setState(s, 'connecting')
        refit()
        try {
            s.fit.fit()
        } catch { /* hidden */ }
        s.cols = s.term.cols
        s.rows = s.term.rows
        try {
            await Ssh.connect({
                id: s.id,
                host: h.host,
                port: h.port,
                user: s.user ?? h.user,
                password: s.password ?? savedPassword(s),
                privateKey: h.keys[0]?.data ?? '',
                passphrase: s.passphrase ?? '',
                knownHostKey: getKnownHostKey(h.host, h.port),
                cols: s.cols,
                rows: s.rows,
            })
            if (!sessions.includes(s)) {
                // tab was closed while connecting
                void Ssh.disconnect({ id: s.id })
                return
            }
            setState(s, 'connected')
            if (active === s) {
                s.term.focus()
            }
            void detectRemoteOs(s.id, h)
            const toSave = pendingSave.get(s.id)
            if (toSave) {
                pendingSave.delete(s.id)
                callbacks.onSavePassword(h, toSave, s.user ?? h.user).then(() => toast('Password saved')).catch(e => toast(`Not saved: ${e.message}`))
            }
            return
        } catch (e) {
            if (!sessions.includes(s)) {
                return
            }
            const err = parseSshError(e)
            if (err.code === 'HOSTKEY_UNKNOWN' || err.code === 'HOSTKEY_CHANGED') {
                const [line, fingerprint] = err.details
                const changed = err.code === 'HOSTKEY_CHANGED'
                const ok = await dialog({
                    title: changed ? 'Host key has CHANGED' : 'New host',
                    message: changed
                        ? `The key of ${h.host}:${h.port} is different from the one you trusted. This happens after a server reinstall — or when someone intercepts the connection. Only continue if you know why it changed.`
                        : `First connection to ${h.host}:${h.port}. Check that the fingerprint matches the server before trusting it.`,
                    code: `${line.split(' ')[0]}\n${fingerprint}`,
                    danger: changed,
                    ok: changed ? 'Trust new key' : 'Trust and connect',
                })
                if (!ok) {
                    setState(s, 'closed', changed ? 'Host key changed — not connected' : 'Host key not trusted')
                    return
                }
                setKnownHostKey(h.host, h.port, line)
                continue
            }
            if (err.code === 'PASSPHRASE_NEEDED') {
                const result = await dialog({
                    title: 'Key passphrase',
                    message: err.details[0] === 'wrong passphrase' ? 'Wrong passphrase. Try again.' : 'This private key is protected by a passphrase.',
                    fields: [{ name: 'passphrase', label: 'Passphrase', secret: true }],
                    ok: 'Unlock key',
                })
                if (!result) {
                    setState(s, 'closed', 'Key passphrase needed')
                    return
                }
                s.passphrase = result.values.passphrase
                continue
            }
            if (err.code === 'AUTH_FAILED') {
                pendingSave.delete(s.id)
                if (await askPassword(s, true)) {
                    continue
                }
                setState(s, 'closed', 'Authentication failed')
                return
            }
            setState(s, 'closed', err.code === 'BAD_KEY'
                ? `The saved SSH key could not be read (${err.details[0] ?? ''})`
                : `Could not connect: ${err.details[0] ?? 'unknown error'}`)
            return
        }
    }
    setState(s, 'closed', 'Could not connect')
}

/**
 * Like Termius: find the server's OS once connected, on a separate channel
 * (nothing is typed into the terminal). Best effort; app builds without the
 * native probe simply skip it.
 */
async function detectRemoteOs (id: string, h: Host): Promise<void> {
    try {
        const { output } = await Ssh.probe({ id, command: OS_DETECT_COMMAND, maxBytes: OS_DETECT_MAX_BYTES, timeoutMs: 10000 })
        const os = detectOs(output)
        if (os && (os.id !== h.os?.id || os.name !== h.os?.name)) {
            await callbacks.onDetectedOs(h, os)
        }
    } catch {
        // unsupported server, old app build, or the session ended
    }
}

export function initTerminal (cb: TerminalCallbacks): void {
    callbacks = cb
}

export function hasSessions (): number {
    return sessions.length
}

export function isTerminalVisible (): boolean {
    return !!screen && !screen.hidden
}

export function showTerminal (): void {
    if (!screen || !sessions.length) {
        return
    }
    screen.hidden = false
    if (!active) {
        activate(sessions[0])
    } else {
        activate(active)
    }
}

export function hideTerminal (): void {
    if (screen) {
        screen.hidden = true
        screen.querySelector('.select-panel')?.remove()
    }
    ;(document.activeElement as HTMLElement|null)?.blur()
    callbacks.onHide()
}

export async function openSession (host: Host): Promise<void> {
    if (!screen) {
        buildScreen()
    }
    await document.fonts.load(`${fontSize}px "JetBrains Mono"`).catch(() => null)

    const id = crypto.randomUUID()
    const pane = el('div', 'term-pane')
    const mount = el('div', 'term-mount')
    const status = el('div', 'term-status')
    pane.append(mount, status)
    panesEl.append(pane)

    const term = new Terminal({
        fontFamily: '"JetBrains Mono", ui-monospace, Menlo, monospace',
        fontSize,
        lineHeight: 1.15,
        theme: THEME,
        cursorBlink: true,
        cursorStyle: 'bar',
        scrollback: 5000,
        allowProposedApi: true,
        macOptionIsMeta: true,
        rightClickSelectsWord: true,
        smoothScrollDuration: 80,
    })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.loadAddon(new WebLinksAddon((_e, uri) => window.open(uri, '_blank')))
    const unicode = new Unicode11Addon()
    term.loadAddon(unicode)
    term.unicode.activeVersion = '11'
    term.open(mount)
    // The DOM renderer always paints correctly in mobile web views. WebGL is
    // opt-in ('tm.renderer' = 'webgl'): on some GPUs/emulators it stays blank.
    if (localStorage.getItem('tm.renderer') === 'webgl') {
        try {
            const webgl = new WebglAddon()
            webgl.onContextLoss(() => webgl.dispose())
            term.loadAddon(webgl)
        } catch {
            // DOM renderer stays in use
        }
    }

    const dot = el('span', 'dot')
    const label = el('span', 'tab-name', host.name)
    const x = el('span', 'tab-close', icon('x', 14))
    const tab = el('button', 'term-tab', dot, label, x)
    tabsEl.append(tab)

    const s: Session = { id, host, term, fit, pane, tab, status, state: 'connecting', cols: 80, rows: 24 }
    tab.addEventListener('click', e => {
        if ((e.target as HTMLElement).closest('.tab-close')) {
            closeSession(s)
        } else {
            activate(s)
        }
    })
    term.onData(data => send(s, applyModifiers(data)))
    term.onBinary(data => {
        if (s.state === 'connected') {
            const bytes = Uint8Array.from(data, c => c.charCodeAt(0) & 0xff)
            void Ssh.write({ id: s.id, data: bytesToBase64(bytes) })
        }
    })
    term.onBell(() => navigator.vibrate?.(30))
    mount.addEventListener('click', () => {
        if (s.state === 'connected') {
            term.focus()
        }
    })

    sessions.push(s)
    if (import.meta.env.DEV) {
        ;(window as any).__tmSessions = sessions
    }
    screen!.hidden = false
    activate(s)
    await connect(s)
}

/** Lock / logout: end every session and remove the terminals from memory. */
export function closeAllSessions (): void {
    for (const s of [...sessions]) {
        if (s.state !== 'closed') {
            void Ssh.disconnect({ id: s.id })
        }
        s.state = 'closed'
        s.term.dispose()
        s.pane.remove()
        s.tab.remove()
    }
    sessions.length = 0
    pendingSave.clear()
    active = null
    if (screen) {
        screen.hidden = true
        screen.querySelector('.select-panel')?.remove()
    }
}
