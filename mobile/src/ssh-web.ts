import { WebPlugin } from '@capacitor/core'
import type { ConnectOptions } from './ssh.ts'

/**
 * Development-only SSH for `npm run dev` in a desktop browser: forwards to
 * native/devbridge (same Go engine) over ws://127.0.0.1. Set the bridge URL in
 * localStorage 'tm.devBridge'. Never used in the mobile apps.
 */
export class SshWeb extends WebPlugin {
    private sockets = new Map<string, WebSocket>()
    private probes = new Map<string, ((output: string) => void)[]>()

    async connect (o: ConnectOptions): Promise<void> {
        const url = localStorage.getItem('tm.devBridge')
        if (!url) {
            throw new Error('CONNECT_FAILED\nSSH runs in the Android/iOS app. In a browser, start native/devbridge and set tm.devBridge.')
        }
        const ws = new WebSocket(url)
        this.sockets.set(o.id, ws)
        await new Promise<void>((resolve, reject) => {
            let settled = false
            ws.onopen = () => ws.send(JSON.stringify({ op: 'connect', ...o }))
            ws.onmessage = m => {
                const msg = JSON.parse(m.data)
                if (msg.op === 'connected') {
                    settled = true
                    resolve()
                } else if (msg.op === 'error') {
                    settled = true
                    this.sockets.delete(o.id)
                    reject(new Error(msg.message))
                } else if (msg.op === 'probe') {
                    this.probes.get(o.id)?.shift()?.(msg.output ?? '')
                } else if (msg.op === 'data') {
                    this.notifyListeners('data', { id: o.id, data: msg.data })
                } else if (msg.op === 'close') {
                    this.sockets.delete(o.id)
                    this.notifyListeners('close', { id: o.id, reason: msg.reason ?? '' })
                }
            }
            ws.onclose = () => {
                if (!settled) {
                    reject(new Error('CONNECT_FAILED\ndev bridge closed'))
                } else if (this.sockets.delete(o.id)) {
                    this.notifyListeners('close', { id: o.id, reason: 'connection lost' })
                }
            }
        })
    }

    async write ({ id, data }: { id: string, data: string }): Promise<void> {
        this.sockets.get(id)?.send(JSON.stringify({ op: 'write', data }))
    }

    async resize ({ id, cols, rows }: { id: string, cols: number, rows: number }): Promise<void> {
        this.sockets.get(id)?.send(JSON.stringify({ op: 'resize', cols, rows }))
    }

    async probe ({ id, command, maxBytes, timeoutMs }: { id: string, command: string, maxBytes: number, timeoutMs: number }): Promise<{ output: string }> {
        const ws = this.sockets.get(id)
        if (!ws) {
            throw new Error('not connected')
        }
        // The bridge answers probes in the order they were sent
        const output = await new Promise<string>(resolve => {
            const queue = this.probes.get(id) ?? []
            queue.push(resolve)
            this.probes.set(id, queue)
            ws.send(JSON.stringify({ op: 'probe', command, maxBytes, timeoutMs }))
            setTimeout(() => resolve(''), timeoutMs + 2000)
        })
        return { output }
    }

    async disconnect ({ id }: { id: string }): Promise<void> {
        this.sockets.get(id)?.send(JSON.stringify({ op: 'disconnect' }))
    }
}
