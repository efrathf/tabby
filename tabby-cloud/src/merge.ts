import { sha256, stableStringify } from './crypto'

/** Synced items by key: `profile:<id>`, `group:<id>`, `secret:<type>:<key>`. */
// eslint-disable-next-line @typescript-eslint/consistent-indexed-object-style -- generic type aliases are disallowed here
export interface Items { [key: string]: any }
/** The hash of every item as of the last successful sync. */
// eslint-disable-next-line @typescript-eslint/consistent-indexed-object-style -- generic type aliases are disallowed here
export interface Hashes { [key: string]: string }

export function hashItem (value: unknown): string {
    return sha256(stableStringify(value))
}

export function hashItems (items: Items): Hashes {
    const out: Hashes = {}
    for (const [k, v] of Object.entries(items)) {
        out[k] = hashItem(v)
    }
    return out
}

export function sameItems (a: Items, b: Items): boolean {
    const ha = hashItems(a)
    const hb = hashItems(b)
    const keys = new Set([...Object.keys(ha), ...Object.keys(hb)])
    for (const k of keys) {
        if (ha[k] !== hb[k]) {
            return false
        }
    }
    return true
}

function pickSide (base?: string, local?: string, remote?: string): 'local' | 'remote' {
    if (local === remote || remote === base) {
        return 'local'
    }
    if (local === base) {
        return 'remote'
    }
    return remote === undefined ? 'local' : 'remote'
}

/**
 * Three-way merge of the local and remote item sets against the state both
 * had at the last sync (`base`):
 *
 * - changed (or added, or deleted) on one side only: that side wins
 * - changed the same way on both sides: no conflict
 * - changed differently on both sides: the remote copy wins, except that a
 *   remote delete never discards a local edit (data is kept, not lost)
 *
 * With an empty base (first sync on a device) this is a union in which the
 * remote copy wins conflicts.
 */
export function mergeItems (base: Hashes, local: Items, remote: Items): Items {
    const out: Items = {}
    const keys = new Set([...Object.keys(local), ...Object.keys(remote)])
    for (const k of keys) {
        const b = base[k]
        const l = k in local ? hashItem(local[k]) : undefined
        const r = k in remote ? hashItem(remote[k]) : undefined

        const source = pickSide(b, l, r) === 'local' ? local : remote
        if (k in source) {
            out[k] = source[k]
        }
    }
    return out
}
