import { scryptAsync } from '@noble/hashes/scrypt'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex } from '@noble/hashes/utils'
import { gzipSync, gunzipSync } from 'fflate'

/**
 * Browser/mobile port of tabby-cloud/src/crypto.ts.
 * Must stay byte-compatible with the desktop app:
 *
 *   plaintext JSON -> gzip -> AES-256-GCM(key = scrypt(NFKC passphrase, salt))
 *   ciphertext field = encrypted bytes followed by the 16-byte GCM tag
 *   AAD = "tabby-cloud-vault:v1"
 */

export const CIPHER = 'aes-256-gcm'
export const KDF = 'scrypt'

export interface KdfParams { n: number, r: number, p: number }

export interface EncryptedVault {
    cipher: string
    kdf: string
    kdf_params: KdfParams
    salt: string
    nonce: string
    ciphertext: string
}

// Same bounds as desktop: a malicious server must not make us burn memory/CPU
const MAX_KDF_PARAMS: KdfParams = { n: 2 ** 20, r: 16, p: 4 }
const MIN_KDF_PARAMS: KdfParams = { n: 2 ** 14, r: 8, p: 1 }
const KEY_LENGTH = 32
const TAG_LENGTH = 16
const NONCE_LENGTH = 12
const AAD = new TextEncoder().encode('tabby-cloud-vault:v1')

export class WrongPassphraseError extends Error {
    constructor () {
        super('Wrong master passphrase')
    }
}

export function checkKdfParams (params: unknown): KdfParams {
    const raw = (params ?? {}) as Partial<KdfParams>
    const n = Number(raw.n)
    const r = Number(raw.r)
    const p = Number(raw.p)
    const isPowerOfTwo = Number.isInteger(n) && n > 1 && (n & (n - 1)) === 0
    if (!isPowerOfTwo || !Number.isInteger(r) || !Number.isInteger(p)
        || n < MIN_KDF_PARAMS.n || n > MAX_KDF_PARAMS.n
        || r < MIN_KDF_PARAMS.r || r > MAX_KDF_PARAMS.r
        || p < MIN_KDF_PARAMS.p || p > MAX_KDF_PARAMS.p) {
        throw new Error('The server sent unsupported key derivation parameters')
    }
    return { n, r, p }
}

export function fromBase64 (b64: string): Uint8Array<ArrayBuffer> {
    const bin = atob(b64)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) {
        out[i] = bin.charCodeAt(i)
    }
    return out
}

export function toBase64 (bytes: Uint8Array): string {
    let bin = ''
    for (let i = 0; i < bytes.length; i += 0x8000) {
        bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
    }
    return btoa(bin)
}

export function sha256Hex (text: string): string {
    return bytesToHex(sha256(new TextEncoder().encode(text)))
}

/** JSON with object keys sorted (same as desktop): used to build secret item keys. */
export function stableStringify (input: unknown): string {
    const value = input as any
    if (Array.isArray(value)) {
        return '[' + value.map(stableStringify).join(',') + ']'
    }
    if (value && typeof value === 'object') {
        return '{' + Object.keys(value).sort()
            .filter(k => value[k] !== undefined)
            .map(k => JSON.stringify(k) + ':' + stableStringify(value[k])).join(',') + '}'
    }
    return value === undefined ? 'null' : JSON.stringify(value)
}

/** The derived key plus the salt/params it came from, kept in memory while unlocked. */
export interface VaultKey {
    key: Uint8Array
    salt: string
    params: KdfParams
}

export async function encryptVault (payload: unknown, vaultKey: VaultKey): Promise<EncryptedVault> {
    const compressed = gzipSync(new TextEncoder().encode(JSON.stringify(payload)))
    const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LENGTH))
    const cryptoKey = await crypto.subtle.importKey('raw', new Uint8Array(vaultKey.key), 'AES-GCM', false, ['encrypt'])
    // WebCrypto appends the 16-byte tag, exactly like desktop's ciphertext field
    const body = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: AAD, tagLength: TAG_LENGTH * 8 },
        cryptoKey,
        new Uint8Array(compressed),
    )
    return {
        cipher: CIPHER,
        kdf: KDF,
        kdf_params: vaultKey.params,
        salt: vaultKey.salt,
        nonce: toBase64(nonce),
        ciphertext: toBase64(new Uint8Array(body)),
    }
}

export async function deriveKey (
    passphrase: string,
    salt: string,
    params: KdfParams,
    onProgress?: (fraction: number) => void,
): Promise<Uint8Array> {
    const { n, r, p } = checkKdfParams(params)
    return scryptAsync(new TextEncoder().encode(passphrase.normalize('NFKC')), fromBase64(salt), {
        N: n, r, p,
        dkLen: KEY_LENGTH,
        maxmem: 256 * n * r,
        onProgress,
    })
}

/** Throws WrongPassphraseError when the key does not open the vault. */
export async function decryptVault<T> (vault: EncryptedVault, key: Uint8Array): Promise<T> {
    if (vault.cipher !== CIPHER || vault.kdf !== KDF) {
        throw new Error(`Unsupported vault format (${vault.cipher}, ${vault.kdf})`)
    }
    const body = fromBase64(vault.ciphertext)
    if (body.length < TAG_LENGTH) {
        throw new Error('The vault is damaged')
    }
    const cryptoKey = await crypto.subtle.importKey('raw', new Uint8Array(key), 'AES-GCM', false, ['decrypt'])
    let compressed: ArrayBuffer
    try {
        compressed = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: fromBase64(vault.nonce), additionalData: AAD, tagLength: TAG_LENGTH * 8 },
            cryptoKey,
            body,
        )
    } catch {
        // GCM authentication failed: wrong key, or the data was tampered with
        throw new WrongPassphraseError()
    }
    return JSON.parse(new TextDecoder().decode(gunzipSync(new Uint8Array(compressed))))
}
