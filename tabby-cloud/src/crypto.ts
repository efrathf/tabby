import * as crypto from 'crypto'
import * as zlib from 'zlib'
import { promisify } from 'util'

/**
 * End-to-end encryption for the cloud vault.
 *
 *   plaintext JSON -> gzip -> AES-256-GCM(key = scrypt(master passphrase, salt))
 *
 * The server only ever receives the cipher name, the KDF name and parameters,
 * the salt, the nonce and the ciphertext. None of them reveal the passphrase.
 */

export const CIPHER = 'aes-256-gcm'
export const KDF = 'scrypt'

export interface KdfParams { n: number, r: number, p: number }

/** ~0.3-0.5 s on a laptop; makes offline guessing of the passphrase expensive. */
export const DEFAULT_KDF_PARAMS: KdfParams = { n: 2 ** 17, r: 8, p: 1 }

// Bound what a (possibly malicious) server can make us compute or allocate.
const MAX_KDF_PARAMS: KdfParams = { n: 2 ** 20, r: 16, p: 4 }
const MIN_KDF_PARAMS: KdfParams = { n: 2 ** 14, r: 8, p: 1 }

const KEY_LENGTH = 32
const SALT_LENGTH = 16
const NONCE_LENGTH = 12
const TAG_LENGTH = 16
// Binds the ciphertext to this purpose and format version.
const AAD = Buffer.from('tabby-cloud-vault:v1')

const scrypt = promisify(crypto.scrypt) as (password: crypto.BinaryLike, salt: crypto.BinaryLike, keylen: number, options: crypto.ScryptOptions) => Promise<Buffer>
const gzip = promisify(zlib.gzip)
const gunzip = promisify(zlib.gunzip)

export interface EncryptedVault {
    cipher: string
    kdf: string
    kdf_params: KdfParams
    salt: string
    nonce: string
    ciphertext: string
}

/** A derived key together with the salt and parameters it was derived with. */
export interface VaultKey {
    key: Buffer
    salt: string
    params: KdfParams
}

export class WrongPassphraseError extends Error {
    constructor () {
        super('Wrong master passphrase')
    }
}

export function newSalt (): string {
    return crypto.randomBytes(SALT_LENGTH).toString('base64')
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

export async function deriveKey (passphrase: string, salt: string, params: KdfParams): Promise<VaultKey> {
    const checked = checkKdfParams(params)
    const key = await scrypt(Buffer.from(passphrase.normalize('NFKC'), 'utf-8'), Buffer.from(salt, 'base64'), KEY_LENGTH, {
        N: checked.n,
        r: checked.r,
        p: checked.p,
        // scrypt needs 128 * N * r bytes; leave headroom above that
        maxmem: 256 * checked.n * checked.r,
    })
    return { key, salt, params: checked }
}

export async function encryptVault (payload: unknown, vaultKey: VaultKey): Promise<EncryptedVault> {
    const compressed = await gzip(Buffer.from(JSON.stringify(payload), 'utf-8'))
    const nonce = crypto.randomBytes(NONCE_LENGTH)
    const cipher = crypto.createCipheriv(CIPHER, vaultKey.key, nonce, { authTagLength: TAG_LENGTH })
    cipher.setAAD(AAD)
    const body = Buffer.concat([cipher.update(compressed), cipher.final(), cipher.getAuthTag()])
    return {
        cipher: CIPHER,
        kdf: KDF,
        kdf_params: vaultKey.params,
        salt: vaultKey.salt,
        nonce: nonce.toString('base64'),
        ciphertext: body.toString('base64'),
    }
}

function openSealed (decipher: crypto.DecipherGCM, data: Buffer): Buffer {
    try {
        return Buffer.concat([decipher.update(data), decipher.final()])
    } catch {
        // GCM authentication failed: wrong key, or the data was tampered with
        throw new WrongPassphraseError()
    }
}

/** Throws WrongPassphraseError when the key does not open the vault. */
export async function decryptVault<T> (vault: EncryptedVault, vaultKey: VaultKey): Promise<T> {
    if (vault.cipher !== CIPHER || vault.kdf !== KDF) {
        throw new Error(`Unsupported vault format (${vault.cipher}, ${vault.kdf})`)
    }
    const body = Buffer.from(vault.ciphertext, 'base64')
    if (body.length < TAG_LENGTH) {
        throw new Error('The vault is damaged')
    }
    const decipher = crypto.createDecipheriv(CIPHER, vaultKey.key, Buffer.from(vault.nonce, 'base64'), { authTagLength: TAG_LENGTH })
    decipher.setAAD(AAD)
    decipher.setAuthTag(body.subarray(body.length - TAG_LENGTH))
    const compressed = openSealed(decipher, body.subarray(0, body.length - TAG_LENGTH))
    return JSON.parse((await gunzip(compressed)).toString('utf-8'))
}

export function sha256 (data: string): string {
    return crypto.createHash('sha256').update(data).digest('hex')
}

/** JSON with object keys sorted, so equal values always hash the same. */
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
