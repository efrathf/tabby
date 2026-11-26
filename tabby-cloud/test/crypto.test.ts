import assert from 'node:assert/strict'
import { test } from 'node:test'
import { decryptVault, deriveKey, encryptVault, newSalt, checkKdfParams, stableStringify, WrongPassphraseError, KdfParams } from '../src/crypto'

// Smallest parameters the client accepts, so the tests stay fast
const FAST: KdfParams = { n: 2 ** 14, r: 8, p: 1 }

test('a vault encrypted with a passphrase opens with the same passphrase', async () => {
    const key = await deriveKey('correct horse battery staple', newSalt(), FAST)
    const payload = { format: 1, items: { 'profile:a': { name: 'Server', options: { host: '10.0.0.1' } } } }
    const sealed = await encryptVault(payload, key)
    assert.equal(sealed.cipher, 'aes-256-gcm')
    assert.equal(sealed.kdf, 'scrypt')
    assert.ok(!sealed.ciphertext.includes('10.0.0.1'))
    const again = await deriveKey('correct horse battery staple', sealed.salt, sealed.kdf_params)
    assert.deepEqual(await decryptVault(sealed, again), payload)
})

test('the wrong passphrase is rejected', async () => {
    const sealed = await encryptVault({ secret: 1 }, await deriveKey('right passphrase', newSalt(), FAST))
    const wrong = await deriveKey('wrong passphrase', sealed.salt, sealed.kdf_params)
    await assert.rejects(decryptVault(sealed, wrong), WrongPassphraseError)
})

test('a tampered ciphertext is rejected', async () => {
    const key = await deriveKey('passphrase', newSalt(), FAST)
    const sealed = await encryptVault({ secret: 1 }, key)
    const body = Buffer.from(sealed.ciphertext, 'base64')
    body[0] ^= 1
    await assert.rejects(decryptVault({ ...sealed, ciphertext: body.toString('base64') }, key), WrongPassphraseError)
})

test('every save uses a fresh nonce', async () => {
    const key = await deriveKey('passphrase', newSalt(), FAST)
    const a = await encryptVault({ x: 1 }, key)
    const b = await encryptVault({ x: 1 }, key)
    assert.notEqual(a.nonce, b.nonce)
    assert.notEqual(a.ciphertext, b.ciphertext)
})

test('key derivation parameters from the server are bounded', () => {
    assert.deepEqual(checkKdfParams({ n: 131072, r: 8, p: 1 }), { n: 131072, r: 8, p: 1 })
    assert.throws(() => checkKdfParams({ n: 2 ** 30, r: 8, p: 1 }))
    assert.throws(() => checkKdfParams({ n: 1024, r: 8, p: 1 }))
    assert.throws(() => checkKdfParams({ n: 100000, r: 8, p: 1 }))
    assert.throws(() => checkKdfParams({ n: 131072, r: 64, p: 1 }))
    assert.throws(() => checkKdfParams(null))
})

test('stableStringify does not depend on key order', () => {
    assert.equal(stableStringify({ b: 1, a: { d: [1, 2], c: null } }), stableStringify({ a: { c: null, d: [1, 2] }, b: 1 }))
})
