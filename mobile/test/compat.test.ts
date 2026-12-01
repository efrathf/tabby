import { test } from 'node:test'
import assert from 'node:assert/strict'
// The real desktop implementation: whatever it writes, mobile must read
import * as desktop from '../../tabby-cloud/src/crypto.ts'
import * as mobile from '../src/crypto.ts'
import { addHost, applyHostEdit, deleteHost, findSavedPassword, groupsFromPayload, hostsFromPayload, keyProblem, validateEdit } from '../src/hosts.ts'
import { readFileSync } from 'node:fs'

const PARAMS = { n: 2 ** 14, r: 8, p: 1 }

const payload = {
    format: 1,
    items: {
        'group:g1': { id: 'g1', name: 'Production' },
        'profile:a': { id: 'a', type: 'ssh', name: 'web-1', group: 'g1', options: { host: 'web1.invalid', user: 'deploy', port: 2222, privateKeys: ['vault://k1', 'file:///home/x/.ssh/id_rsa'] } },
        'profile:b': { id: 'b', type: 'ssh', name: 'db', options: { host: '127.0.0.1', user: 'root' } },
        'secret:ssh:password:x': { type: 'ssh:password', key: { user: 'root', host: '127.0.0.1', port: 22 }, value: 'pässwörd ✓' },
        'secret:file:k1': { type: 'file', key: { id: 'k1', description: 'Private key id_ed25519' }, value: Buffer.from('-----BEGIN OPENSSH PRIVATE KEY-----').toString('base64') },
    },
}

test('mobile derives the same key as desktop (NFKC, unicode)', async () => {
    const salt = desktop.newSalt()
    const d = await desktop.deriveKey('Ｍaster pässphrase', salt, PARAMS)
    const m = await mobile.deriveKey('Ｍaster pässphrase', salt, PARAMS)
    assert.deepEqual(Buffer.from(m), d.key)
})

test('mobile opens a vault written by desktop', async () => {
    const key = await desktop.deriveKey('correct horse battery', desktop.newSalt(), PARAMS)
    const vault = await desktop.encryptVault(payload, key)
    const mKey = await mobile.deriveKey('correct horse battery', vault.salt, vault.kdf_params)
    assert.deepEqual(await mobile.decryptVault(vault, mKey), payload)
})

test('wrong passphrase and tampering are rejected', async () => {
    const key = await desktop.deriveKey('correct horse battery', desktop.newSalt(), PARAMS)
    const vault = await desktop.encryptVault(payload, key)
    const wrong = await mobile.deriveKey('wrong horse battery', vault.salt, vault.kdf_params)
    await assert.rejects(mobile.decryptVault(vault, wrong), mobile.WrongPassphraseError)
    const right = await mobile.deriveKey('correct horse battery', vault.salt, vault.kdf_params)
    const bytes = Buffer.from(vault.ciphertext, 'base64')
    bytes[0] ^= 1
    await assert.rejects(mobile.decryptVault({ ...vault, ciphertext: bytes.toString('base64') }, right), mobile.WrongPassphraseError)
})

test('malicious KDF params are refused', async () => {
    await assert.rejects(mobile.deriveKey('x', desktop.newSalt(), { n: 2 ** 24, r: 8, p: 1 }))
    await assert.rejects(mobile.deriveKey('x', desktop.newSalt(), { n: 1000, r: 8, p: 1 }))
})

test('hosts are built with passwords, vault keys and missing keys', () => {
    const hosts = hostsFromPayload(payload)
    const web = hosts.find(h => h.id === 'a')!
    const db = hosts.find(h => h.id === 'b')!
    assert.equal(web.group, 'Production')
    assert.equal(web.port, 2222)
    assert.equal(web.password, null)
    assert.equal(web.keys.length, 1)
    assert.equal(web.keys[0].data, '-----BEGIN OPENSSH PRIVATE KEY-----')
    assert.equal(web.missingKeys, 1)
    assert.equal(db.port, 22)
    assert.equal(db.password, 'pässwörd ✓')
    assert.throws(() => hostsFromPayload({ format: 2, items: {} }))
})

// Desktop VaultService.keyMatches + PasswordStorageService lookup, verbatim logic
function desktopFindPassword (items: Record<string, any>, profile: any): string|null {
    // desktop reads options through a config proxy that defaults port to 22
    const key = { user: profile.options.user, host: profile.options.host, port: profile.options.port ?? 22 }
    const secret = Object.values(items).find((s: any) => s?.type === 'ssh:password' && Object.keys(key).every(k => s.key[k] === (key as any)[k]))
    return (secret as any)?.value ?? null
}

const baseEdit = { name: 'db', host: '127.0.0.1', port: 22, user: 'root', password: 'pässwörd ✓', privateKey: '' }

test('desktop opens a vault written by mobile', async () => {
    const dKey = await desktop.deriveKey('correct horse battery', desktop.newSalt(), PARAMS)
    const mKey = { key: await mobile.deriveKey('correct horse battery', dKey.salt, PARAMS), salt: dKey.salt, params: PARAMS }
    const vault = await mobile.encryptVault(payload, mKey)
    assert.deepEqual(await desktop.decryptVault(vault, dKey), payload)
})

test('stableStringify matches desktop', () => {
    const v = { z: 1, a: { y: [1, { b: 2, a: undefined }], x: 'é' }, u: undefined }
    assert.equal(mobile.stableStringify(v), desktop.stableStringify(v))
})

test('edit: change password, desktop finds it', () => {
    const items = applyHostEdit(payload.items, 'b', { ...baseEdit, password: 'new-pw' })
    assert.equal(desktopFindPassword(items, items['profile:b']), 'new-pw')
    assert.equal(Object.values(items).filter((s: any) => s.type === 'ssh:password').length, 1)
    assert.equal(payload.items['profile:b'].options.port, undefined, 'input not mutated')
})

test('edit: move host/port/user moves the password; desktop finds it', () => {
    const items = applyHostEdit(payload.items, 'b', { ...baseEdit, host: 'new.invalid', port: 2200, user: 'admin', password: 'pässwörd ✓' })
    const p = items['profile:b']
    assert.deepEqual([p.options.host, p.options.port, p.options.user], ['new.invalid', 2200, 'admin'])
    assert.equal(desktopFindPassword(items, p), 'pässwörd ✓')
    assert.equal(Object.values(items).filter((s: any) => s.type === 'ssh:password').length, 1, 'old password removed')
})

test('edit: clearing the password removes it', () => {
    const items = applyHostEdit(payload.items, 'b', { ...baseEdit, password: '' })
    assert.equal(desktopFindPassword(items, items['profile:b']), null)
})

test('edit: password shared with another host on the same connection is kept when moving', () => {
    const shared = { ...payload.items, 'profile:d': { id: 'd', type: 'ssh', name: 'db copy', options: { host: '127.0.0.1', user: 'root', port: 22 } } }
    const items = applyHostEdit(shared, 'b', { ...baseEdit, host: 'other.invalid' })
    assert.equal(desktopFindPassword(items, items['profile:d']), 'pässwörd ✓')
    assert.equal(desktopFindPassword(items, items['profile:b']), 'pässwörd ✓')
})

test('edit: new key is stored as a vault file desktop can resolve; old one dropped', () => {
    const pem = '-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----'
    const items = applyHostEdit(payload.items, 'a', { name: 'web-1', host: 'web1.invalid', port: 2222, user: 'deploy', password: '', privateKey: pem })
    const refs = items['profile:a'].options.privateKeys
    assert.equal(refs.length, 1)
    const id = refs[0].substring('vault://'.length)
    const file: any = Object.values(items).find((s: any) => s.type === 'file' && s.key.id === id)
    assert.equal(Buffer.from(file.value, 'base64').toString(), pem + '\n')
    assert.ok(!items['secret:file:k1'], 'unused old key removed')
    assert.equal(hostsFromPayload({ format: 1, items }).find(h => h.id === 'a')!.keys[0].data.trim(), pem)
})

test('edit: unchanged key keeps refs; removing the key keeps desktop-only paths', () => {
    const same = applyHostEdit(payload.items, 'a', { name: 'web-1', host: 'web1.invalid', port: 2222, user: 'deploy', password: '', privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----' })
    assert.deepEqual(same['profile:a'].options.privateKeys, payload.items['profile:a'].options.privateKeys)
    const removed = applyHostEdit(payload.items, 'a', { name: 'web-1', host: 'web1.invalid', port: 2222, user: 'deploy', password: '', privateKey: '' })
    assert.deepEqual(removed['profile:a'].options.privateKeys, ['file:///home/x/.ssh/id_rsa'])
})

test('edit: publicKey auth without a key falls back to Auto; deleted host errors', () => {
    const withAuth = { ...payload.items, 'profile:b': { ...payload.items['profile:b'], options: { ...payload.items['profile:b'].options, auth: 'publicKey' } } }
    assert.equal(applyHostEdit(withAuth, 'b', baseEdit)['profile:b'].options.auth, null)
    assert.throws(() => applyHostEdit(payload.items, 'nope', baseEdit), /deleted/)
})

test('edit validation', () => {
    assert.equal(validateEdit(baseEdit), null)
    assert.ok(validateEdit({ ...baseEdit, name: ' ' }))
    assert.ok(validateEdit({ ...baseEdit, host: 'a b' }))
    assert.ok(validateEdit({ ...baseEdit, port: 70000 }))
    assert.ok(validateEdit({ ...baseEdit, privateKey: 'ssh-ed25519 AAAA public key' }))
})

test('password kept inside the host (options.password) is shown', () => {
    const items = { 'profile:p': { id: 'p', type: 'ssh', name: 'imported', options: { host: 'h.invalid', user: 'u', password: 'inline-pw' } } }
    assert.equal(hostsFromPayload({ format: 1, items }).find(h => h.id === 'p')!.password, 'inline-pw')
})

test('password saved under the username typed at login (host has no user) is found', () => {
    const items = {
        'profile:p': { id: 'p', type: 'ssh', name: 'no user', options: { host: 'h.invalid', port: 22 } },
        'secret:x': { type: 'ssh:password', key: { user: 'typed', host: 'h.invalid', port: 22 }, value: 'typed-pw' },
    }
    const h = hostsFromPayload({ format: 1, items })[0]
    assert.equal(h.user, 'typed')
    assert.equal(h.password, 'typed-pw')
    // ambiguous (two users) -> not guessed
    const two = { ...items, 'secret:y': { type: 'ssh:password', key: { user: 'other', host: 'h.invalid', port: 22 }, value: 'x' } }
    assert.equal(hostsFromPayload({ format: 1, items: two })[0].password, null)
})

test('editing moves an inline password into the vault', () => {
    const items = { 'profile:p': { id: 'p', type: 'ssh', name: 'imported', options: { host: 'h.invalid', user: 'u', port: 22, password: 'inline-pw' } } }
    const out = applyHostEdit(items, 'p', { name: 'imported', host: 'h.invalid', port: 22, user: 'u', password: 'inline-pw', privateKey: '' })
    assert.equal(out['profile:p'].options.password, undefined)
    assert.equal(desktopFindPassword(out, out['profile:p']), 'inline-pw')
})

test('addHost: desktop id format, group, password and key desktop can find', () => {
    const pem = '-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----'
    const [items, id] = addHost(payload.items, { name: 'New Box!', host: 'new.invalid', port: 2201, user: 'admin', password: 'pw1', privateKey: pem, keyName: 'id_ed25519', groupId: 'g1' }, '11111111-2222-3333-4444-555555555555')
    assert.equal(id, 'ssh:custom:new-box:11111111-2222-3333-4444-555555555555')
    const p = items[`profile:${id}`]
    assert.equal(p.type, 'ssh')
    assert.equal(p.group, 'g1')
    assert.equal(desktopFindPassword(items, p), 'pw1')
    const h = hostsFromPayload({ format: 1, items }).find(x => x.id === id)!
    assert.equal(h.group, 'Production')
    assert.equal(h.keys[0].description, 'Private key id_ed25519')
    assert.deepEqual(groupsFromPayload(payload), [{ id: 'g1', name: 'Production' }])
})

test('edit can move a host between groups', () => {
    const out = applyHostEdit(payload.items, 'a', { name: 'web-1', host: 'web1.invalid', port: 2222, user: 'deploy', password: '', privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----', groupId: '' })
    assert.equal(out['profile:a'].group, undefined)
    const back = applyHostEdit(out, 'a', { name: 'web-1', host: 'web1.invalid', port: 2222, user: 'deploy', password: '', privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----', groupId: 'g1' })
    assert.equal(back['profile:a'].group, 'g1')
})

test('key files: OpenSSH, PEM and PuTTY accepted; public keys refused', () => {
    for (const f of ['v2-rsa-plain.ppk', 'v3-rsa-testkey.ppk']) {
        assert.equal(keyProblem(readFileSync(new URL(`../native/sshcore/testdata/${f}`, import.meta.url), 'utf8')), null, f)
    }
    assert.equal(keyProblem('-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----'), null)
    assert.match(keyProblem('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA user@box')!, /public key/)
    assert.match(keyProblem('---- BEGIN SSH2 PUBLIC KEY ----\nAAAA')!, /public key/)
    assert.ok(keyProblem('hello'))
    assert.equal(validateEdit({ ...baseEdit, privateKey: readFileSync(new URL('../native/sshcore/testdata/v2-ed25519-testkey.ppk', import.meta.url), 'utf8') }), null)
})

test('regression: adding a host on a shared connection with no password keeps the existing password', () => {
    const items = {
        'profile:a': { id: 'a', type: 'ssh', name: 'local box', options: { host: '127.0.0.1', user: 'tester', port: 2222 } },
        'secret:s': { type: 'ssh:password', key: { user: 'tester', host: '127.0.0.1', port: 2222 }, value: 'keep-me' },
    }
    const [out, id] = addHost(items, { name: 'ppk box', host: '127.0.0.1', port: 2222, user: 'tester', password: '', privateKey: '' }, 'u-1')
    assert.equal(desktopFindPassword(out, out['profile:a']), 'keep-me')
    // the new host on the same connection uses the shared password too, like on desktop
    assert.equal(hostsFromPayload({ format: 1, items: out }).find(h => h.id === id)!.password, 'keep-me')
    // editing the new host (still empty field) must not delete it either: another host shares it
    const out2 = applyHostEdit(out, id, { name: 'ppk box 2', host: '127.0.0.1', port: 2222, user: 'tester', password: '', privateKey: '' })
    assert.equal(desktopFindPassword(out2, out2['profile:a']), 'keep-me')
})

test('moving a host to a new connection without a password leaves the shared one alone', () => {
    const items = {
        'profile:a': { id: 'a', type: 'ssh', name: 'a', options: { host: 'x.invalid', user: 'u', port: 22 } },
        'profile:b': { id: 'b', type: 'ssh', name: 'b', options: { host: 'x.invalid', user: 'u', port: 22 } },
        'secret:s': { type: 'ssh:password', key: { user: 'u', host: 'x.invalid', port: 22 }, value: 'shared' },
    }
    const out = applyHostEdit(items, 'b', { name: 'b', host: 'y.invalid', port: 22, user: 'u', password: '', privateKey: '' })
    assert.equal(desktopFindPassword(out, out['profile:a']), 'shared')
    assert.equal(desktopFindPassword(out, out['profile:b']), null)
})

// Mirrors the real-world shape found on the user's desktop (fake data):
// a host changed from a hostname to its IP keeps its password under the old name,
// and a host without username sits on a server with passwords for several users.
const renamed = {
    'profile:ip': { id: 'ip', type: 'ssh', name: 'by ip', options: { host: '192.0.2.10', user: 'deploy' } },
    'profile:other': { id: 'other', type: 'ssh', name: 'other', options: { host: 'still-used.invalid', user: 'deploy' } },
    'profile:nouser': { id: 'nouser', type: 'ssh', name: 'no user', options: { host: '192.0.2.20' } },
    'secret:1': { type: 'ssh:password', key: { user: 'deploy', host: 'old-name.invalid', port: 22 }, value: 'old-name-pw' },
    'secret:2': { type: 'ssh:password', key: { user: 'deploy', host: 'still-used.invalid', port: 22 }, value: 'other-host-pw' },
    'secret:3': { type: 'ssh:password', key: { user: 'alice', host: '192.0.2.20', port: 22 }, value: 'alice-pw' },
    'secret:4': { type: 'ssh:password', key: { user: 'bob', host: '192.0.2.20', port: 22 }, value: 'bob-pw' },
}

test('suggestions: renamed host offers only the orphaned entry, never another live host', () => {
    const h = hostsFromPayload({ format: 1, items: renamed }).find(x => x.id === 'ip')!
    assert.equal(h.password, null, 'never auto-used')
    assert.deepEqual(h.suggestions.map(s => [s.host, s.reason]), [['old-name.invalid', 'other-server']])
})

test('suggestions: host without username offers each saved user', () => {
    const h = hostsFromPayload({ format: 1, items: renamed }).find(x => x.id === 'nouser')!
    assert.equal(h.password, null)
    assert.deepEqual(h.suggestions.map(s => s.user).sort(), ['alice', 'bob'])
    assert.ok(h.suggestions.every(s => s.reason === 'choose-user'))
})

test('linking a suggestion writes it where desktop looks', () => {
    const h = hostsFromPayload({ format: 1, items: renamed }).find(x => x.id === 'ip')!
    const out = applyHostEdit(renamed, 'ip', { name: h.name, host: h.host, port: h.port, user: h.user, password: h.suggestions[0].password, privateKey: '' })
    assert.equal(desktopFindPassword(out, out['profile:ip']), 'old-name-pw')
    assert.equal(desktopFindPassword(out, out['profile:other']), 'other-host-pw', 'other host untouched')
    const nu = applyHostEdit(renamed, 'nouser', { name: 'no user', host: '192.0.2.20', port: 22, user: 'bob', password: 'bob-pw', privateKey: '' })
    assert.equal(nu['profile:nouser'].options.user, 'bob')
    assert.equal(desktopFindPassword(nu, nu['profile:nouser']), 'bob-pw')
    assert.equal(hostsFromPayload({ format: 1, items: nu }).find(x => x.id === 'nouser')!.suggestions.length, 0)
})

test('regression: default password (empty server name) is used automatically, like desktop', () => {
    const items = {
        'profile:h': { id: 'h', type: 'ssh', name: 'h', options: { host: '192.0.2.30', user: 'someone@example.invalid' } },
        'secret:e': { type: 'ssh:password', key: { user: 'someone@example.invalid', host: '', port: 22 }, value: 'default-pw' },
    }
    const h = hostsFromPayload({ format: 1, items }).find(x => x.id === 'h')!
    assert.equal(h.password, 'default-pw')
    assert.equal(h.suggestions.length, 0)
})

test('desktop lookup order: exact user@host:port wins over the default', () => {
    const pw = [
        { type: 'ssh:password', key: { user: 'u', host: '', port: 22 }, value: 'default' },
        { type: 'ssh:password', key: { user: 'u', host: 'h.invalid', port: 22 }, value: 'exact' },
        { type: 'ssh:password', key: { user: 'u', host: '', port: 2222 }, value: 'default-2222' },
    ]
    assert.equal(findSavedPassword(pw, 'u', 'h.invalid', 22), 'exact')
    assert.equal(findSavedPassword(pw, 'u', 'other.invalid', 22), 'default')
    assert.equal(findSavedPassword(pw, 'u', 'other.invalid', 2222), 'default-2222')
    assert.equal(findSavedPassword(pw, 'nobody', 'h.invalid', 22), null)
})

test('host without username: saved users offered as logins with desktop lookup', () => {
    const items = {
        'profile:n': { id: 'n', type: 'ssh', name: 'n', options: { host: '192.0.2.40' } },
        'secret:a': { type: 'ssh:password', key: { user: 'alice', host: '192.0.2.40', port: 22 }, value: 'alice-pw' },
        'secret:b': { type: 'ssh:password', key: { user: 'bob', host: '192.0.2.40', port: 22 }, value: 'bob-pw' },
        'secret:d': { type: 'ssh:password', key: { user: 'dflt', host: '', port: 22 }, value: 'dflt-pw' },
        'secret:x': { type: 'ssh:password', key: { user: 'carol', host: 'elsewhere.invalid', port: 22 }, value: 'nope' },
    }
    const h = hostsFromPayload({ format: 1, items })[0]
    assert.equal(h.user, '')
    assert.equal(h.password, null)
    assert.deepEqual(h.logins.map(l => [l.user, l.password]).sort(), [['alice', 'alice-pw'], ['bob', 'bob-pw'], ['dflt', 'dflt-pw']])
})

test('deleteHost removes its own password and key, keeps shared ones and defaults', () => {
    const items = {
        'profile:a': { id: 'a', type: 'ssh', name: 'a', options: { host: 'a.invalid', user: 'u', port: 22, privateKeys: ['vault://ka'] } },
        'profile:b': { id: 'b', type: 'ssh', name: 'b', options: { host: 'b.invalid', user: 'u', port: 22, privateKeys: ['vault://shared'] } },
        'profile:c': { id: 'c', type: 'ssh', name: 'c', options: { host: 'b.invalid', user: 'u', port: 22, privateKeys: ['vault://shared'] } },
        'secret:pa': { type: 'ssh:password', key: { user: 'u', host: 'a.invalid', port: 22 }, value: 'a' },
        'secret:pb': { type: 'ssh:password', key: { user: 'u', host: 'b.invalid', port: 22 }, value: 'b' },
        'secret:def': { type: 'ssh:password', key: { user: 'u', host: '', port: 22 }, value: 'default' },
        'secret:ka': { type: 'file', key: { id: 'ka', description: 'a key' }, value: 'eA==' },
        'secret:shared': { type: 'file', key: { id: 'shared', description: 'shared' }, value: 'eA==' },
    }
    const out = deleteHost(items, 'a')
    assert.ok(!out['profile:a'] && !out['secret:pa'] && !out['secret:ka'], 'own password and key removed')
    assert.ok(out['secret:def'], 'default password kept')
    const out2 = deleteHost(out, 'b')
    assert.ok(out2['secret:pb'] && out2['secret:shared'], 'still used by host c')
    const out3 = deleteHost(out2, 'c')
    assert.ok(!out3['secret:pb'] && !out3['secret:shared'] && out3['secret:def'])
    assert.ok(items['profile:a'], 'input not mutated')
})
