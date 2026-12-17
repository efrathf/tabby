import { test } from 'node:test'
import assert from 'node:assert/strict'
import { stableStringify } from '../src/crypto.ts'
import { addHost, applyHostEdit, deleteHost } from '../src/hosts.ts'
import {
    credentialItemKey, credentialsFromPayload, deleteCredential, emptyCredential, generatePassword,
    openableUrl, saveCredential, siteOf, validateCredential,
} from '../src/credentials.ts'

const baseItems = {
    'profile:a': { id: 'a', type: 'ssh', name: 'web', options: { host: 'web.invalid', user: 'deploy', privateKeys: [] } },
    'secret:ssh:password:x': { type: 'ssh:password', key: { user: 'deploy', host: 'web.invalid', port: 22 }, value: 'hostpw' },
}

function entry (over: Partial<ReturnType<typeof emptyCredential>> = {}): ReturnType<typeof emptyCredential> {
    return { ...emptyCredential(), name: 'Gmail', username: 'me', email: 'me@example.com', password: 'pässwörd ✓', ...over }
}

test('writes exactly the secret desktop writes (type, key, value field order)', () => {
    const [items, c] = saveCredential({}, entry({ url: 'https://mail.google.com', keyFile: 'QUJD', keyFileName: 'id_ed25519', passphrase: 'pp', notes: 'n' }), 'id-1', 1000)
    assert.equal(c.id, 'id-1')
    assert.deepEqual(Object.keys(items), ['secret:credential:{"id":"id-1"}'])
    const secret = items[credentialItemKey('id-1')]
    assert.deepEqual(secret.key, { id: 'id-1' })
    assert.equal(secret.type, 'credential')
    // Same order as toSecret() in tabby-core/src/services/credentials.service.ts
    assert.equal(secret.value, JSON.stringify({
        createdAt: 1000, updatedAt: 1000,
        name: 'Gmail', url: 'https://mail.google.com', username: 'me', email: 'me@example.com', password: 'pässwörd ✓',
        keyFileName: 'id_ed25519', keyFile: 'QUJD', passphrase: 'pp', notes: 'n',
    }))
})

test('round-trips, sorts by name and ignores other secrets', () => {
    let [items] = saveCredential(baseItems, entry({ name: 'Zeta' }), 'z', 1)
    ;[items] = saveCredential(items, entry({ name: 'Alpha' }), 'a1', 2)
    const list = credentialsFromPayload({ format: 1, items })
    assert.deepEqual(list.map(c => c.name), ['Alpha', 'Zeta'])
    assert.equal(list[0].password, 'pässwörd ✓')
})

test('editing keeps id and createdAt, renames in place', () => {
    const [items1, c] = saveCredential({}, entry(), 'id-1', 1000)
    const [items2, edited] = saveCredential(items1, { ...c, name: 'Gmail – work' }, 'unused', 2000)
    assert.equal(Object.keys(items2).length, 1)
    assert.equal(edited.id, 'id-1')
    assert.equal(edited.createdAt, 1000)
    assert.equal(edited.updatedAt, 2000)
    assert.equal(credentialsFromPayload({ format: 1, items: items2 })[0].name, 'Gmail – work')
})

test('delete removes only that entry; input is untouched', () => {
    let [items] = saveCredential(baseItems, entry(), 'one', 1)
    ;[items] = saveCredential(items, entry(), 'two', 1)
    const out = deleteCredential(items, 'one')
    assert.deepEqual(credentialsFromPayload({ format: 1, items: out }).map(c => c.id), ['two'])
    assert.ok(out['secret:ssh:password:x'])
    assert.equal(credentialsFromPayload({ format: 1, items }).length, 2)
})

test('host edits and deletes leave saved passwords alone', () => {
    const [items] = saveCredential(baseItems, entry({ keyFile: 'QUJD', keyFileName: 'k' }), 'c1', 1)
    const key = credentialItemKey('c1')
    const edited = applyHostEdit(items, 'a', { name: 'web', host: 'web.invalid', port: 22, user: 'deploy', password: '', privateKey: '' })
    assert.deepEqual(edited[key], items[key])
    assert.deepEqual(deleteHost(items, 'a')[key], items[key])
    const [added] = addHost(items, { name: 'n', host: 'n.invalid', port: 22, user: 'u', password: 'p', privateKey: '' }, 'uuid')
    assert.deepEqual(added[key], items[key])
})

test('sync merge: entries added on two devices have their own item keys; untouched ones are identical', () => {
    // The desktop three-way merge (tabby-cloud/src/merge.ts) works per item key
    // and compares stableStringify hashes, so this is what it relies on.
    const [base] = saveCredential({}, entry(), 'shared', 1)
    const [mobile] = saveCredential(base, entry({ name: 'From phone' }), 'm', 2)
    const [desktop] = saveCredential(base, entry({ name: 'From desktop' }), 'd', 3)
    const k = credentialItemKey('shared')
    assert.equal(stableStringify(mobile[k]), stableStringify(desktop[k]))
    assert.notEqual(credentialItemKey('m'), credentialItemKey('d'))
    const union = { ...desktop, ...mobile }
    assert.deepEqual(credentialsFromPayload({ format: 1, items: union }).map(c => c.name).sort(), ['From desktop', 'From phone', 'Gmail'])
})

test('broken or foreign entries are skipped, not fatal', () => {
    const items = {
        'secret:credential:{"id":"bad"}': { type: 'credential', key: { id: 'bad' }, value: '{not json' },
        'secret:credential:{}': { type: 'credential', key: {}, value: '{}' },
        'secret:credential:{"id":"ok"}': { type: 'credential', key: { id: 'ok' }, value: JSON.stringify({ name: 'OK', password: 1 }) },
    }
    const list = credentialsFromPayload({ format: 1, items })
    assert.equal(list.length, 1)
    assert.equal(list[0].password, '') // wrong type ignored
})

test('validation, password generator and URLs', () => {
    assert.equal(validateCredential(entry({ name: ' ' })), 'Enter a name')
    assert.match(validateCredential({ ...emptyCredential(), name: 'x' })!, /at least/)
    assert.equal(validateCredential(entry()), null)

    const pw = generatePassword()
    assert.equal(pw.length, 20)
    assert.doesNotMatch(pw, /[0O1lI]/)
    assert.notEqual(generatePassword(), pw)

    assert.equal(siteOf('https://mail.google.com/u/0'), 'mail.google.com')
    assert.equal(siteOf('db.internal:5432'), 'db.internal:5432')
    assert.equal(openableUrl('example.com'), 'https://example.com/')
    assert.equal(openableUrl('javascript:alert(1)'), null)
    assert.equal(openableUrl('ftp://x.invalid'), null)
    assert.equal(openableUrl(''), null)
})
