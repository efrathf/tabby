import { test } from 'node:test'
import assert from 'node:assert/strict'
import { addHost, applyHostEdit, findGroupByName, groupsFromPayload, hostsFromPayload, type HostEdit } from '../src/hosts.ts'

const base: HostEdit = { name: 'web', host: 'web.invalid', port: 22, user: 'deploy', password: '', privateKey: '' }

test('a group created while adding a host is saved with it, like desktop groups', () => {
    const [items, id] = addHost({}, { ...base, groupId: 'g-new', newGroup: { id: 'g-new', name: 'Staging' } }, 'u1')
    assert.deepEqual(items['group:g-new'], { id: 'g-new', name: 'Staging' })
    assert.equal(items[`profile:${id}`].group, 'g-new')
    assert.deepEqual(groupsFromPayload({ format: 1, items }), [{ id: 'g-new', name: 'Staging' }])
    const [host] = hostsFromPayload({ format: 1, items })
    assert.equal(host.group, 'Staging')
    assert.equal(host.groupId, 'g-new')
})

test('editing a host into a new group; an existing group is never overwritten', () => {
    const items = {
        'group:g1': { id: 'g1', name: 'Production', color: '#f00' },
        'profile:a': { id: 'a', type: 'ssh', name: 'web', options: { host: 'web.invalid', user: 'deploy' } },
    }
    const moved = applyHostEdit(items, 'a', { ...base, groupId: 'g2', newGroup: { id: 'g2', name: 'Clients' } })
    assert.equal(moved['profile:a'].group, 'g2')
    assert.deepEqual(moved['group:g2'], { id: 'g2', name: 'Clients' })
    assert.equal(items['group:g2' as never], undefined, 'input untouched')

    const again = applyHostEdit(moved, 'a', { ...base, groupId: 'g1', newGroup: { id: 'g1', name: 'other' } })
    assert.deepEqual(again['group:g1'], { id: 'g1', name: 'Production', color: '#f00' })

    const ungrouped = applyHostEdit(moved, 'a', { ...base, groupId: '' })
    assert.equal(ungrouped['profile:a'].group, undefined)
    assert.ok(ungrouped['group:g2'], 'an emptied group stays (deleting groups is explicit)')
})

test('group names match case-insensitively, ignoring spaces around them', () => {
    const groups = [{ id: 'g1', name: 'Production' }, { id: 'g2', name: 'Clients ' }]
    assert.equal(findGroupByName(groups, ' production')?.id, 'g1')
    assert.equal(findGroupByName(groups, 'CLIENTS')?.id, 'g2')
    assert.equal(findGroupByName(groups, 'Staging'), undefined)
})
