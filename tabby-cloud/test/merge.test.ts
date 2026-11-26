import assert from 'node:assert/strict'
import { test } from 'node:test'
import { hashItems, mergeItems } from '../src/merge'

const A1 = { name: 'A' }
const A2 = { name: 'A edited' }
const A3 = { name: 'A edited elsewhere' }
const B = { name: 'B' }

test('first sync is a union and the remote copy wins conflicts', () => {
    assert.deepEqual(mergeItems({}, { a: A2, b: B }, { a: A3, c: A1 }), { a: A3, b: B, c: A1 })
})

test('a change on one side only is kept', () => {
    const base = hashItems({ a: A1, b: B })
    assert.deepEqual(mergeItems(base, { a: A2, b: B }, { a: A1, b: B }), { a: A2, b: B })
    assert.deepEqual(mergeItems(base, { a: A1, b: B }, { a: A2, b: B }), { a: A2, b: B })
})

test('a delete on one side only is applied', () => {
    const base = hashItems({ a: A1, b: B })
    assert.deepEqual(mergeItems(base, { b: B }, { a: A1, b: B }), { b: B })
    assert.deepEqual(mergeItems(base, { a: A1, b: B }, { b: B }), { b: B })
})

test('an add on either side is kept', () => {
    const base = hashItems({ a: A1 })
    assert.deepEqual(mergeItems(base, { a: A1, b: B }, { a: A1 }), { a: A1, b: B })
    assert.deepEqual(mergeItems(base, { a: A1 }, { a: A1, b: B }), { a: A1, b: B })
})

test('conflicting edits: the remote copy wins', () => {
    const base = hashItems({ a: A1 })
    assert.deepEqual(mergeItems(base, { a: A2 }, { a: A3 }), { a: A3 })
})

test('an edit is never lost to a delete on the other side', () => {
    const base = hashItems({ a: A1 })
    assert.deepEqual(mergeItems(base, { a: A2 }, {}), { a: A2 })
    assert.deepEqual(mergeItems(base, {}, { a: A2 }), { a: A2 })
})

test('deleted on both sides stays deleted', () => {
    assert.deepEqual(mergeItems(hashItems({ a: A1, b: B }), { b: B }, { b: B }), { b: B })
})
