// The Designer's save lifecycle, without a browser: each step moves only the save whose key it names, a step the
// state does not allow leaves the state as it is, and a withdrawn change stays listed so it is never learned again.

import { expect, test } from '@playwright/test'
import { advance, type Save } from '../src/policy/designer/save'
import type { MutationRequest, Policy } from '../src/shared/api'

function policy(role: string): Policy {
  return { schema_version: 1, profile: 'default', upstreams: [], apis: [], operations: [], roles: [{ id: role }], permits: [] }
}

function request(key: string): MutationRequest {
  return { method: 'POST', path: '/admin/candidates', rawBody: '{"policy":{}}', key }
}

const first = policy('FIRST')
const second = policy('SECOND')

test('an answer, a lost answer or a refusal for another save leaves the waiting save as it is', () => {
  const sending = advance({ state: 'idle', stored: [] }, { kind: 'send', key: 'k1' })
  expect(sending).toEqual({ state: 'sending', key: 'k1', stored: [] })
  expect(advance(sending, { kind: 'store', key: 'k0', document: second, id: 9 })).toBe(sending)
  expect(advance(sending, { kind: 'refuse', key: 'k0' })).toBe(sending)
  expect(advance(sending, { kind: 'lose', request: request('k0'), document: second })).toBe(sending)
  const unknown = advance(sending, { kind: 'lose', request: request('k1'), document: first, code: '503' })
  expect(unknown.state).toBe('unknown')
  expect(advance(unknown, { kind: 'store', key: 'k0', document: second, id: 9 })).toBe(unknown)
  expect(advance(unknown, { kind: 'store', key: 'k1', document: first, id: 7 })).toEqual({ state: 'idle', stored: [{ document: first, id: 7, withdrawn: false }] })
})

test('a second save cannot start while one waits or has an unknown outcome', () => {
  const sending: Save = { state: 'sending', key: 'k1', stored: [] }
  expect(advance(sending, { kind: 'send', key: 'k2' })).toBe(sending)
  const unknown: Save = { state: 'unknown', request: request('k1'), document: first, stored: [] }
  expect(advance(unknown, { kind: 'send', key: 'k2' })).toBe(unknown)
})

test('a watched save settles the draft by its key, and a save the draft sends replaces it', () => {
  const stored = [{ document: second, id: 3, withdrawn: false }]
  const watching = advance({ state: 'idle', stored }, { kind: 'watch', request: request('w1'), document: first })
  expect(watching).toEqual({ state: 'watching', request: request('w1'), document: first, stored })
  expect(advance(watching, { kind: 'watch', request: request('w1'), document: second })).toBe(watching)
  expect(advance(watching, { kind: 'store', key: 'k0', document: second, id: 9 })).toBe(watching)
  expect(advance(watching, { kind: 'store', key: 'w1', document: first, id: 7 })).toEqual({ state: 'idle', stored: [...stored, { document: first, id: 7, withdrawn: false }] })
  expect(advance(watching, { kind: 'refuse', key: 'w1' })).toEqual({ state: 'idle', stored })
  expect(advance(watching, { kind: 'send', key: 'k2' })).toEqual({ state: 'sending', key: 'k2', stored })
})

test('a draft whose own save waits watches no other save', () => {
  const sending: Save = { state: 'sending', key: 'k1', stored: [] }
  expect(advance(sending, { kind: 'watch', request: request('w1'), document: first })).toBe(sending)
  const unknown: Save = { state: 'unknown', request: request('k1'), document: first, stored: [] }
  expect(advance(unknown, { kind: 'watch', request: request('w1'), document: first })).toBe(unknown)
})

test('a refusal keeps the change stored before, and only its own withdrawal ends it', () => {
  const idle: Save = { state: 'idle', stored: [{ document: first, id: 7, withdrawn: false }] }
  const refused = advance(advance(idle, { kind: 'send', key: 'k2' }), { kind: 'refuse', key: 'k2' })
  expect(refused).toEqual({ state: 'idle', stored: [{ document: first, id: 7, withdrawn: false }] })
  expect(advance(refused, { kind: 'withdraw', id: 8 })).toBe(refused)
  expect(advance(refused, { kind: 'withdraw', id: 7 })).toEqual({ state: 'idle', stored: [{ document: first, id: 7, withdrawn: true }] })
})

test('a later save of another document keeps each change stored, and one stored again replaces its entry', () => {
  const idle: Save = { state: 'idle', stored: [{ document: first, id: 7, withdrawn: false }] }
  const both = advance(advance(idle, { kind: 'send', key: 'k2' }), { kind: 'store', key: 'k2', document: second, id: 8 })
  expect(both).toEqual({ state: 'idle', stored: [{ document: first, id: 7, withdrawn: false }, { document: second, id: 8, withdrawn: false }] })
  const again = advance(advance(both, { kind: 'send', key: 'k3' }), { kind: 'store', key: 'k3', document: first, id: 7 })
  expect(again).toEqual({ state: 'idle', stored: [{ document: second, id: 8, withdrawn: false }, { document: first, id: 7, withdrawn: false }] })
  expect(advance(again, { kind: 'withdraw', id: 8 })).toEqual({
    state: 'idle',
    stored: [
      { document: second, id: 8, withdrawn: true },
      { document: first, id: 7, withdrawn: false },
    ],
  })
})

test('a learned change is listed once, also while a save waits, and one read as withdrawn is never learned again', () => {
  const learned = advance({ state: 'idle', stored: [] }, { kind: 'learn', document: first, id: 7 })
  expect(learned).toEqual({ state: 'idle', stored: [{ document: first, id: 7, withdrawn: false }] })
  expect(advance(learned, { kind: 'learn', document: first, id: 7 })).toBe(learned)
  const withdrawn = advance(learned, { kind: 'withdraw', id: 7 })
  expect(withdrawn).toEqual({ state: 'idle', stored: [{ document: first, id: 7, withdrawn: true }] })
  expect(advance(withdrawn, { kind: 'learn', document: first, id: 7 })).toBe(withdrawn)
  expect(advance(withdrawn, { kind: 'withdraw', id: 7 })).toBe(withdrawn)
  const sending: Save = { state: 'sending', key: 'k1', stored: [] }
  expect(advance(sending, { kind: 'learn', document: second, id: 8 })).toEqual({ state: 'sending', key: 'k1', stored: [{ document: second, id: 8, withdrawn: false }] })
})
