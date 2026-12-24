// The typed confirmation's risk classes (riskOf): every class that removes
// access gets its word, and a change that keeps some access needs none. Also
// the changes they are read from.

import { expect, test } from '@playwright/test'
import { differences, riskOf, riskWord } from '../src/shared/diff'
import type { Policy } from '../src/shared/api'

const op = (id: string) => ({ id, api: 'orders', method: 'GET', target: `/${id}`, access: 'allow', auth: 'required' })
const base: Policy = {
  schema_version: 5,
  profile: 'default',
  upstreams: [{ id: 'orders-svc', url: 'http://127.0.0.1:9001' }],
  apis: [{ id: 'orders', upstream: 'orders-svc' }],
  operations: [op('list'), op('read')],
  roles: [{ id: 'reader' }, { id: 'writer' }],
  permits: [{ role: 'reader', operation: 'list' }, { role: 'reader', operation: 'read' }, { role: 'writer', operation: 'list' }],
}
const risk = (edited: Policy, denyAll = false) => riskOf(denyAll, base, differences(base, edited))

test('a policy that denies everything needs "deny all"', () => {
  expect(risk(base, true)).toEqual({ kind: 'deny_all' })
  expect(riskWord({ kind: 'deny_all' })).toBe('deny all')
})

test('a removed API needs its ID', () => {
  expect(risk({ ...base, apis: [], operations: [], permits: [] })).toEqual({ kind: 'api', id: 'orders' })
})

test('a role that loses its last permission needs its ID', () => {
  expect(risk({ ...base, permits: base.permits.filter((p) => p.role !== 'reader') })).toEqual({ kind: 'role', id: 'reader' })
  expect(risk({ ...base, roles: [{ id: 'reader' }], permits: base.permits.filter((p) => p.role !== 'writer') })).toEqual({ kind: 'role', id: 'writer' })
})

test('a change that keeps some access needs no word', () => {
  expect(risk({ ...base, permits: base.permits.filter((p) => p.operation !== 'read') })).toBeNull()
  expect(risk({ ...base, operations: [...base.operations, op('new')], permits: [...base.permits.filter((p) => p.role !== 'writer'), { role: 'writer', operation: 'new' }] })).toBeNull()
})

test('a new member named like one every object inherits is listed as added', () => {
  const edited: Policy = { ...base, operations: [Object.assign(op('list'), { constructor: { units: 3 } }), op('read')] }
  expect(differences(base, edited).map(({ details }) => details)).toEqual([['constructor added: {"units":3}']])
})
