// Steps another administrator takes through the Admin API while a page is
// open: save a changed policy, one holding a number the browser rounds, put
// it on trial, keep or undo the trial.

import { expect } from '@playwright/test'
import type { Policy } from '../src/shared/api'
import { adminCall } from './setup'

// dropPermit removes the first permission of a policy.
export function dropPermit(document: Policy) {
  document.permits = document.permits.filter((permit) => permit !== document.permits[0])
}

// saveChange saves a changed policy (by default one permission fewer) through
// the Admin API, as another administrator would. It returns the saved change
// and the ETag of the version it is based on.
export async function saveChange(change: (document: Policy) => void = dropPermit) {
  const policy = await adminCall('GET', '/admin/policy')
  const document = policy.body.document as Policy
  change(document)
  const saved = await adminCall('POST', '/admin/candidates', { policy: document }, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })
  expect(saved.status).toBe(201)
  return { candidate: (saved.body as { candidate: { id: number; checksum: string } }).candidate, etag: policy.etag }
}

// inexactPolicy is the text of the active policy with one more body field
// whose bound the browser rounds, and the ETag of the active version.
export async function inexactPolicy() {
  const policy = await adminCall('GET', '/admin/policy')
  const document = policy.body.document as Policy
  const operation = document.operations.find((item) => item.body !== undefined)
  if (!operation?.body) throw new Error('the policy has no endpoint with a request body')
  const schema = operation.body.schema as { properties?: Record<string, unknown> }
  operation.body.schema = { ...schema, properties: { ...schema.properties, probe: { type: 'number', minimum: 0, maximum: 0.4375 } } }
  // JSON.stringify cannot write the long bound, so it replaces a placeholder in the text.
  const text = JSON.stringify(document).replace('"maximum":0.4375', '"maximum":0.99999999999999999')
  return { text, etag: policy.etag }
}

// saveInexact saves inexactPolicy through the Admin API. It returns the saved
// change and the ETag of the version it is based on.
export async function saveInexact() {
  const { text, etag } = await inexactPolicy()
  const headers = { 'Content-Type': 'application/json', 'If-Match': etag, 'Idempotency-Key': crypto.randomUUID() }
  const saved = await adminCall('POST', '/admin/candidates', `{"policy":${text}}`, headers)
  expect(saved.status).toBe(201)
  return { candidate: (saved.body as { candidate: { id: number; checksum: string } }).candidate, etag }
}

// startTrial saves a change and puts it on trial through the Admin API. It
// returns the version on trial.
export async function startTrial(change: (document: Policy) => void = dropPermit): Promise<number> {
  const { candidate, etag } = await saveChange(change)
  const body = { candidate: candidate.id, checksum: candidate.checksum, confirm_within_seconds: 600 }
  const started = await adminCall('POST', '/admin/provisional', body, { 'If-Match': etag, 'Idempotency-Key': crypto.randomUUID() })
  expect(started.status).toBeLessThan(300)
  const trial = await adminCall('GET', '/admin/provisional')
  return (trial.body as { activation: { revision: number } }).activation.revision
}

// endTrial keeps or undoes the trial through the Admin API.
export async function endTrial(how: 'confirm' | 'rollback') {
  const trial = await adminCall('GET', '/admin/provisional')
  const revision = (trial.body as { activation: { revision: number } }).activation.revision
  const ended = await adminCall('POST', `/admin/provisional/${how}`, { revision }, { 'If-Match': trial.etag, 'Idempotency-Key': crypto.randomUUID() })
  expect(ended.status).toBeLessThan(300)
}

// keepChange puts a change on trial and keeps it, and returns the kept version.
export async function keepChange(): Promise<number> {
  const revision = await startTrial()
  await endTrial('confirm')
  return revision
}
