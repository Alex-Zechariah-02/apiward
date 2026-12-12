// What a page keeps when another administrator changes the gateway behind it:
// a document started on an older version, a JSON edit not yet applied when the
// policy moves on, the blocked addresses after Refresh, a verdict after a block,
// a trial undone between two status reads, an unblock of a replaced entry, and
// what the trial notice, the Designer and a trial receipt say after a trial ends,
// the policy, answers and draft list the Access Checker shows meanwhile, and a
// version holding a number the browser cannot keep exactly.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import type { Policy } from '../src/shared/api'
import { activate, advanced, go } from './pages'
import { admin, adminCall, finish, open, ready } from './setup'

// dropPermit removes the first permission of a policy.
function dropPermit(document: Policy) {
  document.permits = document.permits.filter((permit) => permit !== document.permits[0])
}

// saveChange saves a changed policy (by default one permission fewer) through
// the Admin API, as another administrator would. It returns the saved change
// and the ETag of the version it is based on.
async function saveChange(change: (document: Policy) => void = dropPermit) {
  const policy = await adminCall('GET', '/admin/policy')
  const document = policy.body.document as Policy
  change(document)
  const saved = await adminCall('POST', '/admin/candidates', { policy: document }, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })
  expect(saved.status).toBe(201)
  return { candidate: (saved.body as { candidate: { id: number; checksum: string } }).candidate, etag: policy.etag }
}

// startTrial saves a change and puts it on trial through the Admin API. It
// returns the version on trial.
async function startTrial(change: (document: Policy) => void = dropPermit): Promise<number> {
  const { candidate, etag } = await saveChange(change)
  const body = { candidate: candidate.id, checksum: candidate.checksum, confirm_within_seconds: 600 }
  const started = await adminCall('POST', '/admin/provisional', body, { 'If-Match': etag, 'Idempotency-Key': crypto.randomUUID() })
  expect(started.status).toBeLessThan(300)
  const trial = await adminCall('GET', '/admin/provisional')
  return (trial.body as { activation: { revision: number } }).activation.revision
}

// endTrial keeps or undoes the trial through the Admin API.
async function endTrial(how: 'confirm' | 'rollback') {
  const trial = await adminCall('GET', '/admin/provisional')
  const revision = (trial.body as { activation: { revision: number } }).activation.revision
  const ended = await adminCall('POST', `/admin/provisional/${how}`, { revision }, { 'If-Match': trial.etag, 'Idempotency-Key': crypto.randomUUID() })
  expect(ended.status).toBeLessThan(300)
}

// keepChange puts a change on trial and keeps it, and returns the kept version.
async function keepChange(): Promise<number> {
  const revision = await startTrial()
  await endTrial('confirm')
  return revision
}

test.describe.serial('changes made elsewhere', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('a document started on an older version is saved only after it is based on the newer one', async () => {
    await go(admin, 'Changes')
    const main = admin.getByRole('main')
    await advanced(admin)
    // setup.ts saved its baseline through this form, so the editor is emptied first and nothing asks to replace it.
    const editor = main.getByLabel('Complete Policy Document (JSON)')
    await editor.fill('')
    await main.getByRole('button', { name: /^Start from Version \d+$/ }).click()
    await expect(editor).not.toHaveValue('')
    const kept = await keepChange()
    await expect(main.getByRole('button', { name: `Start from Version ${kept}`, exact: true })).toBeVisible()
    const save = main.getByRole('button', { name: 'Save Draft and Check', exact: true })
    const refused = admin.waitForResponse((r) => r.url().endsWith('/admin/candidates') && r.request().method() === 'POST')
    await save.click()
    expect((await refused).status()).toBe(412)
    await expect(main.getByText(`Version ${kept} is now active`, { exact: false })).toBeVisible()
    await main.getByRole('button', { name: `Keep My Document and Base It on Version ${kept}`, exact: true }).click()
    const accepted = admin.waitForResponse((r) => r.url().endsWith('/admin/candidates') && r.request().method() === 'POST')
    await save.click()
    expect((await accepted).status()).toBe(201)
  })

  test('a JSON edit not yet applied stays when another version is kept and the page refreshes', async () => {
    await go(admin, 'Policy')
    const main = admin.getByRole('main')
    await main.getByRole('tab', { name: 'JSON', exact: true }).click()
    const editor = main.getByLabel('Complete Policy Document (JSON)', { exact: true })
    await expect(editor).not.toHaveValue('')
    const edited = `${await editor.inputValue()}\n`
    await editor.fill(edited)
    const kept = await keepChange()
    const read = admin.waitForResponse((r) => /\/admin\/policy$/.test(r.url()) && r.request().method() === 'GET')
    await main.getByRole('button', { name: 'Refresh', exact: true }).click()
    await read
    // The draft keeps its base version, so the page says the active version moved on.
    await expect(main.getByText(new RegExp(`^The active policy changed to version ${kept} since`))).toBeVisible()
    await expect(editor).toHaveValue(edited)
  })

  test("the Addresses view's Refresh reads the blocked addresses again", async () => {
    await go(admin, 'Blocking')
    const main = admin.getByRole('main')
    await main.getByRole('button', { name: 'Addresses', exact: true }).click()
    await expect(main.getByRole('heading', { name: 'Blocked Addresses', exact: true })).toBeVisible()
    const range = '203.0.113.0/24'
    const path = `/admin/blocked-addresses/${encodeURIComponent(range)}`
    const blocked = await adminCall('PUT', path, { reason: 'blocked elsewhere' }, { 'Idempotency-Key': crypto.randomUUID() })
    expect(blocked.status).toBe(200)
    await main.getByRole('button', { name: 'Refresh', exact: true }).click()
    await expect(main.getByRole('region', { name: 'Blocked Address List' }).getByRole('cell', { name: range, exact: true })).toBeVisible()
    const removed = await adminCall('DELETE', path, undefined, { 'Idempotency-Key': crypto.randomUUID() })
    expect(removed.status).toBe(200)
  })

  test('an Allowed verdict is dropped when another administrator blocks the account', async () => {
    await go(admin, 'Access Checker')
    await admin.getByLabel('Role', { exact: true }).selectOption('OPERATIONS')
    await admin.getByLabel('Endpoint', { exact: true }).selectOption('reports.summary')
    await admin.getByLabel('Account (optional)', { exact: true }).fill('ops-elsewhere')
    await admin.getByRole('button', { name: 'Check Access' }).click()
    const allowed = admin.getByRole('region', { name: /^Allowed/ })
    await expect(allowed).toBeVisible()
    const path = '/admin/blocked-accounts/ops-elsewhere'
    const blocked = await adminCall('PUT', path, { reason: 'blocked elsewhere' }, { 'Idempotency-Key': crypto.randomUUID() })
    expect(blocked.status).toBe(200)
    // The block changes the gateway's status, so the verdict asked before it is dropped.
    await expect(allowed).toHaveCount(0)
    const removed = await adminCall('DELETE', path, undefined, { 'Idempotency-Key': crypto.randomUUID() })
    expect(removed.status).toBe(200)
  })

  test('Temporary Rules leaves the trial view after a trial started and undone between two status reads', async () => {
    await go(admin, 'Overview')
    let release = () => {}
    const held = new Promise<void>((done) => {
      release = done
    })
    await admin.route('**/admin/status', async (route) => {
      await held
      await route.continue().catch(() => undefined)
    })
    const policy = await adminCall('GET', '/admin/policy')
    const document = policy.body.document as Policy
    document.permits = document.permits.filter((permit) => permit !== document.permits[0])
    const saved = await adminCall('POST', '/admin/candidates', { policy: document }, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })
    const candidate = (saved.body as { candidate: { id: number; checksum: string } }).candidate
    const body = { candidate: candidate.id, checksum: candidate.checksum, confirm_within_seconds: 600 }
    const started = await adminCall('POST', '/admin/provisional', body, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })
    expect(started.status).toBeLessThan(300)
    await admin.getByRole('navigation', { name: 'Administration' }).getByRole('link', { name: /^Temporary Rules/ }).click()
    const main = admin.getByRole('main')
    await expect(main.getByText(/^On version \d+ \(on trial\)$/)).toBeVisible()
    const trial = await adminCall('GET', '/admin/provisional')
    const revision = (trial.body as { activation: { revision: number } }).activation.revision
    const undone = await adminCall('POST', '/admin/provisional/rollback', { revision }, { 'If-Match': trial.etag, 'Idempotency-Key': crypto.randomUUID() })
    expect(undone.status).toBeLessThan(300)
    release()
    await admin.unroute('**/admin/status')
    await expect(main.getByText(/^On version \d+ \(on trial\)$/)).toHaveCount(0, { timeout: 10_000 })
  })

  test('an unblock confirmed after another administrator replaced the entry is refused and the new entry stays', async () => {
    await go(admin, 'Blocking')
    const main = admin.getByRole('main')
    await main.getByRole('button', { name: 'Addresses', exact: true }).click()
    const range = '198.51.100.0/24'
    const path = `/admin/blocked-addresses/${encodeURIComponent(range)}`
    const first = await adminCall('PUT', path, { reason: 'first block' }, { 'Idempotency-Key': crypto.randomUUID() })
    expect(first.status).toBe(200)
    await main.getByRole('button', { name: 'Refresh', exact: true }).click()
    await main.getByRole('button', { name: `Unblock ${range}`, exact: true }).click()
    const dialog = admin.getByRole('dialog', { name: 'Unblock this address?' })
    await expect(dialog).toBeVisible()
    const replaced = await adminCall('PUT', path, { reason: 'replacement block' }, { 'Idempotency-Key': crypto.randomUUID() })
    expect(replaced.status).toBe(200)
    await dialog.getByRole('button', { name: 'Unblock', exact: true }).click()
    await expect(main.getByText('This is out of date', { exact: true })).toBeVisible()
    const list = await adminCall('GET', '/admin/blocked-addresses')
    const items = (list.body as { items: { range: string; reason: string }[] }).items
    expect(items.find((item) => item.range === range)?.reason).toBe('replacement block')
    const removed = await adminCall('DELETE', path, undefined, { 'Idempotency-Key': crypto.randomUUID() })
    expect(removed.status).toBe(200)
  })

  test('the trial notice leaves when another administrator undoes the trial, even while focused', async () => {
    await go(admin, 'Overview')
    const revision = await startTrial()
    const notices = admin.locator('.notices')
    const started = notices.getByText(new RegExp(`^Version ${revision} is on trial`))
    await expect(started).toBeVisible({ timeout: 10_000 })
    // Focus on a notice's button pauses its countdown, so only the undo can remove it.
    await notices.getByRole('button', { name: `Dismiss: Version ${revision} is on trial`, exact: false }).focus()
    await endTrial('rollback')
    await expect(notices.getByText(`The trial of version ${revision} ended`, { exact: false })).toBeVisible({ timeout: 10_000 })
    await expect(started).toHaveCount(0)
  })

  test('the Designer stops reporting a trial that another administrator undid', async () => {
    const revision = await startTrial()
    await go(admin, 'Policy')
    // The banner counts down ("… left"); the notice of the same trial does not.
    const banner = admin.getByRole('main').getByText(new RegExp(`^Version ${revision} is on trial until .* left\\)`))
    await expect(banner).toBeVisible()
    await endTrial('rollback')
    await expect(banner).toHaveCount(0, { timeout: 10_000 })
  })

  test('a trial receipt stops saying the trial is active once another administrator undoes it', async () => {
    const { candidate } = await saveChange()
    await go(admin, 'Changes')
    const main = admin.getByRole('main')
    await main.getByRole('button', { name: `Review change ${candidate.id}`, exact: true }).click()
    const revision = await activate(admin, 600)
    await endTrial('rollback')
    await expect(main.getByText(`Version ${revision} was put on trial. That trial has ended and the change was undone.`, { exact: true })).toBeVisible({ timeout: 10_000 })
    await expect(main.getByText(/is on trial and active/)).toHaveCount(0)
  })

  test('the Access Checker offers the roles of the version on trial, then of the kept version after an undo', async () => {
    const policy = await adminCall('GET', '/admin/policy')
    const last = (policy.body.document as Policy).roles.at(-1)
    if (!last) throw new Error('the policy defines no role')
    const role = last.id
    await startTrial((document) => {
      document.roles = document.roles.filter((item) => item.id !== role)
      document.permits = document.permits.filter((permit) => permit.role !== role)
    })
    await go(admin, 'Access Checker')
    const roles = admin.getByRole('main').getByLabel('Role', { exact: true })
    await expect(roles.locator('option')).not.toHaveCount(1)
    await expect(roles.locator('option', { hasText: role })).toHaveCount(0)
    await endTrial('rollback')
    await expect(roles.locator('option', { hasText: role })).toHaveCount(1, { timeout: 10_000 })
  })

  test('an Access Checker answer from a newer policy than the page shows is not shown', async () => {
    await go(admin, 'Access Checker')
    const main = admin.getByRole('main')
    await main.getByLabel('Role', { exact: true }).selectOption('OPERATIONS')
    await main.getByLabel('Endpoint', { exact: true }).selectOption('reports.summary')
    let release = () => {}
    const held = new Promise<void>((done) => {
      release = done
    })
    await admin.route('**/admin/status', async (route) => {
      await held
      await route.continue().catch(() => undefined)
    })
    await startTrial()
    await main.getByRole('button', { name: 'Check Access' }).click()
    await expect(main.getByText('The policy in force changed since this page read it.', { exact: false })).toBeVisible()
    await expect(main.getByRole('region', { name: /^(Allowed|Refused)/ })).toHaveCount(0)
    release()
    await admin.unroute('**/admin/status')
    await endTrial('rollback')
  })

  test("the Access Checker's draft list offers a draft change saved elsewhere", async () => {
    await go(admin, 'Access Checker')
    const { candidate } = await saveChange()
    const choice = admin.getByRole('main').getByLabel('Policy', { exact: true })
    await choice.focus()
    await expect(choice.locator('option', { hasText: `Draft change ${candidate.id}` })).toHaveCount(1)
  })

  test('a version holding a number the browser rounds is read-only in the Designer and cannot start a document', async () => {
    const policy = await adminCall('GET', '/admin/policy')
    const document = policy.body.document as Policy
    const operation = document.operations.find((item) => item.body !== undefined)
    if (!operation?.body) throw new Error('the policy has no endpoint with a request body')
    const schema = operation.body.schema as { properties?: Record<string, unknown> }
    operation.body.schema = { ...schema, properties: { ...schema.properties, probe: { type: 'number', minimum: 0, maximum: 0.4375 } } }
    // JSON.stringify cannot write the long bound, so it replaces a placeholder in the text.
    const text = JSON.stringify({ policy: document }).replace('"maximum":0.4375', '"maximum":0.99999999999999999')
    const headers = { 'Content-Type': 'application/json', 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() }
    const saved = await adminCall('POST', '/admin/candidates', text, headers)
    expect(saved.status).toBe(201)
    const candidate = (saved.body as { candidate: { id: number; checksum: string } }).candidate
    const body = { candidate: candidate.id, checksum: candidate.checksum, confirm_within_seconds: 600 }
    const started = await adminCall('POST', '/admin/provisional', body, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })
    expect(started.status).toBeLessThan(300)
    await endTrial('confirm')
    await go(admin, 'Policy')
    const main = admin.getByRole('main')
    await expect(main.getByText('holds the number 0.99999999999999999', { exact: false })).toBeVisible()
    await go(admin, 'Changes')
    await expect(main.getByRole('button', { name: /^Start from Version \d+$/ })).toBeDisabled()
  })
})
