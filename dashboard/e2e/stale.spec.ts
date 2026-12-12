// What a page shows after another administrator acts while it is open: the
// Access Checker after its draft is withdrawn, the Addresses view after a
// block made from Accounts, a trial receipt after a newer version is kept or
// after an undo before any status read, the Designer's active version, a
// Versions handoff and a replacement confirmed after a version was kept, the
// Versions page on a version holding a number the browser cannot keep
// exactly, and the Access Checker with more drafts than one page (last: the
// many drafts it saves would push others off the Changes list's first page).
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test, type Page } from '@playwright/test'
import type { Policy } from '../src/shared/api'
import { activate, advanced, go } from './pages'
import { admin, adminCall, finish, open, ready } from './setup'
import { endTrial, keepChange, saveChange } from './elsewhere'

// holdStatus holds every status read of page until the returned release runs.
async function holdStatus(page: Page): Promise<() => Promise<void>> {
  let release = () => {}
  const held = new Promise<void>((done) => {
    release = done
  })
  await page.route('**/admin/status', async (route) => {
    await held
    await route.continue().catch(() => undefined)
  })
  return async () => {
    release()
    await page.unroute('**/admin/status')
  }
}

// reviewChange saves a change elsewhere and opens it for review on Changes.
async function reviewChange() {
  const { candidate } = await saveChange()
  // Opening Changes from another page reads its draft list again.
  await go(admin, 'Overview')
  await go(admin, 'Changes')
  await admin.getByRole('main').getByRole('button', { name: `Review change ${candidate.id}`, exact: true }).click()
}

test.describe.serial('pages after changes made elsewhere', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('the Access Checker checks the policy in force once its draft is withdrawn elsewhere', async () => {
    const { candidate } = await saveChange()
    await go(admin, 'Access Checker')
    const main = admin.getByRole('main')
    const choice = main.getByLabel('Policy', { exact: true })
    await choice.focus()
    await choice.selectOption(String(candidate.id))
    const withdrawn = await adminCall('DELETE', `/admin/candidates/${candidate.id}`, undefined, { 'Idempotency-Key': crypto.randomUUID() })
    expect(withdrawn.status).toBeLessThan(300)
    const role = main.getByLabel('Role', { exact: true })
    await role.focus()
    // Entering the Policy field reads the draft list again.
    await choice.focus()
    await expect(main.getByText(`Draft change ${candidate.id} is no longer open`, { exact: false })).toBeVisible()
    await role.selectOption('OPERATIONS')
    await main.getByLabel('Endpoint', { exact: true }).selectOption('reports.summary')
    await main.getByRole('button', { name: 'Check Access' }).click()
    await expect(main.getByText('Checked against the policy in force', { exact: false })).toBeVisible()
  })

  test('the Addresses view shows a block made elsewhere while Accounts was open', async () => {
    const read = admin.waitForResponse((r) => r.url().endsWith('/admin/blocked-addresses') && r.request().method() === 'GET')
    await go(admin, 'Blocking')
    await read
    const range = '192.0.2.0/24'
    const path = `/admin/blocked-addresses/${encodeURIComponent(range)}`
    const blocked = await adminCall('PUT', path, { reason: 'blocked elsewhere' }, { 'Idempotency-Key': crypto.randomUUID() })
    expect(blocked.status).toBe(200)
    const main = admin.getByRole('main')
    await main.getByRole('button', { name: 'Addresses', exact: true }).click()
    await expect(main.getByRole('region', { name: 'Blocked Address List' }).getByRole('cell', { name: range, exact: true })).toBeVisible()
    const removed = await adminCall('DELETE', path, undefined, { 'Idempotency-Key': crypto.randomUUID() })
    expect(removed.status).toBe(200)
  })

  test('a trial receipt does not call a kept trial undone after a newer version is kept', async () => {
    await reviewChange()
    const main = admin.getByRole('main')
    const revision = await activate(admin, 600)
    await endTrial('confirm')
    await expect(main.getByText(`Version ${revision} was put on trial and kept`, { exact: false })).toBeVisible({ timeout: 10_000 })
    const newer = await keepChange()
    await expect(main.getByText(`That trial has ended, and version ${newer} has been made active since.`, { exact: false })).toBeVisible({ timeout: 10_000 })
    await expect(main.getByText(/the change was undone/)).toHaveCount(0)
  })

  test('a trial receipt reports a trial undone before the page read the status again', async () => {
    await reviewChange()
    const release = await holdStatus(admin)
    const revision = await activate(admin, 600)
    await endTrial('rollback')
    await release()
    const undone = `Version ${revision} was put on trial. That trial has ended and the change was undone.`
    await expect(admin.getByRole('main').getByText(undone, { exact: true })).toBeVisible({ timeout: 10_000 })
  })

  test('the Designer offers the version kept elsewhere as the active one', async () => {
    await go(admin, 'Policy')
    const active = admin.getByRole('combobox', { name: 'Viewing', exact: true }).locator('option[value="confirmed"]')
    await expect(active).toHaveText(/^Active · Version \d+$/)
    const kept = await keepChange()
    await expect(active).toHaveText(`Active · Version ${kept}`, { timeout: 10_000 })
  })

  test('a change started on Versions before another version was kept is refused when saved', async () => {
    await go(admin, 'Versions')
    const release = await holdStatus(admin)
    await keepChange()
    await admin.getByRole('main').getByRole('button', { name: 'Start a Change from This', exact: true }).click()
    const main = admin.getByRole('main')
    await expect(main.getByLabel('Complete Policy Document (JSON)')).not.toHaveValue('')
    const saved = admin.waitForResponse((r) => r.url().endsWith('/admin/candidates') && r.request().method() === 'POST')
    await main.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
    expect((await saved).status()).toBe(412)
    await release()
  })

  test('a replacement left open while another version is kept cannot be confirmed', async () => {
    await go(admin, 'Changes')
    const main = admin.getByRole('main')
    await advanced(admin)
    await main.getByLabel('Complete Policy Document (JSON)').fill('{"typed": true}')
    await main.getByRole('button', { name: /^Start from Version \d+$/ }).click()
    const dialog = admin.getByRole('dialog', { name: 'Replace the document being edited?' })
    await expect(dialog).toBeVisible()
    await keepChange()
    await expect(dialog.getByRole('button', { name: 'Replace It', exact: true })).toBeDisabled({ timeout: 10_000 })
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  })

  test('Versions starts no change from a version holding a number the browser rounds', async () => {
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
    await go(admin, 'Versions')
    await expect(admin.getByRole('main').getByRole('button', { name: 'Start a Change from This', exact: true })).toBeDisabled()
  })

  test("the Access Checker's draft list offers a draft change past the gateway's first page", async () => {
    let newest = 0
    for (let n = 0; n < 51; n++) newest = (await saveChange()).candidate.id
    await go(admin, 'Access Checker')
    const choice = admin.getByRole('main').getByLabel('Policy', { exact: true })
    // Entering the Policy field reads the draft list again.
    await choice.focus()
    await expect(choice.locator('option', { hasText: `Draft change ${newest}` })).toHaveCount(1)
  })
})
