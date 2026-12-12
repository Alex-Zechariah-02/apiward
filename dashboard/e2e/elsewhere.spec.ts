// What a page keeps when another administrator changes the gateway behind it:
// a document started on an older version, a JSON edit not yet applied when the
// policy moves on, and the blocked addresses after Refresh.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import type { Policy } from '../src/shared/api'
import { advanced, go } from './pages'
import { admin, adminCall, finish, open, ready } from './setup'

// keepChange saves a policy that drops one permission, puts it on trial and
// keeps it through the Admin API, as another administrator would. It returns
// the kept version.
async function keepChange(): Promise<number> {
  const policy = await adminCall('GET', '/admin/policy')
  const document = policy.body.document as Policy
  document.permits = document.permits.filter((permit) => permit !== document.permits[0])
  const saved = await adminCall('POST', '/admin/candidates', { policy: document }, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })
  expect(saved.status).toBe(201)
  const candidate = (saved.body as { candidate: { id: number; checksum: string } }).candidate
  const body = { candidate: candidate.id, checksum: candidate.checksum, confirm_within_seconds: 600 }
  const started = await adminCall('POST', '/admin/provisional', body, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })
  expect(started.status).toBeLessThan(300)
  const trial = await adminCall('GET', '/admin/provisional')
  const revision = (trial.body as { activation: { revision: number } }).activation.revision
  const kept = await adminCall('POST', '/admin/provisional/confirm', { revision }, { 'If-Match': trial.etag, 'Idempotency-Key': crypto.randomUUID() })
  expect(kept.status).toBeLessThan(300)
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
})
