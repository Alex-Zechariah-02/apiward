// What pages show when a read fails, an answer is lost, a status lacks the
// stored policy or a number cannot be kept exactly: the Access Checker after
// its draft list fails, a save with no answer (also after Changes is left, and
// after a store failure answers its resend), a trial receipt from an
// unreadable status, a review and a trial confirmation of a rounded change, an address block that
// expires on screen and JSON text typed before the Designer turns read-only
// (last: it activates a version holding a rounded number).
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { activate, advanced, go, shot, trialStep } from './pages'
import { admin, adminCall, finish, listAll, open, ready } from './setup'
import { endTrial, saveChange, saveInexact } from './elsewhere'

// minExpirySeconds is the gateway's shortest temporary address block, plus a margin.
const minExpirySeconds = 62

// reviewChange opens change id for review on Changes.
async function reviewChange(id: number) {
  // Opening Changes from another page reads its draft list again.
  await go(admin, 'Overview')
  await go(admin, 'Changes')
  await admin.getByRole('main').getByRole('button', { name: `Review change ${id}`, exact: true }).click()
}

test.describe.serial('pages after failed reads and lost answers', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('the Access Checker checks the draft it shows after its draft list fails to load', async () => {
    const { candidate } = await saveChange()
    await go(admin, 'Access Checker')
    const main = admin.getByRole('main')
    const choice = main.getByLabel('Policy', { exact: true })
    await choice.focus()
    await choice.selectOption(String(candidate.id))
    await admin.route('**/admin/candidates?*', (route) => route.fulfill({ status: 503, json: { error: 'unavailable' } }))
    const role = main.getByLabel('Role', { exact: true })
    await role.focus()
    const failed = admin.waitForResponse((r) => r.url().includes('/admin/candidates?') && r.status() === 503)
    // Entering the Policy field reads the draft list again.
    await choice.focus()
    await failed
    await expect(choice).toHaveValue(String(candidate.id))
    await expect(main.getByText('The draft change list could not be read again.', { exact: false })).toBeVisible()
    await role.selectOption('OPERATIONS')
    await main.getByLabel('Endpoint', { exact: true }).selectOption('reports.summary')
    const asked = admin.waitForRequest((r) => r.url().endsWith('/admin/access-check'))
    await main.getByRole('button', { name: 'Check Access' }).click()
    expect((await asked).postDataJSON().candidate).toBe(candidate.id)
    await admin.unroute('**/admin/candidates?*')
  })

  test('a save with no answer offers only the identical request again', async () => {
    await go(admin, 'Changes')
    const main = admin.getByRole('main')
    await advanced(admin)
    await main.getByLabel('Complete Policy Document (JSON)').fill('')
    await main.getByRole('button', { name: /^Start from Version \d+$/ }).click()
    // The gateway stores the change; the answer never reaches the browser, and History cannot be read to settle it.
    await admin.route('**/admin/history/admin*', (route) => route.abort('connectionreset'))
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      await route.fetch()
      await route.abort('failed')
    })
    await main.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
    await expect(main.getByText('No answer from the gateway: outcome unknown')).toBeVisible()
    await expect(main.getByRole('button', { name: 'Save Draft and Check', exact: true })).toBeDisabled()
    await expect(main.getByText('The last save of this document has an unknown outcome.', { exact: false })).toBeVisible()
    await admin.unroute('**/admin/candidates')
    await admin.unroute('**/admin/history/admin*')
    await main.getByRole('button', { name: 'Send the Identical Request Again', exact: true }).click()
    await expect(main.getByText(/^The gateway checked it: saved as draft change \d+/)).toBeVisible()
  })

  test('a save with no answer stays the only offer after Changes is left and opened again', async () => {
    await go(admin, 'Changes')
    const main = admin.getByRole('main')
    await advanced(admin)
    const editor = main.getByLabel('Complete Policy Document (JSON)')
    await editor.fill('')
    await main.getByRole('button', { name: /^Start from Version \d+$/ }).click()
    const text = (await editor.inputValue()) + '\n'
    await editor.fill(text)
    const before = (await listAll<{ id: number }>('/admin/candidates')).length
    const keys: string[] = []
    // The gateway stores the change; the answer never reaches the browser, and History cannot be read to settle it.
    await admin.route('**/admin/history/admin*', (route) => route.abort('connectionreset'))
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      keys.push(route.request().headers()['idempotency-key'])
      if (keys.length > 1) return route.continue()
      await route.fetch()
      await route.abort('failed')
    })
    try {
      await main.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
      await expect(main.getByText('No answer from the gateway: outcome unknown')).toBeVisible()
      await go(admin, 'Overview')
      await go(admin, 'Changes')
      await advanced(admin)
      await editor.fill(text)
      await expect(main.getByRole('button', { name: 'Save Draft and Check', exact: true })).toBeDisabled()
      await expect(main.getByText('The last save of this document has an unknown outcome.', { exact: false })).toBeVisible()
      await shot(admin, 'changes-unknown-save-after-leaving')
      await main.getByRole('button', { name: 'Send the Identical Request Again', exact: true }).click()
      await expect(main.getByText(/^The gateway checked it: saved as draft change \d+/)).toBeVisible()
    } finally {
      await admin.unroute('**/admin/candidates')
      await admin.unroute('**/admin/history/admin*')
    }
    expect(keys).toHaveLength(2)
    expect(keys[1]).toBe(keys[0])
    expect((await listAll<{ id: number }>('/admin/candidates')).length).toBe(before + 1)
  })

  test('a store failure answering a resend leaves the save unresolved', async () => {
    await go(admin, 'Changes')
    const main = admin.getByRole('main')
    await advanced(admin)
    const editor = main.getByLabel('Complete Policy Document (JSON)')
    await editor.fill('')
    await main.getByRole('button', { name: /^Start from Version \d+$/ }).click()
    await editor.fill((await editor.inputValue()) + '\n\n')
    const before = (await listAll<{ id: number }>('/admin/candidates')).length
    const keys: string[] = []
    let stored = 0
    // History cannot be read, so only an answer to the same request can settle it.
    await admin.route('**/admin/history/admin*', (route) => route.abort('connectionreset'))
    // First send: stored, answer lost. Second: the gateway cannot read the first one's record. Third: the
    // gateway cannot read the session, before it looks the key up. Fourth: answered.
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      const key = route.request().headers()['idempotency-key']
      keys.push(key)
      if (keys.length === 1) {
        stored = (await route.fetch()).status()
        return route.abort('failed')
      }
      if (keys.length === 2) {
        return route.fulfill({ status: 503, json: { transition_id: `admin:${key}`, outcome: 'rejected', reason: 'STORE_ERROR' } })
      }
      if (keys.length === 3) return route.fulfill({ status: 503, json: { error: 'unavailable' } })
      return route.continue()
    })
    const save = main.getByRole('button', { name: 'Save Draft and Check', exact: true })
    const resend = main.getByRole('button', { name: 'Send the Identical Request Again', exact: true })
    try {
      await save.click()
      await expect(main.getByText('No answer from the gateway: outcome unknown')).toBeVisible()
      const answered = admin.waitForResponse((r) => r.url().endsWith('/admin/candidates') && r.status() === 503)
      await resend.click()
      await answered
      await expect(save).toBeDisabled()
      await expect(main.getByText('Outcome unknown: the answer did not say whether it was applied')).toBeVisible()
      await shot(admin, 'changes-store-error-on-resend')
      // The register, not this visit's answer, keeps the save unresolved once the page is left.
      const text = await editor.inputValue()
      await go(admin, 'Overview')
      await go(admin, 'Changes')
      await advanced(admin)
      await editor.fill(text)
      await expect(save).toBeDisabled()
      const refused = admin.waitForResponse((r) => r.url().endsWith('/admin/candidates') && r.status() === 503)
      await resend.click()
      await refused
      await expect(save).toBeDisabled()
      await resend.click()
      await expect(main.getByText(/^The gateway checked it: saved as draft change \d+/)).toBeVisible()
    } finally {
      await admin.unroute('**/admin/candidates')
      await admin.unroute('**/admin/history/admin*')
    }
    expect(stored).toBe(201)
    expect(keys).toHaveLength(4)
    expect(new Set(keys).size).toBe(1)
    expect((await listAll<{ id: number }>('/admin/candidates')).length).toBe(before + 1)
  })

  test('a save still waiting for its answer blocks a fresh save after Changes is left and opened again', async () => {
    await go(admin, 'Changes')
    const main = admin.getByRole('main')
    await advanced(admin)
    const editor = main.getByLabel('Complete Policy Document (JSON)')
    await editor.fill('')
    await main.getByRole('button', { name: /^Start from Version \d+$/ }).click()
    const text = (await editor.inputValue()) + '\n\n\n'
    await editor.fill(text)
    const before = (await listAll<{ id: number }>('/admin/candidates')).length
    let posts = 0
    let release = () => {}
    const held = new Promise<void>((resolve) => {
      release = resolve
    })
    // The gateway's answer to the save is held until the page has been left and opened again.
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      posts++
      await held
      await route.continue()
    })
    const save = main.getByRole('button', { name: 'Save Draft and Check', exact: true })
    try {
      await save.click()
      await go(admin, 'Overview')
      await go(admin, 'Changes')
      await advanced(admin)
      await editor.fill(text)
      await expect(main.getByText("A save of this document sent earlier is still waiting for the gateway's answer.")).toBeVisible()
      await expect(save).toBeDisabled()
      release()
      await expect(main.getByText("A save of this document sent earlier is still waiting for the gateway's answer.")).toHaveCount(0)
    } finally {
      release()
      await admin.unroute('**/admin/candidates')
    }
    expect(posts).toBe(1)
    expect((await listAll<{ id: number }>('/admin/candidates')).length).toBe(before + 1)
  })

  test('a trial receipt names no outcome from a status without the stored policy', async () => {
    const { candidate } = await saveChange()
    await reviewChange(candidate.id)
    const revision = await activate(admin, 600)
    await admin.route('**/admin/status', async (route) => {
      const response = await route.fetch()
      const kept = Object.entries(await response.json()).filter(([key]) => !['confirmed', 'provisional', 'deadline'].includes(key))
      await route.fulfill({ response, json: { ...Object.fromEntries(kept), stored_authority: 'unreadable' } })
    })
    const unknown = `Version ${revision} was put on trial. Its state now is unknown: the gateway status did not name the active version.`
    await expect(admin.getByRole('main').getByText(unknown, { exact: true })).toBeVisible({ timeout: 10_000 })
    await expect(admin.getByRole('main').getByText(/That trial has ended/)).toHaveCount(0)
    await admin.unroute('**/admin/status')
    await endTrial('rollback')
  })

  test('a review shows no comparison for a change holding a number the browser rounds', async () => {
    const { candidate } = await saveInexact()
    await reviewChange(candidate.id)
    const main = admin.getByRole('main')
    await expect(main.getByRole('heading', { name: 'Differences from the Active Version' })).toBeVisible()
    await expect(main.getByText('Full Document', { exact: true })).toHaveCount(0)
    await expect(main.getByText('so the differences and the full document are not shown', { exact: false })).toBeVisible()
  })

  test('a trial confirmation shows no comparison for a change holding a number the browser rounds', async () => {
    const { candidate } = await saveInexact()
    await reviewChange(candidate.id)
    await trialStep(admin)
    await admin.getByRole('main').getByRole('button', { name: 'Put on Trial', exact: true }).click()
    const dialog = admin.getByRole('dialog')
    await expect(dialog.getByText('cannot be shown exactly in this browser', { exact: false })).toBeVisible()
    await expect(dialog.getByText(/differences? from the active version\.$/)).toHaveCount(0)
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  })

  test('the Addresses view drops a temporary block once it expires', async () => {
    test.setTimeout((minExpirySeconds + 60) * 1000)
    const range = '198.51.100.0/24'
    const expires = new Date(Date.now() + minExpirySeconds * 1000).toISOString()
    const path = `/admin/blocked-addresses/${encodeURIComponent(range)}`
    const blocked = await adminCall('PUT', path, { reason: 'expires on screen', expires_at: expires }, { 'Idempotency-Key': crypto.randomUUID() })
    expect(blocked.status).toBe(200)
    await go(admin, 'Blocking')
    const main = admin.getByRole('main')
    await main.getByRole('button', { name: 'Addresses', exact: true }).click()
    const cell = main.getByRole('region', { name: 'Blocked Address List' }).getByRole('cell', { name: range, exact: true })
    await expect(cell).toBeVisible()
    await expect(cell).toHaveCount(0, { timeout: (minExpirySeconds + 30) * 1000 })
  })

  test('JSON text typed before the Designer turns read-only is kept', async () => {
    await go(admin, 'Policy')
    await admin.getByRole('tab', { name: 'JSON', exact: true }).click()
    const editor = admin.getByLabel('Complete Policy Document (JSON)', { exact: true })
    const typed = (await editor.inputValue()) + '\n'
    await editor.fill(typed)
    const { candidate, etag } = await saveInexact()
    const body = { candidate: candidate.id, checksum: candidate.checksum, confirm_within_seconds: 600 }
    const started = await adminCall('POST', '/admin/provisional', body, { 'If-Match': etag, 'Idempotency-Key': crypto.randomUUID() })
    expect(started.status).toBeLessThan(300)
    await endTrial('confirm')
    await expect(admin.getByText('which this browser cannot keep exactly, so the Designer shows it read-only', { exact: false })).toBeVisible({ timeout: 10_000 })
    await expect(editor).toHaveValue(typed)
    await expect(admin.getByText('This JSON was not applied, and the Designer is read-only now.', { exact: false })).toBeVisible()
  })
})
