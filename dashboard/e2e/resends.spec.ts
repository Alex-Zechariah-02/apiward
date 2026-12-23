// Resends and refusals of changes whose answer was lost or left the outcome
// open: a stale unblock refused while the security log cannot record the
// refusal, a resend refused before the gateway looks its key up, an outcome
// History finds while a resend waits, a lost stale-unblock refusal resent by
// an administrator without View History, a save of the same document on
// a newer version, and a Changes save whose number the browser rounds, which
// the Policy page neither offers nor sends again.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { administrator, adminURL } from './env'
import { advanced, dialogButton, enrol, go, signIn, startDraft } from './pages'
import { admin, adminCall, demo, finish, handedOut, listAll, newContext, open, password, ready } from './setup'
import { inexactPolicy, keepChange } from './elsewhere'

// block blocks subject through the Admin API, as another administrator would.
async function block(subject: string, reason: string) {
  const reply = await adminCall('PUT', `/admin/blocked-accounts/${subject}`, { reason }, { 'Idempotency-Key': crypto.randomUUID() })
  expect(reply.status).toBe(200)
}

// blockerSecret enrols an administrator who may block accounts but not read History.
let blockerSecret = ''

test.describe.serial('resends and refusals', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    // Enrolling restarts the gateway, which ends every session: it comes before signing in.
    blockerSecret = await demo.enrol('blocker', 'read,manage_subjects')
    handedOut.push(blockerSecret)
    await ready()
  })

  test.afterAll(finish)

  test('a stale unblock whose refusal the security log cannot record is shown as refused, never as applied', async () => {
    await block('cust-004', 'reviewed block')
    await go(admin, 'Blocking')
    const main = admin.getByRole('main')
    // The gateway refused the stale unblock and stored the refusal, but its security log record is still missing.
    await admin.route('**/admin/blocked-accounts/cust-004', (route) =>
      route.request().method() === 'DELETE' ? route.fulfill({ status: 503, json: { error: 'outcome_audit_pending', outcome: 'rejected' } }) : route.continue(),
    )
    try {
      await main.getByRole('button', { name: 'Unblock cust-004', exact: true }).click()
      await dialogButton(admin, 'Unblock').click()
      const notice = main.getByRole('alert').filter({ hasText: 'outcome_audit_pending' })
      await expect(notice).toHaveClass(/tone-refused/)
      await expect(notice).toContainText('Refused, and the security log could not record the refusal yet')
      await expect(notice).not.toContainText('Applied')
    } finally {
      await admin.unroute('**/admin/blocked-accounts/cust-004')
    }
  })

  test('a resend refused before the gateway looks its key up leaves the save unresolved', async () => {
    await startDraft(admin, 1)
    const main = admin.getByRole('main')
    const before = (await listAll<{ id: number }>('/admin/candidates')).length
    const keys: string[] = []
    // History cannot be read, so only an answer to the same request can settle it.
    await admin.route('**/admin/history/admin*', (route) => route.abort('connectionreset'))
    // First send: stored, answer lost. Second: the gateway is not ready, so it refuses before it looks the key up. Third: answered.
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      const key = route.request().headers()['idempotency-key']
      keys.push(key)
      if (keys.length === 1) {
        await route.fetch()
        return route.abort('failed')
      }
      if (keys.length === 2) return route.fulfill({ status: 503, json: { transition_id: `admin:${administrator}:${key}`, outcome: 'rejected', reason: 'UNAVAILABLE' } })
      return route.continue()
    })
    const save = main.getByRole('button', { name: 'Save Draft and Check', exact: true })
    const resend = main.getByRole('button', { name: 'Send the Identical Request Again', exact: true })
    try {
      await save.click()
      await expect(main.getByText('No answer from the gateway: outcome unknown')).toBeVisible()
      const refused = admin.waitForResponse((r) => r.url().endsWith('/admin/candidates') && r.status() === 503)
      await resend.click()
      await refused
      await expect(main.getByText('Outcome unknown: the answer did not say whether it was applied')).toBeVisible()
      await expect(save).toBeDisabled()
      await resend.click()
      await expect(main.getByText(/^The gateway checked it: saved as draft change \d+/)).toBeVisible()
    } finally {
      await admin.unroute('**/admin/candidates')
      await admin.unroute('**/admin/history/admin*')
    }
    expect(keys).toHaveLength(3)
    expect(new Set(keys).size).toBe(1)
    expect((await listAll<{ id: number }>('/admin/candidates')).length).toBe(before + 1)
  })

  test('an outcome History finds while a resend waits stays listed after the resend is left unknown and Changes is opened again', async () => {
    await startDraft(admin, 2)
    const main = admin.getByRole('main')
    const unresolved = admin.getByRole('region', { name: /^(A change has an unknown outcome|Outcome found)$/ })
    let releaseHistory = () => {}
    const historyHeld = new Promise<void>((resolve) => (releaseHistory = resolve))
    let releaseResend = () => {}
    const resendHeld = new Promise<void>((resolve) => (releaseResend = resolve))
    // History answers only once the resend is on its way.
    await admin.route('**/admin/history/admin*', async (route) => {
      await historyHeld
      await route.continue()
    })
    let posts = 0
    // First send: stored, answer lost. Second: held, then the gateway cannot read its record.
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      posts++
      if (posts === 1) {
        await route.fetch()
        return route.abort('failed')
      }
      await resendHeld
      const key = route.request().headers()['idempotency-key']
      return route.fulfill({ status: 503, json: { transition_id: `admin:${administrator}:${key}`, outcome: 'rejected', reason: 'STORE_ERROR' } })
    })
    try {
      const lookup = admin.waitForRequest((r) => r.url().includes('/admin/history/admin'))
      await main.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
      await expect(main.getByText('No answer from the gateway: outcome unknown')).toBeVisible()
      await lookup
      const sent = admin.waitForRequest((r) => r.url().endsWith('/admin/candidates') && r.method() === 'POST')
      await main.getByRole('button', { name: 'Send the Identical Request Again', exact: true }).click()
      await sent
      releaseHistory()
      await expect(unresolved).toContainText('Applied: the gateway recorded it')
      const answered = admin.waitForResponse((r) => r.url().endsWith('/admin/candidates') && r.status() === 503)
      releaseResend()
      await answered
      await go(admin, 'Overview')
      await go(admin, 'Changes')
      await expect(unresolved.getByRole('heading')).toHaveText('Outcome found')
      await expect(unresolved).toContainText('Applied: the gateway recorded it')
    } finally {
      releaseHistory()
      releaseResend()
      await admin.unroute('**/admin/candidates')
      await admin.unroute('**/admin/history/admin*')
    }
    expect(posts).toBe(2)
    await unresolved.getByRole('button', { name: /^Dismiss/ }).click()
  })

  test('a lost stale-unblock refusal resent by an administrator without View History settles as refused', async ({ browser }) => {
    const context = await newContext(browser)
    const page = await context.newPage()
    await page.goto(adminURL + '/')
    await enrol(page, 'blocker', blockerSecret, password)
    await signIn(page, 'blocker', password)
    await block('cust-006', 'first review')
    await go(page, 'Blocking')
    const main = page.getByRole('main')
    // Hold the page's status reads: its once-a-second poll would drop the stale row before its Unblock.
    await page.route('**/admin/status', () => new Promise<void>(() => {}))
    let deletes = 0
    // First unblock: refused as stale and stored, answer lost.
    await page.route('**/admin/blocked-accounts/cust-006', async (route) => {
      if (route.request().method() !== 'DELETE') return route.continue()
      deletes++
      if (deletes > 1) return route.continue()
      await route.fetch()
      await route.abort('failed')
    })
    try {
      await main.getByRole('button', { name: 'Unblock cust-006', exact: true }).click()
      await block('cust-006', 'second review')
      await dialogButton(page, 'Unblock').click()
      const unresolved = page.getByRole('region', { name: /^(A change has an unknown outcome|Outcome found)$/ })
      await expect(unresolved).toContainText('needs the “View History” permission')
      await unresolved.getByRole('button', { name: 'Send the Identical Request Again (Unblock cust-006)' }).click()
      await expect(unresolved).toContainText('Not applied: the gateway refused it.')
      await expect(unresolved.getByRole('heading')).toHaveText('Outcome found')
    } finally {
      await page.unroute('**/admin/blocked-accounts/cust-006')
      await page.unroute('**/admin/status')
      await context.close()
    }
    expect(deletes).toBe(2)
    const blocked = (await adminCall('GET', '/admin/blocked-accounts')).body.items as { subject: string; reason: string }[]
    expect(blocked).toContainEqual(expect.objectContaining({ subject: 'cust-006', reason: 'second review' }))
  })

  test('a save of the same document after a newer version is kept is a new save, and the earlier one is listed with its version', async () => {
    const text = await startDraft(admin, 3)
    const main = admin.getByRole('main')
    const start = await main.getByRole('button', { name: /^Start from Version \d+$/ }).textContent()
    const version = Number(start?.match(/\d+$/)?.[0])
    const before = (await listAll<{ id: number }>('/admin/candidates')).length
    // History cannot be read, so the earlier save stays unresolved.
    await admin.route('**/admin/history/admin*', (route) => route.abort('connectionreset'))
    let posts = 0
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      posts++
      if (posts > 1) return route.continue()
      await route.fetch()
      await route.abort('failed')
    })
    const save = main.getByRole('button', { name: 'Save Draft and Check', exact: true })
    try {
      await save.click()
      await expect(main.getByText('No answer from the gateway: outcome unknown')).toBeVisible()
      // Another administrator keeps a newer version.
      const kept = await keepChange()
      await go(admin, 'Overview')
      await go(admin, 'Changes')
      await expect(main.getByRole('button', { name: `Start from Version ${kept}`, exact: true })).toBeVisible()
      await advanced(admin)
      await main.getByLabel('Complete Policy Document (JSON)').fill(text)
      const unresolved = admin.getByRole('region', { name: /^(A change has an unknown outcome|Outcome found)$/ })
      await expect(unresolved).toContainText(`Save a draft change based on version ${version}`)
      await expect(save).toBeEnabled()
      await save.click()
      await expect(main.getByText(/^The gateway checked it: saved as draft change \d+/)).toBeVisible()
    } finally {
      await admin.unroute('**/admin/candidates')
      await admin.unroute('**/admin/history/admin*')
    }
    expect(posts).toBe(2)
    // The earlier save, the change kept elsewhere and the new save.
    expect((await listAll<{ id: number }>('/admin/candidates')).length).toBe(before + 3)
  })

  test('a lost Changes save whose number the browser rounds is neither offered nor sent again by the Policy page', async () => {
    const { text } = await inexactPolicy()
    const main = admin.getByRole('main')
    const keys: string[] = []
    // History cannot be read, so the Changes save stays unresolved.
    await admin.route('**/admin/history/admin*', (route) => route.abort('connectionreset'))
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      keys.push(route.request().headers()['idempotency-key'] ?? '')
      if (keys.length > 1) return route.continue()
      await route.fetch()
      return route.abort('failed')
    })
    try {
      await go(admin, 'Changes')
      await advanced(admin)
      const editor = main.getByLabel('Complete Policy Document (JSON)')
      await editor.fill('')
      await editor.fill(text)
      await main.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
      await expect(main.getByText('No answer from the gateway: outcome unknown')).toBeVisible()
      // The Designer holds what JSON.parse reads, with the bound rounded to 1: another document than the one sent.
      await go(admin, 'Policy')
      await main.getByRole('tab', { name: 'JSON', exact: true }).click()
      await main.getByLabel('Complete Policy Document (JSON)', { exact: true }).fill(JSON.stringify(JSON.parse(text), null, 2))
      await main.getByRole('button', { name: 'Apply JSON', exact: true }).click()
      await expect(main.getByText('A save of this document sent earlier', { exact: false })).toHaveCount(0)
      await main.getByRole('button', { name: 'Save Changes', exact: true }).click()
      await dialogButton(admin, 'Save Draft Change').click()
      await expect(main.getByText(/^The gateway checked it: saved as draft change \d+/)).toBeVisible()
    } finally {
      await admin.unroute('**/admin/candidates')
      await admin.unroute('**/admin/history/admin*')
    }
    expect(keys).toHaveLength(2)
    expect(keys[1]).not.toBe(keys[0])
  })
})
