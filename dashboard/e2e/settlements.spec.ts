// Settled outcomes of draft saves whose answers were lost or arrived late: a
// result History found for another document hides nothing of the document in
// the editor, a confirmed outcome dismissed while a resend waits stays found,
// late answers keep their send times and name their draft changes, a found
// refusal frees the document, a found result is never resent, and a late
// answer about an earlier document says so and makes no claim about the
// document in the editor, also when that document was saved before.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { administrator } from './env'
import { advanced, go, startDraft } from './pages'
import { admin, finish, open, ready } from './setup'

function draftOf(body: unknown): number {
  if (typeof body === 'object' && body !== null && 'candidate' in body) {
    const candidate = body.candidate
    if (typeof candidate === 'object' && candidate !== null && 'id' in candidate && typeof candidate.id === 'number') return candidate.id
  }
  throw new Error('a save answer without its draft change')
}

const found = () => admin.getByRole('region', { name: 'Outcome found' })

test.describe.serial('settled draft saves', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('a result found for another document leaves the resend of the document in the editor', async () => {
    const first = await startDraft(admin, 1)
    const main = admin.getByRole('main')
    const editor = main.getByLabel('Complete Policy Document (JSON)')
    const keys: string[] = []
    // History cannot find the first save; it finds the second.
    await admin.route('**/admin/history/admin*', (route) => (route.request().url().includes(keys[0]) ? route.abort('connectionreset') : route.continue()))
    // The first two saves are stored and their answers lost; later ones are answered.
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      keys.push(route.request().headers()['idempotency-key'])
      if (keys.length > 2) return route.continue()
      await route.fetch()
      return route.abort('failed')
    })
    const save = main.getByRole('button', { name: 'Save Draft and Check', exact: true })
    try {
      await save.click()
      await expect(main.getByText('No answer from the gateway: outcome unknown')).toBeVisible()
      await editor.fill(first + '\n')
      await save.click()
      await expect(main.getByText('Outcome found:', { exact: true })).toBeVisible()
      await editor.fill(first)
      await expect(main.getByText(/^The last save of this document has an unknown outcome\./)).toBeVisible()
      await main.getByRole('button', { name: 'Send the Identical Request Again', exact: true }).click()
      await expect(main.getByText(/^The gateway checked it: saved as draft change \d+/)).toBeVisible()
    } finally {
      await admin.unroute('**/admin/candidates')
      await admin.unroute('**/admin/history/admin*')
    }
    expect(keys).toHaveLength(3)
    expect(keys[2]).toBe(keys[0])
    await found().getByRole('button', { name: /^Dismiss/ }).click()
  })

  test('a confirmed outcome dismissed while a resend waits stays found when the resend is left unknown', async () => {
    await startDraft(admin, 2)
    const main = admin.getByRole('main')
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
    const listed = admin.getByRole('region', { name: /^(A change has an unknown outcome|Outcome found)$/ })
    try {
      const lookup = admin.waitForRequest((r) => r.url().includes('/admin/history/admin'))
      await main.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
      await expect(main.getByText('No answer from the gateway: outcome unknown')).toBeVisible()
      await lookup
      const sent = admin.waitForRequest((r) => r.url().endsWith('/admin/candidates') && r.method() === 'POST')
      await main.getByRole('button', { name: 'Send the Identical Request Again', exact: true }).click()
      await sent
      releaseHistory()
      await expect(listed).toContainText('Applied: the gateway recorded it')
      await listed.getByRole('button', { name: /^Dismiss/ }).click()
      await expect(listed).toHaveCount(0)
      const answered = admin.waitForResponse((r) => r.url().endsWith('/admin/candidates') && r.status() === 503)
      releaseResend()
      await answered
      await expect(main.getByText('Outcome found:', { exact: true })).toBeVisible()
      await expect(listed).toHaveCount(0)
    } finally {
      releaseHistory()
      releaseResend()
      await admin.unroute('**/admin/candidates')
      await admin.unroute('**/admin/history/admin*')
    }
    expect(posts).toBe(2)
  })

  test('late answers to two saves on one version keep their send times and name their draft changes', async () => {
    const first = await startDraft(admin, 3)
    const main = admin.getByRole('main')
    const ids: number[] = []
    const held: (() => void)[] = []
    // Each save is stored at once; its answer reaches the page only when released.
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      const response = await route.fetch()
      ids.push(draftOf(await response.json()))
      await new Promise<void>((resolve) => held.push(resolve))
      await route.fulfill({ response })
    })
    const save = main.getByRole('button', { name: 'Save Draft and Check', exact: true })
    try {
      await save.click()
      await expect.poll(() => held.length).toBe(1)
      await go(admin, 'Overview')
      await go(admin, 'Changes')
      await advanced(admin)
      await main.getByLabel('Complete Policy Document (JSON)').fill(first + '\n')
      await save.click()
      await expect.poll(() => held.length).toBe(2)
      await go(admin, 'Overview')
      // The second save's answer arrives first.
      held[1]()
      await expect(found()).toContainText(`Applied: saved as draft change ${ids[1]}.`)
      held[0]()
      await expect(found()).toContainText(`Applied: saved as draft change ${ids[0]}.`)
    } finally {
      for (const release of held) release()
      await admin.unroute('**/admin/candidates')
    }
    const sent = async (id: number) =>
      Date.parse((await found().getByRole('listitem').filter({ hasText: `draft change ${id}.` }).locator('time').first().getAttribute('datetime')) ?? '')
    expect(await sent(ids[0])).toBeLessThan(await sent(ids[1]))
    await found().getByRole('button', { name: /^Dismiss/ }).first().click()
    await found().getByRole('button', { name: /^Dismiss/ }).first().click()
    await expect(found()).toHaveCount(0)
  })

  test('a refusal found for a save with a lost answer lets the same document be saved again', async () => {
    await startDraft(admin, 4)
    const main = admin.getByRole('main')
    // History cannot be read, so only the list's resend settles the first save.
    await admin.route('**/admin/history/admin*', (route) => route.abort('connectionreset'))
    let posts = 0
    // First send: its answer is lost. Second, the resend from the list: a refusal stored under its key. Later ones reach the gateway.
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      posts++
      if (posts === 1) return route.abort('failed')
      if (posts > 2) return route.continue()
      const key = route.request().headers()['idempotency-key']
      return route.fulfill({ status: 409, json: { transition_id: `admin:${administrator}:${key}`, outcome: 'rejected', reason: 'STALE' } })
    })
    const save = main.getByRole('button', { name: 'Save Draft and Check', exact: true })
    try {
      await save.click()
      await expect(main.getByText('No answer from the gateway: outcome unknown')).toBeVisible()
      await admin.getByRole('region', { name: 'A change has an unknown outcome' }).getByRole('button', { name: /^Send the Identical Request Again/ }).click()
      await expect(main.getByText('Outcome found:', { exact: true })).toBeVisible()
      await expect(save).toBeEnabled()
      await save.click()
      await expect(main.getByText(/^The gateway checked it: saved as draft change \d+/)).toBeVisible()
    } finally {
      await admin.unroute('**/admin/candidates')
      await admin.unroute('**/admin/history/admin*')
    }
    expect(posts).toBe(3)
    await found().getByRole('button', { name: /^Dismiss/ }).click()
  })

  test('a save whose result was found is not offered again, also after its result is dismissed', async () => {
    await startDraft(admin, 5)
    const main = admin.getByRole('main')
    // The save is stored and its answer lost; History finds it.
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      await route.fetch()
      return route.abort('failed')
    })
    try {
      await main.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
      await expect(main.getByText('Outcome found:', { exact: true })).toBeVisible()
    } finally {
      await admin.unroute('**/admin/candidates')
    }
    await found().getByRole('button', { name: /^Dismiss/ }).click()
    await expect(found()).toHaveCount(0)
    await expect(main.getByText('Outcome found:', { exact: true })).toBeVisible()
    await expect(main.getByRole('button', { name: 'Send the Identical Request Again', exact: true })).toHaveCount(0)
  })

  test('a late answer about an earlier document names it and makes no claim about the editor\'s document', async () => {
    const first = await startDraft(admin, 6)
    const main = admin.getByRole('main')
    let release = () => {}
    const held = new Promise<void>((resolve) => (release = resolve))
    // The save's answer is held until the editor holds another document.
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      await held
      await route.continue()
    })
    try {
      await main.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
      await main.getByLabel('Complete Policy Document (JSON)').fill(first + '\n')
      release()
      await expect(main.getByText(/^The gateway checked the earlier document: saved as draft change \d+/)).toBeVisible()
      await expect(main.getByText('This answer is about the document you sent earlier, not the one in the editor now.', { exact: true })).toBeVisible()
    } finally {
      release()
      await admin.unroute('**/admin/candidates')
    }
  })

  test('a late answer about a second document says nothing about the saved first document restored in the editor', async () => {
    const first = await startDraft(admin, 7)
    const main = admin.getByRole('main')
    const editor = main.getByLabel('Complete Policy Document (JSON)')
    const save = main.getByRole('button', { name: 'Save Draft and Check', exact: true })
    await save.click()
    await expect(main.getByText(/^The gateway checked it: saved as draft change \d+/)).toBeVisible()
    let release = () => {}
    const held = new Promise<void>((resolve) => (release = resolve))
    // The second document's answer is held until the editor holds the first document again.
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      await held
      await route.continue()
    })
    try {
      await editor.fill(first + '\n')
      await save.click()
      await editor.fill(first)
      release()
      await expect(main.getByText(/^The gateway checked the earlier document: saved as draft change \d+/)).toBeVisible()
      await expect(main.getByText('This answer is about the document you sent earlier, not the one in the editor now.', { exact: true })).toBeVisible()
      await expect(main.getByText(/is not saved/)).toHaveCount(0)
    } finally {
      release()
      await admin.unroute('**/admin/candidates')
    }
  })
})
