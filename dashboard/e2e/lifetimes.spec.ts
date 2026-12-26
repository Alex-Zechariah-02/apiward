// What outlives a session, a list, a layout or an instant: a session replaced
// in another tab, also as the page returns to view or sends a change, an outcome History found when a later resend cannot settle it, a page restored from the back-forward cache, the page
// scrollbar after signing out, later pages of a list whose question changed,
// the menu, tip and explanation of a control that content moves, and a
// countdown whose instant changes.

import { expect, test, type Locator } from '@playwright/test'
import { administrator, adminURL } from './env'
import { drawer, openLink, send } from './drawer'
import { gate, lookups } from './held'
import { advanced, bump, dialogButton, enrol, go, signIn } from './pages'
import { admin, adminContext, demo, finish, newContext, open, password, ready, run } from './setup'

// shift puts a block above the page's content, moving it down without a scroll or resize.
async function shift(height: number) {
  await admin.evaluate((h) => {
    const block = document.createElement('div')
    block.id = 'shift'
    block.style.height = `${h}px`
    document.querySelector('main')?.prepend(block)
  }, height)
}

const unshift = () => admin.evaluate(() => document.getElementById('shift')?.remove())

async function ended() {
  await expect(admin.getByText('Your session has ended. Sign in again.')).toBeVisible()
  await signIn(admin, administrator, password)
}

// replace signs in again beside the page, as another tab would: the browser's cookie then names a new session with another CSRF token.
async function replace() {
  const signin = await adminContext.request.post(adminURL + '/admin/session', { data: { name: administrator, password }, headers: { Origin: adminURL } })
  expect(signin.status()).toBe(201)
  await run.keep(signin)
}

async function menuTrigger(): Promise<Locator> {
  await go(admin, 'Policy')
  await admin.getByRole('tab', { name: 'Canvas', exact: true }).click()
  // The Designer focuses the chosen tab a frame after the click; waiting a frame keeps it from taking later focus.
  await admin.evaluate(() => new Promise((done) => requestAnimationFrame(done)))
  const trigger = admin.locator('.designer-card-add').first()
  await expect(trigger).toBeVisible()
  return trigger
}

test.describe('lifetimes', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('a session replaced by signing in again in another tab signs this page out at its next refused read', async () => {
    await replace()
    let refused = false
    await admin.route('**/admin/status', (route) => {
      if (refused) return route.continue()
      refused = true
      return route.fulfill({ status: 401, json: { error: 'unauthenticated', message: 'The session has ended.' } })
    })
    await ended()
    await admin.unroute('**/admin/status')
  })

  test('a page whose session was replaced in another tab signs out as it returns to view, though its reads succeed', async () => {
    await replace()
    await admin.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
    await ended()
  })

  test('a change refused because the session was replaced signs the page out', async () => {
    await go(admin, 'Blocking')
    await admin.getByRole('main').getByRole('button', { name: 'Block an Account', exact: true }).click()
    await admin.getByLabel('Account ID').fill('cust-002')
    await admin.getByLabel('Reason').fill('replaced session')
    await replace()
    const refused = admin.waitForResponse((r) => r.request().method() === 'PUT')
    await dialogButton(admin, 'Block Now').click()
    expect((await refused).status()).toBe(403)
    await ended()
  })

  test('an outcome History found outlives a later resend that the gateway could not settle', async ({ browser }) => {
    const secret = await demo.enrol('saver', 'read,read_history,manage_policy')
    const context = await newContext(browser)
    const page = await context.newPage()
    await page.goto(adminURL + '/')
    await enrol(page, 'saver', secret, password)
    await signIn(page, 'saver', password)
    await go(page, 'Changes')
    const main = page.getByRole('main')
    await advanced(page)
    const editor = main.getByLabel('Complete Policy Document (JSON)')
    await editor.fill('')
    await main.getByRole('button', { name: /^Start from Version \d+$/ }).click()
    await editor.fill(bump(await editor.inputValue(), 1))
    const unresolved = page.getByRole('region', { name: /^(A change has an unknown outcome|Outcome found)$/ })
    let posts = 0
    // First send: stored, answer lost. History answers once the resend is on its way; the resend's answer, released
    // after that, says the gateway cannot read its record.
    const lookedUp = await lookups(page)
    const resent = gate()
    await page.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      posts++
      if (posts > 1) return resent.wait.then(() => route.fulfill({ status: 503, json: { error: 'STORE_ERROR' } }))
      await route.fetch()
      await route.abort('failed')
    })
    try {
      await main.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
      await expect(main.getByText('No answer from the gateway: outcome unknown')).toBeVisible()
      await main.getByRole('button', { name: 'Send the Identical Request Again', exact: true }).click()
      lookedUp()
      await expect(unresolved).toContainText('Applied: the gateway recorded it')
      const answered = page.waitForResponse((r) => r.url().endsWith('/admin/candidates') && r.status() === 503)
      resent.open()
      await answered
      await expect(unresolved.getByRole('heading')).toHaveText('Outcome found')
      await expect(unresolved).toContainText('Applied: the gateway recorded it')
      await expect(main.getByText('Outcome unknown: the answer did not say whether it was applied')).toBeVisible()
    } finally {
      lookedUp()
      resent.open()
      await page.unroute('**/admin/candidates')
      await page.unroute('**/admin/history/admin*')
    }
    expect(posts).toBe(2)
    await context.close()
    // The enrolment restarted the gateway, which ended this page's session too.
    await ended()
  })

  test('a page restored from the back-forward cache whose session ended says so', async () => {
    await expect(admin.getByText(`Signed in as ${administrator}`)).toBeAttached()
    // Other reads get no answer, so only the restore's session check can learn that the session ended.
    await admin.route(/\/admin\/(?!session)/, (route) => route.abort())
    await adminContext.clearCookies()
    await admin.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })))
    await expect(admin.getByText('Your session has ended. Sign in again.')).toBeVisible()
    await admin.unrouteAll({ behavior: 'ignoreErrors' })
    await ended()
  })

  test('signing out while the page scrollbar shows leaves it hidden', async () => {
    await admin.evaluate(() => {
      window.dispatchEvent(new Event('scroll'))
      document.querySelector<HTMLButtonElement>('button[aria-label="Sign Out"]')?.click()
    })
    await expect(admin.getByRole('heading', { name: 'Sign in' })).toBeVisible()
    await expect(admin.locator('html')).not.toHaveClass(/is-scrolling/)
    await signIn(admin, administrator, password)
  })

  test('a later page still being read does not hold the list of another question', async () => {
    // Each first page says more follows; a later page never answers.
    await admin.route(/\/admin\/history\?/, async (route) => {
      if (new URL(route.request().url()).searchParams.has('after')) return
      const response = await route.fetch()
      const body = await response.json()
      await route.fulfill({ response, json: { ...body, next: 'more' } })
    })
    await go(admin, 'History')
    await admin.getByRole('button', { name: 'Show More' }).click()
    await expect(admin.getByRole('button', { name: 'Reading…' })).toBeDisabled()
    await admin.getByRole('checkbox', { name: 'Newest First' }).uncheck()
    await expect(admin.getByRole('button', { name: 'Show More' })).toBeEnabled()
    await admin.unrouteAll({ behavior: 'ignoreErrors' })
  })

  test('an open action menu closes when content moves its button', async () => {
    const trigger = await menuTrigger()
    await trigger.click()
    await expect(admin.getByRole('menu')).toBeVisible()
    await shift(160)
    await expect(admin.getByRole('menu')).toHaveCount(0)
    await unshift()
  })

  test('a keyboard tip follows its control when content moves it', async () => {
    await menuTrigger()
    const trigger = admin.locator('main button[data-tip]:visible').first()
    // After a Tab key press, focus moved by script is keyboard focus too, which keeps the control's tip.
    await admin.keyboard.press('Tab')
    await trigger.focus()
    const tip = admin.locator('.tooltip')
    await expect(tip).toBeVisible()
    await shift(160)
    await expect
      .poll(async () => {
        const [t, b] = await Promise.all([tip.boundingBox(), trigger.boundingBox()])
        return t && b ? Math.round(b.y - (t.y + t.height)) : null
      })
      .toBe(6)
    await unshift()
  })

  test('an open explanation follows its term when content moves it', async () => {
    const item = await send('/reports/summary')
    await go(admin, 'Overview')
    await openLink(admin, item.request_id).click()
    const term = drawer(admin).locator('.explain-term').first()
    await term.click()
    const note = admin.locator('.explain-note:popover-open')
    await expect(note).toBeVisible()
    // The note slides 2 px as it opens: measure where it settles.
    await note.evaluate((n) => Promise.all(n.getAnimations().map((a) => a.finished)))
    const gap = async () => {
      const [n, t] = await Promise.all([note.boundingBox(), term.boundingBox()])
      return n && t ? Math.round(n.y - t.y) : null
    }
    const before = await gap()
    await admin.evaluate(() => {
      const list = document.querySelector('.path-steps')
      const block = document.createElement('div')
      block.id = 'shift'
      block.style.height = '40px'
      list?.parentElement?.insertBefore(block, list)
    })
    await expect.poll(gap).toBe(before)
    await unshift()
    await admin.keyboard.press('Escape')
    await admin.goBack()
  })

  test('a Designer countdown whose instant changes rereads the trial after the new instant', async () => {
    // A trial whose deadline passed long ago spends every reread; the gateway then reports a new deadline.
    let deadline = Date.now() - 30_000
    const reads: number[] = []
    await admin.route('**/admin/provisional', (route) => {
      reads.push(Date.now())
      const activation = { revision: 9, candidate: 9, rollback_target: 2, deadline: new Date(deadline).toISOString(), activated_at: new Date().toISOString(), actor: administrator }
      return route.fulfill({ json: { activation, changes: [] } })
    })
    await go(admin, 'Policy')
    await expect(admin.getByText('time reached, but the gateway has not reported it ended; refresh')).toBeVisible()
    deadline = Date.now() + 2_000
    await admin.getByRole('main').getByRole('button', { name: 'Refresh', exact: true }).click()
    await expect(admin.getByText(/Version 9 is on trial until .* s left/)).toBeVisible()
    await expect.poll(() => reads.filter((at) => at > deadline).length, { timeout: 10_000 }).toBeGreaterThan(0)
    await expect(admin.getByText('time reached; waiting for the gateway to end it')).toBeVisible()
    await admin.unroute('**/admin/provisional')
    await admin.getByRole('main').getByRole('button', { name: 'Refresh', exact: true }).click()
    await expect(admin.getByText(/is on trial until/)).toHaveCount(0)
  })
})
