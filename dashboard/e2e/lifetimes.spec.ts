// What outlives a session, a list or a layout: a session replaced in another
// tab, a page restored from the back-forward cache, the page scrollbar after
// signing out, later pages of a list whose question changed, and the menu and
// tip of a control that content moves.

import { expect, test, type Locator } from '@playwright/test'
import { adminURL } from './env'
import { go, signIn } from './pages'
import { admin, adminContext, finish, open, password, ready } from './setup'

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
  await signIn(admin, 'admin', password)
}

async function menuTrigger(): Promise<Locator> {
  await go(admin, 'Policy')
  await admin.getByRole('tab', { name: 'Canvas', exact: true }).click()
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
    // The browser's cookie now names a new session with another CSRF token.
    const signin = await adminContext.request.post(adminURL + '/admin/session', { data: { name: 'admin', password }, headers: { Origin: adminURL } })
    expect(signin.status()).toBe(201)
    let refused = false
    await admin.route('**/admin/status', (route) => {
      if (refused) return route.continue()
      refused = true
      return route.fulfill({ status: 401, json: { error: 'unauthenticated', message: 'The session has ended.' } })
    })
    await ended()
    await admin.unroute('**/admin/status')
  })

  test('a page restored from the back-forward cache whose session ended says so', async () => {
    // Other reads get no answer, so only the restore's session check can learn that the session ended.
    await admin.route(/\/admin\/(?!session)/, (route) => route.abort())
    await adminContext.clearCookies()
    await admin.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })))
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
    await signIn(admin, 'admin', password)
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
})
