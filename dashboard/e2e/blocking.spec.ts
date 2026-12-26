// What the Blocking page says and sends when its own readings fall short: the
// status of an account while the blocked list cannot be read, and the expiry
// of a temporary address block when the browser's clock is wrong. Also what a
// block covers, and which receipt stays once the opposite action is sent.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { dialogButton, go } from './pages'
import { admin, adminCall, finish, open, ready, summary } from './setup'

const hourMs = 60 * 60_000
// dateStepMs is the step of the gateway's Date header, which carries whole seconds.
const dateStepMs = 1000

test.describe.serial('blocking', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('an account is called active only while the blocked list says so', async () => {
    const account = 'cust-002'
    const path = `/admin/blocked-accounts/${account}`
    await summary(account)
    const blocked = await adminCall('PUT', path, { reason: 'unread list check' }, { 'Idempotency-Key': crypto.randomUUID() })
    expect(blocked.status).toBe(200)
    const main = admin.getByRole('main')
    const row = main.getByRole('region', { name: 'Account List' }).getByRole('row').filter({ hasText: account })
    const refresh = main.getByRole('button', { name: 'Refresh', exact: true })
    const lose = () => admin.route('**/admin/blocked-accounts', (route) => route.abort())
    await lose()
    try {
      // The list was never read: the account is known from its request only.
      await go(admin, 'Blocking')
      await expect(row.getByText('Not Known', { exact: true })).toBeVisible()
      await expect(row.getByText('Active', { exact: true })).toHaveCount(0)
      await admin.unroute('**/admin/blocked-accounts')
      await refresh.click()
      await expect(row.getByText('Blocked', { exact: true })).toBeVisible()
      // A later read fails: the last list read still counts.
      await lose()
      await refresh.click()
      await expect(main.getByText('latest read failed', { exact: false })).toBeVisible()
      await expect(row.getByText('Blocked', { exact: true })).toBeVisible()
    } finally {
      await admin.unroute('**/admin/blocked-accounts')
    }
    expect((await adminCall('DELETE', path, undefined, { 'Idempotency-Key': crypto.randomUUID() })).status).toBe(200)
    await refresh.click()
    await expect(row.getByText('Active', { exact: true })).toBeVisible()
  })

  test("a 1 Hour block ends one hour ahead on the gateway's clock, not the browser's", async () => {
    const range = '198.51.100.7/32'
    // The browser's clock runs two hours slow.
    const clock = await admin.evaluateHandle((behind) => {
      const now = Date.now
      Date.now = () => now() - behind
      return () => {
        Date.now = now
      }
    }, 2 * hourMs)
    try {
      await go(admin, 'Blocking')
      const main = admin.getByRole('main')
      await main.getByRole('button', { name: 'Addresses', exact: true }).click()
      await expect(main.getByText('No address is blocked.', { exact: false })).toBeVisible()
      await main.getByRole('button', { name: 'Block an Address' }).click()
      const dialog = admin.getByRole('dialog')
      await dialog.getByLabel('Address or Range').fill(range)
      await dialog.getByLabel('Reason').fill('clock check')
      await dialog.getByLabel('Expires', { exact: true }).selectOption({ label: '1 Hour' })
      const from = Date.now()
      await dialogButton(admin, 'Block Now').click()
      // The receipt names the end, so it stays true after the block has ended.
      await expect(main.getByText(/was blocked: every endpoint refuses its requests until \d+ \w+ \d{4}, /)).toBeVisible()
      const to = Date.now()
      const [entry] = (await adminCall('GET', '/admin/blocked-addresses')).body.items as { range: string; expires_at: string }[]
      expect(entry.range).toBe(range)
      expect(Date.parse(entry.expires_at)).toBeGreaterThanOrEqual(from + hourMs - dateStepMs)
      expect(Date.parse(entry.expires_at)).toBeLessThanOrEqual(to + hourMs)
    } finally {
      await clock.evaluate((restore) => restore())
    }
  })

  test('a block names the endpoints it covers, and its receipt leaves once the account is unblocked, and back', async () => {
    const account = 'cust-003'
    await go(admin, 'Blocking')
    const main = admin.getByRole('main')
    await main.getByRole('button', { name: 'Accounts', exact: true }).click()
    const block = async () => {
      await main.getByRole('button', { name: 'Block an Account', exact: true }).click()
      const dialog = admin.getByRole('dialog')
      await expect(dialog).toContainText('Every endpoint that needs a sign-in refuses this account at once')
      await expect(dialog).toContainText('A public endpoint does not check who is calling')
      await dialog.getByLabel('Account ID').fill(account)
      await dialog.getByLabel('Reason').fill('receipt check')
      await dialogButton(admin, 'Block Now').click()
    }
    const blocked = main.getByText(`${account} was blocked: every endpoint that needs a sign-in refuses it until it is unblocked`, { exact: true })
    const unblocked = main.getByText(`${account} was unblocked and can use Fetch again`, { exact: true })
    await block()
    await expect(blocked).toBeVisible()
    await main.getByRole('button', { name: `Unblock ${account}`, exact: true }).click()
    await dialogButton(admin, 'Unblock').click()
    await expect(unblocked).toBeVisible()
    await expect(blocked).toHaveCount(0)
    await block()
    await expect(blocked).toBeVisible()
    await expect(unblocked).toHaveCount(0)
    expect((await adminCall('DELETE', `/admin/blocked-accounts/${account}`, undefined, { 'Idempotency-Key': crypto.randomUUID() })).status).toBe(200)
  })
})
