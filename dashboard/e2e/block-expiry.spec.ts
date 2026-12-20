// Temporary address block expiry on the Blocking page: waits for the gateway's
// shortest allowed block lifetime and verifies the row disappears on screen.

import { expect, test } from '@playwright/test'
import { go } from './pages'
import { admin, adminCall, finish, open, ready } from './setup'

// minExpirySeconds is the gateway's shortest temporary address block, plus a margin.
const minExpirySeconds = 62

test.describe.serial('temporary address block expiry', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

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
})
