// Blocking and unblocking accounts, request checks and unknown outcomes.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { administrator, adminURL, raw, siteURL } from './env'
import { activate, dialogButton, go, record, resolve, shot, signIn, stage } from './pages'
import { gate, lookups } from './held'
import { admin, adminCall, adminContext, adjust, demo, enrolled, establish, finish, listAll, open, password, propose, signedInPage, status } from './setup'

test.describe.serial('dashboard', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await enrolled()
    // A request refused before the first policy, as at cold start.
    await raw('GET', siteURL + '/admin/status')
    await establish(admin, demo)
  })

  test.afterAll(finish)

  test('blocking an account refuses its next request at once, a policy rollback cannot lift it, and unblocking restores it', async ({ browser }) => {
    const before = await status()
    expect((await adjust('ops-01', -1)).status).toBe(200)

    // The Recently seen shortcut fills in the account; the block needs a reason.
    await go(admin, 'Blocking')
    const main = admin.getByRole('main')
    const blockedList = main.getByRole('region', { name: 'Account List', exact: true })
    await main.getByRole('button', { name: 'Block… ops-01' }).click()
    await expect(admin.getByLabel('Account ID')).toHaveValue('ops-01')
    await expect(admin.getByRole('button', { name: 'Block Now' })).toBeDisabled()
    await admin.getByLabel('Reason').fill('Reported a stolen phone')
    await admin.getByRole('button', { name: 'Block Now' }).click()
    await expect(admin.getByText(/^ops-01 was blocked: every endpoint that needs a sign-in refuses it until it is unblocked$/)).toBeVisible()
    const row = blockedList.getByRole('row').filter({ hasText: 'ops-01' })
    await expect(row).toContainText('Reported a stolen phone')
    await expect(row).toContainText(`by ${administrator}`)
    expect((await adminCall('GET', '/admin/blocked-accounts')).body.items).toEqual([
      expect.objectContaining({ subject: 'ops-01', reason: 'Reported a stolen phone', blocked_by: administrator }),
    ])
    await shot(admin, '20-account-blocked')

    // A block is no policy change: only the status's change marker moves.
    const after = await status()
    expect({ ...after, changes: before.changes }).toEqual(before)
    expect(after.changes).not.toBe(before.changes)
    const refused = await adjust('ops-01', -1)
    expect(refused.status).toBe(403)
    expect(refused.receipts).toHaveLength(0)
    const [event] = (await adminCall('GET', '/admin/events?subject=ops-01&limit=1')).body.items
    expect(event).toMatchObject({ decision: 'refused', status: 403, stage: 'blocked', code: 'account_blocked', roles: ['OPERATIONS'] })

    await admin.getByRole('searchbox', { name: 'Search', exact: true }).fill(event.request_id)
    await admin.getByRole('searchbox', { name: 'Search', exact: true }).press('Enter')
    await expect(admin.getByRole('heading', { level: 1, name: 'Blocking' })).toBeVisible()
    expect(admin.url()).toContain(`#/blocking?ref=${event.request_id}`)
    await expect(admin.getByRole('dialog').getByRole('heading', { name: 'PATCH /inventory/stock/ITM-501' })).toBeVisible()
    const checks = admin.getByRole('dialog').getByRole('list', { name: "The gateway's checks, in order" })
    await expect(checks.getByRole('listitem').filter({ hasText: 'Blocked List' })).toContainText('Refused Here')
    await expect(checks.getByRole('listitem').filter({ hasText: 'Sign-In' })).toContainText('Passed')
    await expect(checks.getByRole('listitem').filter({ hasText: 'Role' })).toContainText('Not Reached')
    await shot(admin, '21-drawer-blocked')
    await admin.keyboard.press('Escape')

    const search = admin.getByRole('searchbox', { name: 'Search', exact: true })
    await go(admin, 'Overview')
    await expect(search).toHaveAttribute('placeholder', 'Search by Ref, account or endpoint')
    await search.fill('ops-01')
    await search.press('Enter')
    await admin.getByRole('button', { name: 'Search as Account', exact: true }).click()
    await expect(admin.getByRole('heading', { level: 1, name: 'Security Log' })).toBeVisible()
    await expect(main.getByLabel('Account', { exact: true })).toHaveValue('ops-01')
    expect(admin.url()).not.toContain('ops-01')
    await go(admin, 'Overview')
    await search.fill(`${event.request_id.slice(0, 4)}-${event.request_id.slice(4, 8)}`)
    await search.press('Enter')
    await expect(admin.getByText(/^That is a short Ref\./)).toBeVisible()
    await search.fill('change 1')
    await search.press('Enter')
    await expect(admin.getByRole('heading', { name: 'Change 1', exact: true })).toBeVisible()

    const early = (await listAll<{ request_id: string; operation: string | null; code: string | null; stage: string }>('/admin/events')).find(
      (e) => e.operation === null && e.code === 'gateway_unavailable',
    )
    if (!early) throw new Error('expected cold-start refusal event')
    expect(early.stage).toBe('record')
    await admin.evaluate((ref) => (window.location.hash = `#/overview?ref=${ref}`), early.request_id)
    await expect(checks.getByRole('listitem').filter({ hasText: 'Route' })).toContainText('Not Reached')
    await expect(checks.getByRole('listitem').filter({ hasText: 'Record' })).toContainText('Refused Here')
    await expect(admin.getByRole('dialog').getByText('Decided before endpoint matching; earlier checks did not run.')).toBeVisible()
    await admin.keyboard.press('Escape')

    // A trial and its rollback leave the block in place.
    await propose(admin, { role: 'CUSTOMER', operation: 'reports.summary' })
    await activate(admin, 600)
    const duringTrial = await adjust('ops-01', -1)
    expect(duringTrial.status).toBe(403)
    expect(duringTrial.receipts).toHaveLength(0)
    await resolve(admin, 'rollback')
    const rolledBack = await adjust('ops-01', -1)
    expect(rolledBack.status).toBe(403)
    expect(rolledBack.receipts).toHaveLength(0)

    const other = await signedInPage(browser, administrator)
    let staleText: string | null = null
    try {
      await go(other.page, 'Blocking')
      const otherMain = other.page.getByRole('main')
      await expect(otherMain.getByRole('row').filter({ hasText: 'ops-01' }).getByText('Blocked', { exact: true })).toBeVisible()
      // Hold the other page's status reads: its once-a-second poll would drop the stale row before its Unblock.
      await other.page.route('**/admin/status', () => new Promise<void>(() => {}))
      await go(admin, 'Blocking')
      await blockedList.getByRole('button', { name: 'Unblock ops-01' }).click()
      await expect(admin.getByRole('dialog')).toContainText('ops-01 can use Fetch again at once')
      await dialogButton(admin, 'Unblock').click()
      await expect(admin.getByText(/^ops-01 was unblocked and can use Fetch again$/)).toBeVisible()
      await expect(main.getByRole('row').filter({ has: admin.getByText('Blocked', { exact: true }) })).toHaveCount(0)
      await otherMain.getByRole('button', { name: 'Unblock ops-01' }).click()
      await dialogButton(other.page, 'Unblock').click()
      const stale = otherMain.getByRole('alert').filter({ has: other.page.locator('dd code', { hasText: /^404$/ }) })
      await expect(stale).toBeVisible()
      await expect(stale).toHaveClass(/tone-refused/)
      staleText = await stale.textContent()
      await other.page.unroute('**/admin/status')
      await other.page.getByRole('button', { name: 'Refresh', exact: true }).click()
      await expect(otherMain.getByRole('row').filter({ has: other.page.getByText('Blocked', { exact: true }) })).toHaveCount(0)
    } finally {
      await other.context.close()
    }

    const restored = await adjust('ops-01', -1)
    expect(restored.status).toBe(200)
    expect(restored.receipts).toHaveLength(1)
    expect(restored.receipts[0]).toMatchObject({ subject: 'ops-01', roles: 'OPERATIONS' })

    let lostReceipt: { subject?: string } = {}
    let blockSends = 0
    // The first block is applied and its answer lost; History answers only when released, so the resend stays offered.
    const lookedUp = await lookups(admin)
    await admin.route('**/admin/blocked-accounts/cust-002', async (route) => {
      if (route.request().method() === 'PUT' && ++blockSends > 1) return route.continue()
      const response = await route.fetch()
      lostReceipt = await response.json()
      await route.abort('connectionreset')
    })
    try {
      await admin.getByRole('main').getByRole('button', { name: 'Block an Account' }).click()
      await admin.getByLabel('Account ID').fill('cust-002')
      await admin.getByLabel('Reason').fill('Chargeback under review')
      await admin.getByRole('button', { name: 'Block Now' }).click()
      await expect(admin.getByText('No answer from the gateway: outcome unknown')).toBeVisible()
      await expect(admin.getByText(/^cust-002 was blocked/)).toHaveCount(0)
      await shot(admin, '22-block-outcome-unknown')
      expect((await adminCall('GET', '/admin/blocked-accounts')).body.items).toEqual([expect.objectContaining({ subject: 'cust-002' })])
      expect(blockSends).toBe(1)
      await admin.getByRole('main').getByRole('button', { name: 'Send the Identical Request Again', exact: true }).click()
      await expect(admin.getByText(/^cust-002 was blocked: every endpoint that needs a sign-in refuses it until it is unblocked$/)).toBeVisible()
      expect(blockSends).toBe(2)
    } finally {
      lookedUp()
      await admin.unroute('**/admin/blocked-accounts/cust-002')
      await admin.unroute('**/admin/history/admin*')
    }
    expect(lostReceipt.subject).toBe('cust-002')
    const blocks = (await listAll<{ kind: string; target: string }>('/admin/history')).filter((h) => h.kind === 'account.block' && h.target === 'cust-002')
    expect(blocks).toHaveLength(1)
    await blockedList.getByRole('button', { name: 'Unblock cust-002' }).click()
    await dialogButton(admin, 'Unblock').click()
    await expect(admin.getByText(/^cust-002 was unblocked and can use Fetch again$/)).toBeVisible()

    // History names each change in words.
    await go(admin, 'History')
    await expect(main.getByText('Account Blocked').first()).toBeVisible()
    await expect(main.getByText('Account Unblocked').first()).toBeVisible()
    record('blocked-accounts', { event, refused: refused.status, afterRollback: rolledBack.status, stale: staleText, restored: restored.receipts[0], blockTransitions: blocks.length })
  })

  test('a change whose answer is lost stays listed on every page and after signing in again, and is resolved from its exact history record without being sent again', async () => {
    const subject = 'cust-004'
    await go(admin, 'Blocking')
    await admin.route('**/admin/blocked-accounts/*', async (route) => {
      if (route.request().method() !== 'PUT') return route.continue()
      await route.fetch()
      await route.abort('connectionreset')
    })
    await admin.route('**/admin/history/admin*', (route) => route.abort('connectionreset'))
    try {
      await admin.getByRole('main').getByRole('button', { name: 'Block an Account' }).click()
      await admin.getByLabel('Account ID').fill(subject)
      await admin.getByLabel('Reason').fill('lost answer test')
      await admin.getByRole('button', { name: 'Block Now' }).click()
      await expect(admin.getByText('No answer from the gateway: outcome unknown')).toBeVisible()
      const unresolved = admin.getByRole('region', { name: /^(A change has an unknown outcome|Outcome found)$/ })
      await expect(unresolved).toContainText(`Block ${subject}`)
      await expect(unresolved).toContainText('It could not be looked up')
      await admin.unroute('**/admin/blocked-accounts/*')
      await go(admin, 'Overview')
      await expect(unresolved).toContainText(`Block ${subject}`)
      await shot(admin, '42-unknown-outcome-listed')
      const tab = await adminContext.newPage()
      try {
        await tab.goto(adminURL + '/')
        await expect(tab.getByText(`Signed in as ${administrator}`)).toBeAttached()
        await tab.getByRole('button', { name: 'Sign Out' }).click()
        await expect(tab.getByRole('heading', { name: 'Sign in' })).toBeVisible()
      } finally {
        await tab.close()
      }
      await expect(admin.getByText(/^Your session has ended\. Sign in again\./)).toBeVisible({ timeout: 20_000 })
      await signIn(admin, administrator, password)
      await expect(unresolved).toContainText(`Block ${subject}`)
      await admin.unroute('**/admin/history/admin*')
      await unresolved.getByRole('button', { name: /^Check Its Outcome/ }).click()
      await expect(unresolved.getByText(/^Applied: the gateway recorded it at /)).toBeVisible()
      const blocks = (await listAll<{ kind: string; target: string }>('/admin/history')).filter((h) => h.kind === 'account.block' && h.target === subject)
      expect(blocks).toHaveLength(1)
      await unresolved.getByRole('button', { name: /^Dismiss/ }).click()
      await expect(unresolved).toHaveCount(0)
      record('unknown-outcome-register', { subject, blockTransitions: blocks.length })
    } finally {
      await admin.unroute('**/admin/blocked-accounts/*')
      await admin.unroute('**/admin/history/admin*')
    }
    expect((await adminCall('DELETE', `/admin/blocked-accounts/${subject}`, undefined, { 'Idempotency-Key': crypto.randomUUID() })).status).toBe(200)
  })

  test('an address blocked from a request is refused before any service until unblocked, and conditions show on the APIs page', async () => {
    expect((await adjust('ops-01', 1)).status).toBe(200)
    const [seen] = (await adminCall('GET', '/admin/events?subject=ops-01&limit=1')).body.items
    await go(admin, 'Blocking')
    await admin.evaluate((ref) => (window.location.hash = `#/blocking?ref=${ref}`), seen.request_id)
    await admin.getByRole('dialog').getByRole('button', { name: 'Block This Address…' }).click()
    const dialog = admin.getByRole('dialog', { name: 'Block an Address' })
    await expect(dialog.getByLabel('Address or Range')).toHaveValue(seen.client_address)
    await dialog.getByLabel('Reason').fill('Scanning the shop')
    await dialog.getByLabel('Expires', { exact: true }).selectOption('custom')
    await expect(dialog.getByRole('button', { name: 'Block Now' })).toBeDisabled()
    await dialog.getByLabel('Expires', { exact: true }).selectOption('1h')
    await dialog.getByRole('button', { name: 'Block Now' }).click()
    const range = seen.client_address.includes(':') ? `${seen.client_address}/128` : `${seen.client_address}/32`
    const receipt = admin.getByText(`${range} was blocked: every endpoint refuses its requests until`)
    await expect(receipt).toBeVisible()
    await expect(receipt).not.toContainText('it is unblocked')
    const listed = admin.getByRole('region', { name: 'Blocked Address List' }).getByRole('row').filter({ hasText: range })
    await expect(listed).toContainText('Scanning the shop')
    await expect(listed).not.toContainText('Never')
    await shot(admin, '22-address-blocked')

    const refused = await adjust('ops-01', 1)
    expect(refused.status).toBe(403)
    expect(refused.receipts).toHaveLength(0)
    expect((await adminCall('GET', '/admin/events?limit=1')).body.items[0]).toMatchObject({ code: 'address_blocked', client_address: seen.client_address })
    await listed.getByRole('button', { name: `Unblock ${range}` }).click()
    await dialogButton(admin, 'Unblock').click()
    await expect(admin.getByText(`${range} was unblocked; its requests are checked as usual again`)).toBeVisible()

    const views = admin.getByRole('group', { name: 'Show Blocked' })
    await views.getByRole('button', { name: 'Accounts' }).click()
    await views.getByRole('button', { name: 'Addresses' }).click()
    await expect(admin.getByRole('heading', { name: 'Blocked Addresses' })).toBeVisible()
    await expect(dialog).toHaveCount(0)
    const held = gate()
    const blocks = (url: URL) => url.pathname.startsWith('/admin/blocked-addresses/')
    await admin.route(blocks, async (route) => {
      if (route.request().method() === 'PUT') await held.wait
      await route.continue()
    })
    try {
      await admin.getByRole('button', { name: 'Block an Address' }).click()
      await dialog.getByLabel('Address or Range').fill('not-an-address')
      await dialog.getByLabel('Reason').fill('Refused after leaving')
      await dialog.getByRole('button', { name: 'Block Now' }).click()
      await views.getByRole('button', { name: 'Accounts' }).click()
      held.open()
      const missed = admin.getByRole('region', { name: 'A change was refused after you left its page' })
      await expect(missed).toContainText('Not applied: the gateway refused it.')
      await missed.getByRole('button', { name: /^Dismiss/ }).click()
      await expect(missed).toHaveCount(0)
    } finally {
      held.open()
      await admin.unroute(blocks)
    }
    expect((await adjust('ops-01', -2)).status).toBe(200)

    // An endpoint with conditions, once in force, shows them on the APIs page.
    const document = (await adminCall('GET', '/admin/policy')).body.document
    const plain = document.operations.find((operation: { id: string }) => operation.id === 'inventory.categories')
    document.operations.push({ ...plain, id: 'inventory.categories-v2', access: 'deny', when: { hosts: ['*.example.com'], headers: [{ name: 'X-Version', value: '2' }] } })
    await stage(admin, { text: JSON.stringify(document) })
    await activate(admin, 600)
    await resolve(admin, 'confirm')
    await go(admin, 'APIs')
    await expect(admin.getByRole('main').getByText('Only for host *.example.com and header X-Version: 2')).toBeVisible()
    record('address-block', { range, refused: refused.status })
  })
})
