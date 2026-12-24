// The request drawer: one request's facts and checks, opened from every
// request row, from the top search and from its own address.

import { expect, test } from '@playwright/test'
import { adminURL } from './env'
import { drawer, drawerFact, openLink, send, type RequestRecord } from './drawer'
import { go, nav, record, shot } from './pages'
import { admin, finish, open, ready } from './setup'
import { full } from './times'

let anonymous: RequestRecord
let refused: RequestRecord

test.describe.serial('request drawer', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
    anonymous = await send('/reports/summary')
    refused = await send('/reports/sales', 'cust-001')
  })

  test.afterAll(finish)

  test('an Overview row opens its request in a drawer at its own address, with the facts the gateway recorded', async () => {
    expect(anonymous).toMatchObject({ decision: 'refused', status: 401, subject: null })
    await go(admin, 'Overview')
    const row = admin.getByRole('region', { name: 'Recent Refusals' }).getByRole('row').filter({ hasText: anonymous.request_id.slice(0, 8) })
    await expect(row).toContainText('Refused · 401')
    await openLink(admin, anonymous.request_id).click()
    expect(admin.url()).toBe(`${adminURL}/#/overview?ref=${anonymous.request_id}`)
    const d = drawer(admin)
    await expect(d.getByRole('heading', { name: 'GET /reports/summary' })).toBeVisible()
    await expect(d.locator('dt')).toHaveText(['Time', 'Method and Path', 'Response', 'Policy Version', 'Account', 'Client Address', 'Reason', 'Ref'])
    const time = drawerFact(admin, 'Time').locator('time')
    await expect(time).toHaveText(full)
    await expect(time).toHaveAttribute('datetime', anonymous.time)
    await expect(drawerFact(admin, 'Method and Path')).toContainText('GET /reports/summary')
    await expect(drawerFact(admin, 'Response')).toContainText('Refused · 401')
    const versionMatch = /^r(\d+)/.exec(anonymous.generation)
    if (!versionMatch) throw new Error(`unexpected generation: ${anonymous.generation}`)
    await expect(drawerFact(admin, 'Policy Version')).toContainText(`Version ${versionMatch[1]}`)
    await expect(drawerFact(admin, 'Policy Version')).toContainText(anonymous.generation)
    await expect(drawerFact(admin, 'Account')).toHaveText('None (no token)')
    await expect(drawerFact(admin, 'Client Address').locator('code')).toHaveText(anonymous.client_address)
    const checks = d.getByRole('list', { name: "The gateway's checks, in order" })
    await expect(checks.getByRole('listitem').filter({ hasText: 'Route' })).toContainText('Passed')
    await expect(checks.getByRole('listitem').filter({ hasText: 'Sign-In' })).toContainText('Refused Here')
    await expect(checks.getByRole('listitem').filter({ hasText: 'Role' })).toContainText('Not Reached')
    await expect(drawerFact(admin, 'Reason')).toContainText('Not Signed In or Token Not Accepted')
    await expect(drawerFact(admin, 'Reason')).toContainText('unauthenticated')
    await expect(drawerFact(admin, 'Ref')).toContainText(anonymous.request_id)
    await expect(drawerFact(admin, 'Ref').getByRole('button', { name: 'Copy Ref' })).toBeVisible()
    await shot(admin, '60-drawer-overview')
    await admin.keyboard.press('Escape')
    await expect(drawer(admin)).toHaveCount(0)
  })

  test('Back closes the drawer, a reload or a pasted address opens it, and Escape or Close return focus to the row', async () => {
    if (await drawer(admin).isVisible()) await admin.keyboard.press('Escape')
    await go(admin, 'Overview')
    const link = openLink(admin, anonymous.request_id)
    await link.click()
    await expect(drawer(admin)).toBeVisible()
    await admin.goBack()
    await expect(drawer(admin)).toHaveCount(0)
    expect(admin.url()).toBe(`${adminURL}/#/overview`)
    await expect(link).toBeFocused()

    await link.click()
    await expect(drawer(admin)).toBeVisible()
    await drawer(admin).getByRole('button', { name: 'Close', exact: true }).click()
    await expect(drawer(admin)).toHaveCount(0)
    await expect(link).toBeFocused()
    expect(admin.url()).toBe(`${adminURL}/#/overview`)

    // By keyboard: Enter on the row's link opens it, Escape closes it.
    await link.focus()
    await admin.keyboard.press('Enter')
    await expect(drawer(admin)).toBeVisible()
    await admin.keyboard.press('Escape')
    await expect(drawer(admin)).toHaveCount(0)
    await expect(link).toBeFocused()

    // A pasted address, and a reload of it, show the page with the drawer open.
    await admin.goto(`${adminURL}/#/live-traffic?ref=${refused.request_id}`)
    await expect(admin.getByRole('heading', { level: 1, name: 'Live Traffic' })).toBeVisible()
    await expect(drawer(admin).getByRole('heading', { name: 'GET /reports/sales' })).toBeVisible()
    await admin.reload()
    await expect(drawer(admin).getByRole('heading', { name: 'GET /reports/sales' })).toBeVisible()
    await expect(drawerFact(admin, 'Response')).toContainText('Refused · 403')
    await drawer(admin).getByRole('button', { name: 'Close', exact: true }).click()
    await expect(drawer(admin)).toHaveCount(0)
    expect(admin.url()).toBe(`${adminURL}/#/live-traffic`)
  })

  test('Live Traffic and Security Log rows open the drawer; the stream keeps running beneath it without taking focus', async () => {
    await go(admin, 'Live Traffic')
    const stream = admin.getByRole('region', { name: /^Request Stream/ })
    await expect(stream.getByRole('status')).toHaveText('Live')
    const allowed = await send('/reports/sales', 'ops-01')
    await expect(stream.getByRole('row').filter({ hasText: allowed.request_id.slice(0, 8) })).toContainText('Allowed · 200')
    await openLink(admin, allowed.request_id).click()
    expect(admin.url()).toBe(`${adminURL}/#/live-traffic?ref=${allowed.request_id}`)
    await expect(drawerFact(admin, 'Response')).toContainText('Allowed · 200')
    await expect(drawerFact(admin, 'Account')).toContainText('ops-01')
    const checks = drawer(admin).getByRole('list', { name: "The gateway's checks, in order" })
    await expect(checks.getByRole('listitem').filter({ hasText: 'Forward' })).toContainText('Passed')
    const focused = () => admin.evaluate(() => !!document.activeElement?.closest('dialog'))
    expect(await focused()).toBe(true)
    const later = await send('/reports/sales', 'ops-01')
    // The new row arrives behind the open drawer and leaves focus where it was.
    await expect(stream.getByRole('row').filter({ hasText: later.request_id.slice(0, 8) })).toBeAttached()
    expect(await focused()).toBe(true)
    await admin.keyboard.press('Escape')
    await expect(stream.getByRole('row').filter({ hasText: later.request_id.slice(0, 8) })).toBeVisible()

    await go(admin, 'Security Log')
    await admin.getByRole('main').getByLabel('Account', { exact: true }).fill('cust-001')
    // The log writer is asynchronous: search until the record is there.
    await expect(async () => {
      await admin.getByRole('button', { name: 'Search', exact: true }).click()
      await expect(openLink(admin, refused.request_id)).toBeVisible({ timeout: 1000 })
    }).toPass()
    await openLink(admin, refused.request_id).click()
    expect(admin.url()).toBe(`${adminURL}/#/security-log?ref=${refused.request_id}`)
    await expect(drawerFact(admin, 'Response')).toContainText('Refused · 403')
    await admin.goBack()
    await expect(drawer(admin)).toHaveCount(0)
    await expect(openLink(admin, refused.request_id)).toBeFocused()
  })

  test('the top search opens a Ref over the current page, and a Ref not found says what was searched', async () => {
    await go(admin, 'Versions')
    const search = admin.getByRole('searchbox', { name: 'Search', exact: true })
    await search.fill(refused.request_id)
    await search.press('Enter')
    expect(admin.url()).toBe(`${adminURL}/#/versions?ref=${refused.request_id}`)
    await expect(admin.getByRole('heading', { level: 1, name: 'Versions' })).toBeVisible()
    await expect(drawer(admin).getByRole('heading', { name: 'GET /reports/sales' })).toBeVisible()
    await admin.keyboard.press('Escape')
    await expect(search).toBeFocused()

    const missing = '0'.repeat(32)
    await search.fill(missing)
    await search.press('Enter')
    const d = drawer(admin)
    await expect(d.getByRole('heading', { name: 'No Request with This Ref' })).toBeVisible()
    await expect(d).toContainText(missing)
    await expect(d).toContainText('Searched the latest 10,000 requests since the gateway started, then the Security Log files the gateway still holds.')
    await shot(admin, '61-drawer-not-found')
    await admin.keyboard.press('Escape')
  })

  test('the top search asks whether an ID that fits both forms is an account or an endpoint, and the Security Log searches the chosen field', async () => {
    const search = admin.getByRole('searchbox', { name: 'Search', exact: true })
    const main = admin.getByRole('main')
    const account = main.getByLabel('Account', { exact: true })
    const endpoint = main.getByLabel('Endpoint', { exact: true })
    const heading = admin.getByRole('heading', { level: 1, name: 'Security Log' })
    for (const [value, choice, field, other] of [
      ['alice.smith', 'Search as Account', account, endpoint],
      ['orders-list', 'Search as Endpoint', endpoint, account],
    ] as const) {
      await go(admin, 'Overview')
      await search.fill(value)
      await search.press('Enter')
      await expect(admin.getByRole('status').filter({ hasText: `“${value}” can be an account or an endpoint.` })).toBeVisible()
      await expect(heading).toHaveCount(0)
      await shot(admin, `62-search-choice-${value}`)
      await admin.getByRole('group', { name: 'Search the Security Log By' }).getByRole('button', { name: choice, exact: true }).click()
      await expect(heading).toBeVisible()
      await expect(field).toHaveValue(value)
      await expect(other).toHaveValue('')
    }
    await go(admin, 'Overview')
    await search.fill('cust@example')
    await search.press('Enter')
    await expect(heading).toBeVisible()
    await expect(account).toHaveValue('cust@example')
  })

  test('rows show the short outcome and status on one line at 1280 px, and the old Request Lookup address opens the Overview', async () => {
    await admin.setViewportSize({ width: 1280, height: 860 })
    await go(admin, 'Overview')
    const results = admin.getByRole('region', { name: 'Recent Refusals' }).locator('tbody td.result')
    expect(await results.count()).toBeGreaterThan(0)
    const lines: number[] = []
    for (const cell of await results.all()) {
      await expect(cell).toHaveText(/^(Allowed|Refused|Gateway Error|Outcome Unknown) · \d{3}$/)
      lines.push(await cell.evaluate((td) => td.firstElementChild!.getClientRects().length))
    }
    expect(lines.every((n) => n === 1)).toBe(true)
    const height = await admin.getByRole('region', { name: 'Recent Refusals' }).locator('tbody tr').first().evaluate((tr) => tr.getBoundingClientRect().height)
    expect(height).toBeLessThan(56)
    record('request-row', { width: 1280, height })

    await admin.evaluate(() => (window.location.hash = '#/request-lookup'))
    await expect(admin).toHaveTitle('Overview – Fetch Gateway')
    await expect(nav(admin, 'Request Lookup')).toHaveCount(0)
  })

  test('a public allowed request shows Not Applicable for Sign-In and Role in the drawer', async () => {
    const publicRequest = await send('/inventory/merchants')
    expect(publicRequest).toMatchObject({ decision: 'allowed', status: 200, subject: null })
    expect(typeof publicRequest.version).toBe('number')
    await admin.goto(`${adminURL}/#/live-traffic?ref=${publicRequest.request_id}`)
    const d = drawer(admin)
    await expect(d.getByRole('heading', { name: 'GET /inventory/merchants' })).toBeVisible()
    await expect(drawerFact(admin, 'Policy Version')).toContainText(`Version ${publicRequest.version}`)
    const checks = d.getByRole('list', { name: "The gateway's checks, in order" })
    await expect(checks.getByRole('listitem').filter({ hasText: 'Route' })).toContainText('Passed')
    await expect(checks.getByRole('listitem').filter({ hasText: 'Sign-In' })).toContainText('Not Applicable')
    await expect(checks.getByRole('listitem').filter({ hasText: 'Role' })).toContainText('Not Applicable')
    await expect(checks.getByRole('listitem').filter({ hasText: 'Record' })).toContainText('Passed')
    await expect(checks.getByRole('listitem').filter({ hasText: 'Forward' })).toContainText('Passed')
    await admin.keyboard.press('Escape')
    await expect(drawer(admin)).toHaveCount(0)
  })

  test('a legacy allowed record, a module refusal and a preflight show accurate check labels', async () => {
    const base = {
      time: anonymous.time, method: 'GET', path: '/inventory/merchants', operation: 'inventory.merchants',
      api: 'inventory', subject: null, roles: [], client_address: anonymous.client_address,
      generation: anonymous.generation, version: 1, temporary_rules: [], duration_ms: 1.2,
    }
    const legacyId = '11111111111111111111111111111111'
    const modId = '22222222222222222222222222222222'
    const preId = '33333333333333333333333333333333'
    const busyId = '44444444444444444444444444444444'
    const fullId = '55555555555555555555555555555555'
    const items = [
      { ...base, request_id: legacyId, decision: 'allowed', status: 200, stage: 'forward', code: null, checks: null },
      { ...base, request_id: modId, decision: 'refused', status: 429, stage: 'permit', code: 'overloaded',
        checks: { ingress: 'PASS', route: 'PASS', access: 'PASS', token: 'NA', blocked: 'NA', role: 'NA', rate: 'NE', validation: 'NE', record: 'NE' },
        modules: Object.assign(Object.create(null), { ['__proto__']: 'REJECT' }) },
      { ...base, request_id: busyId, operation: null, api: null, decision: 'refused', status: 503, stage: 'validation', code: 'overloaded',
        checks: { ingress: 'REJECT', route: 'NE', access: 'NE', token: 'NE', blocked: 'NE', role: 'NE', rate: 'NE', validation: 'NE', record: 'NE' } },
      { ...base, request_id: fullId, decision: 'refused', status: 503, stage: 'record', code: 'upstream_busy',
        checks: { ingress: 'PASS', route: 'PASS', access: 'PASS', token: 'NA', blocked: 'NA', role: 'NA', rate: 'PASS', validation: 'PASS', record: 'REJECT' },
        modules: { quota: 'PASS' } },
      { ...base, request_id: preId, method: 'OPTIONS', decision: 'allowed', status: 204, stage: 'route', code: 'cors_preflight',
        checks: { ingress: 'PASS', route: 'PASS', access: 'NE', token: 'NE', blocked: 'NE', role: 'NE', rate: 'NE', validation: 'NE', record: 'NE' } },
    ]
    const logRoute = '**/admin/security-log*'
    const eventsRoute = '**/admin/events?ref=*'
    await admin.route(logRoute, (route) => {
      const url = new URL(route.request().url())
      const ref = url.searchParams.get('ref')
      const matched = ref ? items.filter((item) => item.request_id === ref) : items
      return route.fulfill({
        status: 200, contentType: 'application/json',
        body: JSON.stringify({ items: matched, next: null, complete: true, files_searched: ['audit.log'], files_missing: [], unreadable_lines: 0 }),
      })
    })
    await admin.route(eventsRoute, (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ items: [], next: null }) }),
    )
    try {
      await go(admin, 'Security Log')
      await admin.getByRole('button', { name: 'Search', exact: true }).click()
      const row = (id: string) => admin.getByRole('main').getByRole('row').filter({ hasText: id.slice(0, 8) })
      await expect(row(legacyId)).toContainText('Not Recorded')
      await expect(row(legacyId)).not.toContainText('All Passed')
      await expect(row(modId)).toContainText('Module __proto__')
      await expect(row(preId)).toContainText('Preflight Answered')
      await expect(row(preId)).not.toContainText('All Passed')
      await expect(row(preId).getByRole('img')).toHaveAttribute('aria-label', 'Preflight answered at Route')
      await openLink(admin, legacyId).click()
      const checks = drawer(admin).getByRole('list', { name: "The gateway's checks, in order" })
      await expect(checks.getByRole('listitem').filter({ hasText: 'Route' })).toContainText('Not Recorded')
      await expect(checks.getByRole('listitem').filter({ hasText: 'Forward' })).toContainText('Not Recorded')
      await expect(drawerFact(admin, 'Reason')).toHaveText('None (check results were not recorded)')
      await admin.keyboard.press('Escape')
      await openLink(admin, modId).click()
      await expect(drawer(admin)).toContainText('Stopped by extension module __proto__.')
      await expect(drawerFact(admin, 'Reason')).toHaveText('overloaded')
      await expect(drawer(admin)).not.toContainText('Gateway Busy')
      await admin.keyboard.press('Escape')
      for (const [id, reason] of [[busyId, 'Gateway Busy; Request Not Sent overloaded'], [fullId, 'Service Busy; Request Not Sent upstream_busy']]) {
        await openLink(admin, id).click()
        await expect(drawerFact(admin, 'Reason')).toHaveText(reason)
        await admin.keyboard.press('Escape')
      }
      await openLink(admin, preId).click()
      await expect(drawer(admin)).toContainText('Browser Preflight Answered')
      await expect(drawer(admin)).not.toContainText('Forwarded to the service')
      await admin.keyboard.press('Escape')
    } finally {
      await admin.unroute(logRoute)
      await admin.unroute(eventsRoute)
    }
  })
})
