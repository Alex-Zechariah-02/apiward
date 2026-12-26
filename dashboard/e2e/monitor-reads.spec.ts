// What the monitor pages read and keep: traffic figures slower to read than
// the refresh, a request decided before the stream subscribes, a block on the
// Policy Timeline, the Getting Started guide after a change that keeps the
// version, Close after leaving a request and coming back, an interval chosen
// on the chart while the bars move on, a log search the gateway is busy for,
// and what a log search says of its filters and of every page it has read.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { drawer, drawerFact, openLink, send } from './drawer'
import { gate } from './held'
import { go, nav } from './pages'
import { admin, adminCall, finish, open, ready, status, summary } from './setup'

test.describe.serial('monitor reads', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('traffic figures slower to read than the one-second refresh still arrive', async () => {
    await go(admin, 'Changes')
    const held = gate()
    let reads = 0
    await admin.route(/\/admin\/traffic\?/, async (route) => {
      reads++
      await held.wait
      await route.continue()
    })
    const statusRead = () => admin.waitForResponse((reply) => new URL(reply.url()).pathname === '/admin/status')
    try {
      const first = admin.waitForRequest(/\/admin\/traffic\?/)
      // go() waits for every read to finish, so the view is opened by hand.
      await nav(admin, 'Live Traffic').click()
      await first
      // The page rereads its status and its traffic at the same pace. The first status read can
      // belong to opening the view, and the third shows that a refresh due with the second was sent.
      await statusRead()
      await statusRead()
      await statusRead()
      expect(reads).toBe(1)
    } finally {
      held.open()
    }
    await expect(admin.getByRole('heading', { name: 'Traffic', exact: true })).toBeVisible()
    await admin.unrouteAll({ behavior: 'ignoreErrors' })
  })

  test('a refusal by an extension module keeps its own code beside a gateway refusal with the same code', async () => {
    await go(admin, 'Changes')
    await admin.route(/\/admin\/traffic\?/, async (route) => {
      const reply = await route.fetch()
      const body = await reply.json()
      const refusal_reasons = [{ code: 'overloaded', count: 5 }, { code: 'overloaded', module: 'quota', count: 3 }]
      const top_refused = [{ kind: 'account', id: 'cust-002', refused: 3, latest_code: 'overloaded', module: 'quota' }]
      await route.fulfill({ response: reply, json: { ...body, refused: 8, refusal_reasons, top_refused } })
    })
    await go(admin, 'Live Traffic')
    const lines = admin.getByRole('main').getByRole('listitem')
    await expect(lines.filter({ hasText: 'Gateway Busy; Request Not Sent' })).toHaveText(/5$/)
    await expect(lines.filter({ hasText: /^overloaded \(Module quota\)/ })).toHaveText(/3$/)
    await expect(admin.getByRole('list', { name: 'Most Refused Accounts and Addresses' })).toContainText('overloaded (Module quota)')
    await admin.unrouteAll({ behavior: 'ignoreErrors' })
  })

  test('a request decided after the first read and before the stream subscribes still shows on Live Traffic', async () => {
    await go(admin, 'Changes')
    const held = gate()
    await admin.route('**/admin/events/stream', async (route) => {
      await held.wait
      await route.continue()
    })
    const first = admin.waitForResponse((reply) => reply.url().includes('/admin/events?limit=50'))
    await go(admin, 'Live Traffic')
    await first
    const missed = await send('/reports/sales', 'cust-001')
    held.open()
    const stream = admin.getByRole('region', { name: /^Request Stream/ })
    await expect(stream.getByRole('status')).toHaveText('Live')
    await expect(stream.getByRole('row').filter({ hasText: missed.request_id.slice(0, 8) })).toBeVisible()
    await admin.unroute('**/admin/events/stream')
  })

  test('the Policy Timeline shows a block, which moves only the change marker of the gateway status', async () => {
    await go(admin, 'Overview')
    const timeline = admin.getByRole('main').getByRole('region', { name: 'Policy Timeline' })
    await expect(timeline.getByRole('listitem').first()).toBeVisible()
    const before = await status()
    const blocked = await adminCall('PUT', '/admin/blocked-accounts/cust-002', { reason: 'Timeline check' }, { 'Idempotency-Key': crypto.randomUUID() })
    expect(blocked.status).toBe(200)
    const after = await status()
    expect({ ...after, changes: before.changes }).toEqual(before)
    expect(after.changes).not.toBe(before.changes)
    await expect(timeline.getByRole('listitem').first()).toContainText('Blocked')
  })

  test('the Getting Started guide rereads its steps when the gateway state changes and the version stays', async () => {
    // The gateway lists no trial until a temporary rule changes its state; the trial then listed has not ended.
    let trialed = false
    await admin.route(/\/admin\/activations\?limit=1$/, async (route) => {
      const response = await route.fetch()
      const page = await response.json()
      const items = trialed ? page.items.map(({ disposition: _ended, ...rest }: { disposition?: string }) => rest) : []
      await route.fulfill({ response, json: { ...page, items } })
    })
    await go(admin, 'Changes')
    await go(admin, 'Overview')
    const guide = admin.getByRole('main').locator('details.getting-started')
    await expect(guide.locator('summary')).toHaveText('Getting Started · 1 of 3 done')
    const before = await status()
    trialed = true
    const rules = await adminCall('GET', '/admin/overrides')
    const added = await adminCall(
      'POST',
      '/admin/overrides',
      { type: 'containment', control: 'operation', operation: 'orders.all', expires_in_seconds: 300 },
      { 'If-Match': rules.etag ?? '', 'Idempotency-Key': crypto.randomUUID() },
    )
    expect(added.status).toBe(201)
    expect((await status()).revision).toBe(before.revision)
    await expect(guide.locator('summary')).toHaveText('Getting Started · 2 of 3 done')
    const removed = await adminCall('DELETE', `/admin/overrides/${added.body.override}`, undefined, { 'Idempotency-Key': crypto.randomUUID() })
    expect(removed.status).toBe(200)
    await admin.unrouteAll({ behavior: 'ignoreErrors' })
  })

  test('Close after following a link away and coming back returns to the page the request was opened over', async () => {
    const item = await send('/reports/sales', 'cust-001')
    await go(admin, 'Live Traffic')
    await go(admin, 'Overview')
    await openLink(admin, item.request_id).click()
    await drawerFact(admin, 'Method and Path').getByRole('link').click()
    await expect(admin.getByRole('heading', { level: 1, name: 'Policy' })).toBeVisible()
    await admin.goBack()
    await expect(drawerFact(admin, 'Response')).toBeVisible()
    await drawer(admin).getByRole('button', { name: 'Close', exact: true }).click()
    await expect(drawer(admin)).toHaveCount(0)
    await expect(admin.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible()
    await admin.goBack()
    await expect(admin.getByRole('heading', { level: 1, name: 'Live Traffic' })).toBeVisible()
  })

  test('an interval chosen with the arrow keys stays chosen as the chart moves on', async () => {
    await summary('cust-001')
    await go(admin, 'Live Traffic')
    const chart = admin.getByRole('group', { name: 'Requests allowed and refused over the window' })
    await admin.mouse.move(0, 0)
    await chart.focus()
    for (let step = 0; step < 5; step++) await chart.press('ArrowLeft')
    const chosen = chart.getByRole('status').getByText(/ – /)
    const before = await chosen.innerText()
    // The one-minute window moves on by a bar each second.
    const start = admin.getByRole('figure').getByText(/^\d\d:\d\d:\d\d$/).first()
    const first = await start.innerText()
    await expect(start).not.toHaveText(first, { timeout: 10_000 })
    await expect(chosen).toHaveText(before)
  })

  // searchBusy opens the Security Log and searches while the gateway answers the first busy searches as it answers a
  // second one at a time, naming wait seconds. It returns the times the searches were sent.
  async function searchBusy(busy: number, wait = 1): Promise<number[]> {
    await go(admin, 'Security Log')
    const form = admin.getByRole('search', { name: 'Search the Security Log' })
    await form.getByLabel('Decision').selectOption('allowed')
    const search = form.getByRole('button', { name: 'Search', exact: true })
    await expect(search).toBeEnabled()
    const sent: number[] = []
    await admin.route('**/admin/security-log?**', async (route) => {
      sent.push(Date.now())
      if (sent.length > busy) return route.continue()
      return route.fulfill({ status: 503, headers: { 'Retry-After': String(wait) }, json: { error: 'busy' } })
    })
    await search.click()
    return sent
  }
  const results = () => admin.getByRole('heading', { level: 2, name: /^\d+ requests?$/ })
  const busyNotice = () => admin.getByText('The gateway is busy')

  test('a log search the gateway is busy for runs again after the wait it names', async () => {
    const sent = await searchBusy(1)
    await expect(results()).toBeVisible()
    await expect(busyNotice()).toHaveCount(0)
    expect(sent).toHaveLength(2)
    expect(sent[1] - sent[0]).toBeGreaterThanOrEqual(1_000)
    await admin.unrouteAll({ behavior: 'ignoreErrors' })
  })

  test('a log search the gateway stays busy for says so and stops asking', async () => {
    await go(admin, 'Overview')
    const sent = await searchBusy(Infinity)
    await expect(busyNotice()).toBeVisible()
    await expect(results()).toHaveCount(0)
    expect(sent).toHaveLength(3)
    await admin.waitForTimeout(1_500)
    expect(sent).toHaveLength(3)
    await admin.unrouteAll({ behavior: 'ignoreErrors' })
  })

  test('a log search refused for longer than five seconds says so at once', async () => {
    await go(admin, 'Overview')
    const sent = await searchBusy(Infinity, 6)
    await expect(busyNotice()).toBeVisible({ timeout: 5_000 })
    expect(sent).toHaveLength(1)
    await admin.unrouteAll({ behavior: 'ignoreErrors' })
  })

  test('a log export and an older page follow the search on screen, and its gaps stay named across pages', async () => {
    await summary('cust-001')
    await summary('cust-001')
    const items: unknown[] = (await adminCall('GET', '/admin/events?limit=2')).body.items
    expect(items).toHaveLength(2)
    await admin.route('**/admin/security-log?**', (route) => {
      const older = new URL(route.request().url()).searchParams.has('after')
      const page = older
        ? { items: items.slice(1), next: null, files_searched: ['audit.1.log'], unreadable_lines: 0 }
        : { items: items.slice(0, 1), next: 'older', files_searched: ['audit.log'], unreadable_lines: 2 }
      return route.fulfill({ json: { ...page, complete: false, files_missing: [] } })
    })
    await go(admin, 'Security Log')
    const form = admin.getByRole('search', { name: 'Search the Security Log' })
    await form.getByLabel('Decision').selectOption('allowed')
    await form.getByRole('button', { name: 'Search', exact: true }).click()
    await expect(admin.getByRole('heading', { level: 2, name: '1 request', exact: true })).toBeVisible()
    const main = admin.getByRole('main')
    const link = form.getByRole('link', { name: 'Export CSV', exact: true })
    const older = main.getByRole('button', { name: 'Show Older', exact: true })
    await expect(link).toHaveAttribute('href', '/admin/security-log?decision=allowed&format=csv')
    await expect(main.getByText('Older records remain.', { exact: false })).toBeVisible()

    // An account typed and not searched for: no export and no older page may answer without it.
    await form.getByLabel('Account').fill('cust-002')
    await expect(form.getByText('The filters changed since the last search', { exact: false })).toBeVisible()
    for (const name of ['Export CSV', 'Export JSON']) {
      await expect(form.getByRole('link', { name, exact: true })).toHaveCount(0)
      await expect(form.getByRole('button', { name, exact: true })).toBeDisabled()
    }
    await expect(older).toBeDisabled()
    await form.getByLabel('Account').fill('')
    await expect(link).toBeVisible()

    await older.click()
    await expect(admin.getByRole('heading', { level: 2, name: '2 requests', exact: true })).toBeVisible()
    const coverage = main.getByText(/^Searched /)
    await expect(coverage).toContainText('Searched audit.log, audit.1.log.')
    await expect(coverage).toContainText('2 damaged lines could not be read.')
    await expect(coverage).toContainText('The search is not complete: part of the log could not be searched.')
    await expect(coverage).not.toContainText('Older records remain')
    await admin.unrouteAll({ behavior: 'ignoreErrors' })
  })
})
