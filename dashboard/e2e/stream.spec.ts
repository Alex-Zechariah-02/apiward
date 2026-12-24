// The live request stream on a new installation: a lost connection is told, and
// requests after the reconnect still arrive.

import { expect, test } from '@playwright/test'
import { administrator, adminURL, raw, siteURL } from './env'
import { launch } from './launch'
import { enrol, go, record, signIn } from './pages'

const password = 'controlled live stream password 42'

test('a live stream reconnect discloses the gap and still receives later requests', async ({ browser }) => {
  const run = await launch(password)
  const page = await (await run.context(browser)).newPage()
  let resume: () => void = () => {}
  try {
    await page.goto(adminURL + '/')
    await enrol(page, administrator, run.enrolment, password)
    await signIn(page, administrator, password)
    let connections = 0
    let retryStarted: () => void = () => {}
    const retrying = new Promise<void>((resolve) => { retryStarted = resolve })
    const released = new Promise<void>((resolve) => { resume = resolve })
    // A transport-only EOF triggers native EventSource auto-reconnect. No
    // request event is fabricated; the retry goes to the real protected stream.
    await page.route('**/admin/events/stream', async (route) => {
      connections++
      if (connections === 1) {
        await route.fulfill({ status: 200, contentType: 'text/event-stream', body: 'retry: 100\n: controlled EOF\n\n' })
      } else {
        retryStarted()
        await released
        await route.continue()
      }
    })
    await go(page, 'Live Traffic')
    const stream = page.getByRole('region', { name: /^Request Stream/ })
    await expect(page.getByText(/events may have been missed/i)).toHaveCount(0)
    await retrying
    // This independent request occurs while the reconnect is held. No policy exists:
    // this request is recorded, refused and absent from every service receipt.
    const missed = await raw('GET', siteURL + '/orders')
    const missedRef = String(missed.headers['x-request-id'])
    expect(missed.status).toBe(503)
    for (const count of Object.values(await run.demo.counts())) expect(count).toBe(0)
    resume()
    await expect(stream.getByRole('status')).toHaveText('Live', { timeout: 20_000 })
    const later = await raw('GET', siteURL + '/orders')
    const laterRef = String(later.headers['x-request-id'])
    await expect(stream.getByRole('row').filter({ hasText: laterRef.slice(0, 8) })).toBeVisible()
    await expect(stream.getByRole('row').filter({ hasText: missedRef.slice(0, 8) })).toHaveCount(0)
    await expect(page.getByText(/events may have been missed/i)).toBeVisible()
    record('stream-reconnect-gap', { connections, missed: missedRef, later: laterRef })
  } finally {
    resume()
    await run.end(page)
  }
})
