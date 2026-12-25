// A Security Log search whose next page starts in a file the gateway has
// evicted since: the page says so in the shared refusal layout, keeps the rows
// it has read, and a new search works. The log here is two small files, and a
// file stands where the archive folder would be, so the oldest is evicted soon.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { writeFileSync } from 'node:fs'
import { expect, test } from '@playwright/test'
import { raw, siteURL } from './env'
import { go, moreDetail } from './pages'
import { admin, adminCall, demo, finish, open, ready } from './setup'

// refuse sends count requests without a token: the gateway refuses and records each.
// Each call has its own client address: the log only counts the refusals of one
// address past 60 in a minute.
let round = 1
async function refuse(count: number) {
  const address = `127.0.0.${++round}`
  const replies = await Promise.all(Array.from({ length: count }, () => raw('GET', siteURL + '/reports/summary', {}, undefined, address)))
  expect(replies.map((reply) => reply.status)).toEqual(replies.map(() => 401))
}

test.describe.serial('evicted log files', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await demo.stop()
    const blocked = demo.path('blocked')
    writeFileSync(blocked, '')
    demo.configure({ audit_max_bytes: 128 << 10, audit_max_files: 2, audit_archive: blocked, audit_compress: false })
    await demo.start()
    await ready()
  })

  test.afterAll(finish)

  test('a search that goes on in an evicted file says the file is gone, and a new search works', async () => {
    // More than one page (50 rows), so the search stops with older rows left.
    for (let page = 0; page < 4; page++) await refuse(20)
    await go(admin, 'Security Log')
    await admin.getByLabel('Decision', { exact: true }).selectOption('refused')
    const answer = admin.waitForResponse((reply) => new URL(reply.url()).pathname === '/admin/security-log')
    await admin.getByRole('button', { name: 'Search', exact: true }).click()
    const next: string = (await (await answer).json()).next
    expect(next).toBeTruthy()
    const rows = admin.getByRole('heading', { name: '50 requests', exact: true })
    await expect(rows).toBeVisible()

    await expect(async () => {
      await refuse(20)
      const page = await adminCall('GET', `/admin/security-log?decision=refused&after=${encodeURIComponent(next)}`)
      expect(page.status).toBe(410)
    }).toPass({ timeout: 120_000, intervals: [0] })

    await admin.getByRole('button', { name: 'Show Older', exact: true }).click()
    const problem = admin.getByRole('alert').filter({ hasText: 'The security log file this search stopped in is no longer there' })
    await expect(problem).toContainText('The gateway deleted it to make room, or it was moved away. Start the search again from the newest records.')
    await expect(moreDetail(problem, 'Error code')).toHaveText('cursor_gone')
    await expect(moreDetail(problem, 'HTTP status')).toHaveText('410')
    await expect(rows).toBeVisible()

    await admin.getByRole('button', { name: 'Search', exact: true }).click()
    await expect(problem).toHaveCount(0)
    await expect(rows).toBeVisible()
  })
})
