// What an idle page reads by itself, on a stopped clock.
// The file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { adminURL } from './env'
import { go, record } from './pages'
import { rounds } from './rounds'
import { adminContext, finish, open, ready } from './setup'

// seconds holds two whole periods of the slower reads.
const seconds = 10

// idleReads is what an untouched page on view reads in that time.
async function idleReads(view: string) {
  const page = await adminContext.newPage()
  try {
    await page.clock.install()
    await page.goto(adminURL + '/#/overview')
    await go(page, view)
    return await rounds(page, seconds)
  } finally {
    await page.close()
  }
}

test.describe('Idle pages', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('a policy view rereads only the status, once a second', async () => {
    const reads = await idleReads('Changes')
    expect(reads).toEqual(Array(seconds).fill('/admin/status'))
    record('idle-changes', { reads: reads.length, seconds })
  })

  test('the Overview rereads its figures each second and its logged reads every 5 seconds, and nothing more', async () => {
    const reads = await idleReads('Overview')
    // Each read of the alerts and the Policy Timeline is a security-log record.
    const expected = { '/admin/status': seconds, '/admin/traffic': seconds, '/admin/events': seconds, '/admin/alerts': seconds / 5, '/admin/history': seconds / 5 }
    const counts: Record<string, number> = {}
    for (const path of reads) counts[path] = (counts[path] ?? 0) + 1
    expect(counts).toEqual(expected)
    record('idle-overview', { counts, seconds })
  })
})
