// Counts what a page reads by itself, on a clock the test drives: elapsed time
// on a busy host changes nothing in the count.

import { expect, type Page } from '@playwright/test'

// rounds stops the page's clock, lets it run seconds one at a time, each only
// after every read of the one before was answered, and returns the paths read.
// The page's clock must be installed.
export async function rounds(page: Page, seconds: number): Promise<string[]> {
  const started: string[] = []
  let open = 0
  const start = (url: string) => {
    open++
    started.push(new URL(url).pathname)
  }
  page.on('request', (request) => start(request.url()))
  page.on('requestfinished', () => open--)
  page.on('requestfailed', () => open--)
  let markers = 0
  // The page has seen every earlier answer once a later request of its own is answered too.
  const settled = async () => {
    await expect.poll(() => open).toBeLessThanOrEqual(0)
    await page.evaluate((path) => fetch(path).then((reply) => reply.text()), `/marker-${++markers}`)
    await expect.poll(() => open).toBeLessThanOrEqual(0)
  }
  // Time moves on by itself until it is stopped at a moment still ahead.
  await page.clock.pauseAt((await page.evaluate(() => Date.now())) + 5_000)
  await settled()
  open = 0
  const from = started.length
  for (let second = 0; second < seconds; second++) {
    await page.clock.runFor(1_000)
    await settled()
  }
  return started.slice(from).filter((path) => !path.startsWith('/marker-'))
}
