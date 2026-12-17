// Requests held before they reach the gateway, so only the page can end them:
// held marks the page when the page itself aborts one, and aborted waits for
// that mark. gate and lookups hold a test's own requests until it releases them.

import { expect, type Page } from '@playwright/test'

// held keeps every request matching pattern from reaching the gateway, marks
// the page when the page aborts one, then has the page send one.
export async function held(page: Page, pattern: RegExp, send: () => Promise<void>) {
  await page.route(pattern, () => new Promise<void>(() => {}))
  await page.evaluate((source) => {
    const match = new RegExp(source)
    const fetch = window.fetch
    document.documentElement.removeAttribute('data-aborted')
    window.fetch = (input, init) => {
      if (match.test(String(input))) init?.signal?.addEventListener('abort', () => document.documentElement.setAttribute('data-aborted', String(input)))
      return fetch(input, init)
    }
  }, pattern.source)
  const sent = page.waitForEvent('request', (request) => pattern.test(request.url()))
  await send()
  await sent
}

// gate holds whoever waits on it until open is called.
export function gate(): { wait: Promise<void>; open: () => void } {
  let open = () => {}
  const wait = new Promise<void>((resolve) => (open = resolve))
  return { wait, open }
}

// lookups holds the page's History look-ups of changes until the function it
// returns is called, so a resend can be sent while the outcome is unknown.
export async function lookups(page: Page): Promise<() => void> {
  const history = gate()
  await page.route('**/admin/history/admin*', async (route) => {
    await history.wait
    await route.continue()
  })
  return history.open
}

export const aborted = (page: Page) => expect(page.locator('html')).toHaveAttribute('data-aborted', /.+/, { timeout: 10_000 })
