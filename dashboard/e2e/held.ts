// Requests held before they reach the gateway, so only the page can end them:
// held marks the page when the page itself aborts one, and aborted waits for
// that mark.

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

export const aborted = (page: Page) => expect(page.locator('html')).toHaveAttribute('data-aborted', /.+/, { timeout: 10_000 })
