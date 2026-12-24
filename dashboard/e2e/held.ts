// Requests held before they reach the gateway, so only the page can end them:
// held waits for the page itself to abort one. gate and lookups hold a test's
// own requests until it releases them. lose stores a save and loses its answer,
// and strand also holds what the page does next to learn its outcome.

import { expect, type Page } from '@playwright/test'
import type { refusalReasons } from '../src/shared/contract'
import { administrator } from './env'

// held keeps every request matching pattern from reaching the gateway and has
// the page send one. The function it returns waits until the page aborts one,
// then gives the page its own fetch back.
export async function held(page: Page, pattern: RegExp, send: () => Promise<void>): Promise<() => Promise<void>> {
  await page.route(pattern, () => new Promise<void>(() => {}))
  const restore = await page.evaluateHandle((source) => {
    const match = new RegExp(source)
    const fetch = window.fetch
    window.fetch = (input, init) => {
      if (match.test(String(input))) init?.signal?.addEventListener('abort', () => document.documentElement.setAttribute('data-aborted', String(input)))
      return fetch(input, init)
    }
    return () => {
      window.fetch = fetch
      document.documentElement.removeAttribute('data-aborted')
    }
  }, pattern.source)
  const sent = page.waitForEvent('request', (request) => pattern.test(request.url()))
  await send()
  await sent
  return async () => {
    try {
      await expect(page.locator('html')).toHaveAttribute('data-aborted', /.+/, { timeout: 10_000 })
    } finally {
      await restore.evaluate((run) => run())
    }
  }
}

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

// lose stores the first draft save and loses its answer; later saves are answered. History cannot be read, so the
// lost answer stays unknown. keys collects each save's request key.
export async function lose(page: Page, keys: string[] = []) {
  await page.route('**/admin/history/admin*', (route) => route.abort('connectionreset'))
  await page.route('**/admin/candidates', async (route) => {
    if (route.request().method() !== 'POST') return route.continue()
    keys.push(route.request().headers()['idempotency-key'] ?? '')
    if (keys.length > 1) return route.continue()
    await route.fetch()
    return route.abort('failed')
  })
}

// refusal is the gateway's answer to a change it refused under key.
export function refusal(key: string | undefined, reason: (typeof refusalReasons)[number]) {
  return { transition_id: `admin:${administrator}:${key}`, outcome: 'rejected', reason }
}

// strand stores the first draft save and loses its answer, holds the History
// look-ups until find is called, and holds the resend until refuse is called:
// the gateway then cannot read its record. end releases both and ends it.
export async function strand(page: Page) {
  const find = await lookups(page)
  const resend = gate()
  const keys: string[] = []
  await page.route('**/admin/candidates', async (route) => {
    if (route.request().method() !== 'POST') return route.continue()
    const key = route.request().headers()['idempotency-key'] ?? ''
    keys.push(key)
    if (keys.length === 1) {
      await route.fetch()
      return route.abort('failed')
    }
    await resend.wait
    return route.fulfill({ status: 503, json: refusal(key, 'STORE_ERROR') })
  })
  const end = async () => {
    find()
    resend.open()
    await restore(page)
  }
  return { keys, find, refuse: resend.open, end }
}

// restore ends lose and strand.
export async function restore(page: Page) {
  await page.unroute('**/admin/candidates')
  await page.unroute('**/admin/history/admin*')
}
