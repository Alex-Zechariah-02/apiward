// The requests the suites send beside the browser: Admin API calls in a page's
// session, and data-plane calls with the receipts they leave.

import type { BrowserContext } from '@playwright/test'
import { adminURL, raw, siteURL, type Demo } from './env'
import * as json from '../../../fetch/e2e/json'

// ask calls the Admin API with the context's session cookie. A change also
// carries the session's CSRF token, and fails when no session can be read.
export async function ask(context: BrowserContext, method: string, path: string, body?: unknown, headers: Record<string, string> = {}) {
  let guard: Record<string, string> = {}
  if (method !== 'GET') {
    const session = await context.request.get(adminURL + '/admin/session')
    if (!session.ok()) throw new Error(`session read failed with ${session.status()}`)
    guard = { Origin: adminURL, 'X-CSRF-Token': json.text(await session.json(), 'csrf_token') }
  }
  const reply = await context.request.fetch(adminURL + path, { method, headers: { ...guard, ...headers }, data: body })
  const text = await reply.text()
  return { status: reply.status(), etag: reply.headers()['etag'], body: text ? JSON.parse(text) : undefined }
}

// send makes one data-plane request with a bearer token, as an ordinary API
// client would, and returns the answer with the receipts service recorded for it.
export async function send(demo: Demo, token: string, service: string, method: string, path: string, body?: unknown) {
  const since = (await demo.receipts(service)).length
  const headers: Record<string, string> = { Authorization: `Bearer ${token}` }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const reply = await raw(method, siteURL + path, headers, body === undefined ? undefined : JSON.stringify(body))
  return { status: reply.status, body: reply.body, receipts: (await demo.receipts(service)).slice(since) }
}
