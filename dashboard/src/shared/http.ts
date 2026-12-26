// Calls to the protected Admin API. The dashboard is served by the admin
// listener itself, so every call is same-origin: the browser sends the
// HttpOnly session cookie and the Origin header, and this module adds the
// CSRF token to state-changing calls.

import { unstoredReasons, writeTimeoutMs, type UnstoredReason } from './contract'
import { committedAnyway, type MutationRequest, type Reply } from './api'
import { decodeRefusal, decodeSession, type Decoder } from './decode'
import { inexactIn } from './json'

// Outlasts the Admin API's write limit by 5 seconds, so an answer the gateway
// can still send is never reported as missing.
const timeoutMs = writeTimeoutMs + 5_000

// A refused read whose answer names a short wait is asked again after it, at
// most rereads times: the gateway runs one security log search at a time, and
// a search this page cancelled a moment ago can still hold the place.
const rereads = 2
const longestWait = 5 // seconds; a longer wait is the reader's to see

export interface Admin {
  get<T>(path: string, decode: Decoder<T>, signal?: AbortSignal): Promise<Reply<T>>
  send<T>(request: MutationRequest, decode: Decoder<T>): Promise<Reply<T>>
  ask<T>(question: Question, decode: Decoder<T>, signal: AbortSignal): Promise<Reply<T>>
  // check asks whether the browser still holds this session, and signs out when it does not.
  check(): Promise<void>
}

// Question is a POST the gateway marks as changing nothing: an access check, a
// temporary-rule validation or an impact preview. Aborting one loses no
// change, so only these paths take a signal; a state-changing send never does.
export interface Question {
  path: '/admin/access-check' | '/admin/overrides/validate' | `/admin/candidates/${number}/impact`
  body?: unknown
  ifMatch?: string
}

const unencodable: Reply<never> = { kind: 'unknown', message: 'the request body could not be encoded as JSON' }

// sent holds each keyed request once sent: sending the same request again is a resend.
const sent = new WeakSet<MutationRequest>()

// unstored are the rejection reasons the gateway gives without storing a
// disposition under the request key: a store failure, a gateway not ready,
// or a security log that refused the change's first record.
const unstored = new Set<string>(unstoredReasons)

// undecided keeps a keyed change unresolved unless its answer settles it: a
// success, a committed receipt, or a rejection the gateway stored under the
// key. A first send's refusal also settles it, except a store failure, which
// may follow a commit, and a 5xx that names no outcome. A resend may follow
// an applied earlier send of the same key and can be refused before the
// gateway looks the key up, so only a stored rejection settles it: a new key
// could apply the change twice.
function undecided<T>(reply: Reply<T>, resend: boolean): Reply<T> {
  if (reply.kind !== 'refused' || committedAnyway(reply)) return reply
  const code = reply.outcome?.reason ?? reply.error
  const rejected = reply.outcome?.outcome === 'rejected'
  if (rejected && !unstored.has(code.toUpperCase())) return reply
  const first = rejected ? code.toUpperCase() !== ('STORE_ERROR' satisfies UnstoredReason) : reply.status < 500
  if (first && !resend) return reply
  return { kind: 'unknown', message: `the gateway answered HTTP ${reply.status} ${code}`, code }
}

// newKey returns a fresh Idempotency-Key (16 to 64 of A-Z a-z 0-9 _ -).
export function newKey(): string {
  return crypto.randomUUID()
}

// adminClient makes calls with one session's CSRF token. A 401 usually means
// the session has ended, but a password change also answers 401 for a wrong
// current password while the session goes on. So after a 401 the gateway is
// asked whether the session is still live; only a 401 to that question, or a
// live session with another CSRF token (this browser signed in again in
// another tab, replacing it), calls signedOut, and the dashboard drops
// everything it shows. A change refused with 403 asks too: a replaced session
// answers reads, and refuses this page's CSRF token. A re-read that gets
// no answer leaves the session alone: the gateway may be briefly unreachable. Several calls in flight
// can all meet the end of one session; it ends once, so the notice made from
// what the dashboard knew at that moment is not replaced by a later, emptier one.
export function adminClient(csrf: string, signedOut: () => void): Admin {
  let ended = false
  // checking is the check on its way, shared by everything that asks meanwhile.
  let checking: Promise<void> | null = null
  function check(): Promise<void> {
    checking ??= verify().finally(() => {
      checking = null
    })
    return checking
  }

  async function verify() {
    const session = await request('GET', '/admin/session', decodeSession)
    const replaced = session.kind === 'ok' && session.body.csrf_token !== csrf
    if (!ended && (replaced || (session.kind === 'refused' && session.status === 401))) {
      ended = true
      signedOut()
    }
  }

  async function call<T>(method: string, path: string, decode: Decoder<T>, init: RequestInit, signal?: AbortSignal): Promise<Reply<T>> {
    const reply = await request(method, path, decode, init, signal)
    if (reply.kind === 'refused' && (reply.status === 401 || (reply.status === 403 && method !== 'GET'))) await check()
    return reply
  }

  async function read<T>(path: string, decode: Decoder<T>, signal?: AbortSignal): Promise<Reply<T>> {
    for (let left = rereads; ; left--) {
      const reply = await call('GET', path, decode, {}, signal)
      if (left === 0 || reply.kind !== 'refused' || reply.wait === undefined || reply.wait > longestWait) return reply
      await pause(reply.wait * 1000, signal)
      if (signal?.aborted) return { kind: 'aborted' }
    }
  }

  // prepare carries the CSRF token and the body; null when the body cannot be encoded as JSON.
  function prepare(r: { body?: unknown; rawBody?: string; ifMatch?: string; key?: string }): RequestInit | null {
    const headers: Record<string, string> = { 'X-CSRF-Token': csrf }
    if (r.ifMatch !== undefined) headers['If-Match'] = r.ifMatch
    if (r.key !== undefined) headers['Idempotency-Key'] = r.key
    const init: RequestInit = { headers }
    if (r.rawBody !== undefined) {
      headers['Content-Type'] = 'application/json'
      init.body = r.rawBody
      return init
    }
    if (r.body === undefined) return init
    let encoded: string | undefined
    try {
      encoded = JSON.stringify(r.body)
    } catch {
      return null
    }
    if (encoded === undefined) return null
    headers['Content-Type'] = 'application/json'
    init.body = encoded
    return init
  }

  return {
    check,
    get: read,
    send: async (r, decode) => {
      const init = prepare(r)
      if (!init) return unencodable
      if (r.key === undefined) return call(r.method, r.path, decode, init)
      const resend = sent.has(r)
      sent.add(r)
      return undecided(await call(r.method, r.path, decode, init), resend)
    },
    ask: (q, decode, signal) => {
      const init = prepare(q)
      return init ? call('POST', q.path, decode, init, signal) : Promise.resolve(unencodable)
    },
  }
}

// pause resolves after ms, or as soon as signal aborts.
function pause(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(done, ms)
    function done() {
      clearTimeout(timer)
      signal?.removeEventListener('abort', done)
      resolve()
    }
    signal?.addEventListener('abort', done)
  })
}

// request performs one call without a session token: sign-in, enrolment and
// session checks use it directly.
export async function request<T>(
  method: string,
  path: string,
  decode: Decoder<T>,
  init: RequestInit = {},
  signal?: AbortSignal,
): Promise<Reply<T>> {
  const limit = AbortSignal.timeout(timeoutMs)
  let response: Response
  try {
    response = await fetch(path, {
      ...init,
      method,
      // Only this origin's cookie, never a stored answer, never a redirect:
      // the Admin API answers every call itself.
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      signal: signal ? AbortSignal.any([signal, limit]) : limit,
    })
  } catch {
    if (signal?.aborted) return { kind: 'aborted' }
    const reason = limit.aborted ? `no answer within ${timeoutMs / 1000} seconds` : 'the server could not be reached'
    return { kind: 'unknown', message: reason }
  }

  const etag = response.headers.get('ETag')
  let body: unknown = undefined
  let inexact: string | undefined
  if (response.status !== 204) {
    try {
      // The text gets one look at its numbers: JSON.parse rounds long ones without a word.
      const text = await response.text()
      body = JSON.parse(text)
      inexact = inexactIn(text)
    } catch {
      if (signal?.aborted) return { kind: 'aborted' }
      if (!response.ok) {
        return { kind: 'refused', status: response.status, error: `http_${response.status}`, etag }
      }
      // A cut-off success answer says nothing reliable about the outcome.
      return { kind: 'unknown', message: `unreadable answer (HTTP ${response.status})` }
    }
  }
  if (response.ok) {
    const parsed = decode(body)
    if (!parsed.ok) {
      return { kind: 'unknown', message: `unexpected answer shape (HTTP ${response.status})` }
    }
    const date = Date.parse(response.headers.get('Date') ?? '')
    return { kind: 'ok', status: response.status, body: parsed.value, etag, date: Number.isNaN(date) ? undefined : date, ...(inexact === undefined ? {} : { inexact }) }
  }

  const wait = response.headers.get('Retry-After') ?? ''
  return { ...decodeRefusal(body, response.status, etag), ...(/^\d+$/.test(wait) ? { wait: Number(wait) } : {}) }
}
