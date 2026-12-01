// Shared Dashboard hooks and signed-in context: scoped server reads, paged
// lists, polling with inactivity pause, serialized mutations and gateway state.

import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react'
import type { Admin } from './http'
import type { MutationRequest, Outcome, Permission, Reply, Status } from './api'
import { decodePage, type Decoder } from './decode'
import type { Handoff, View } from '../app/views'

function sameDeps(a: unknown[], b: unknown[]): boolean {
  return a.length === b.length && a.every((value, i) => Object.is(value, b[i]))
}

// useResource loads one server read when the view opens and on refresh. A
// newer load or leaving the view aborts the older one, so an earlier answer
// can never replace a later one. It also keeps the last successful answer
// and when it arrived, so a view can go on showing it, marked with its age,
// after a later read fails. Reply and retained success are tagged with their
// deps scope, so changing deps hides the previous scope's answer during the
// first render instead of waiting for a passive effect.
export function useResource<T>(load: ((signal: AbortSignal) => Promise<Reply<T>>) | null, deps: unknown[]) {
  const enabled = load !== null
  const [state, setState] = useState<{
    scope: unknown[]
    reply: Reply<T> | null
    last: { body: T; at: Date; mono: number; date?: number } | null
    loading: boolean
  }>({ scope: deps, reply: null, last: null, loading: enabled })
  const [tick, setTick] = useState(0)

  useEffect(() => {
    if (!load) {
      setState({ scope: deps, reply: null, last: null, loading: false })
      return
    }
    const controller = new AbortController()
    setState((prev) => (sameDeps(prev.scope, deps) ? { ...prev, loading: true } : { scope: deps, reply: null, last: null, loading: true }))
    load(controller.signal).then((r) => {
      if (controller.signal.aborted || r.kind === 'aborted') return
      setState((prev) => ({
        scope: deps,
        reply: r,
        last: r.kind === 'ok' ? { body: r.body, at: new Date(), mono: performance.now(), date: r.date } : sameDeps(prev.scope, deps) ? prev.last : null,
        loading: false,
      }))
    })
    return () => controller.abort()
  }, [enabled, ...deps, tick])

  const match = enabled && sameDeps(state.scope, deps)
  const reply = match ? state.reply : null
  const last = match ? state.last : null
  const loading = enabled ? (match ? state.loading : true) : false
  return { reply, last, loading, failed: reply !== null && reply.kind !== 'ok', refresh: () => setTick((t) => t + 1) }
}

export type Resource<T> = ReturnType<typeof useResource<T>>

// useRereadWhen rereads a resource each time key changes after the first
// render. Unlike a change of the resource's deps, it keeps the last answer
// shown until the new one arrives.
export function useRereadWhen(key: unknown, refresh: () => void) {
  const seen = useRef(key)
  useEffect(() => {
    if (Object.is(seen.current, key)) return
    seen.current = key
    refresh()
  }, [key])
}

// usePaged keeps a growing list read with the server's cursor. A change of
// path (another filter or order) empties the list until its first page
// arrives: rows read for one question are never shown as the answer to
// another. current says the rows belong to path.
export function usePaged<T>(admin: Admin, path: string, decodeItem: Decoder<T>, deps: unknown[]) {
  const [items, setItems] = useState<T[]>([])
  const [next, setNext] = useState<string | undefined>(undefined)
  const [current, setCurrent] = useState(false)
  const [paging, setPaging] = useState(false)
  // pageProblem is the answer of a later page that could not be read.
  const [pageProblem, setPageProblem] = useState<Reply<unknown> | null>(null)
  // first counts first-page reads, so a later page that arrives after a
  // refresh is not appended to the new list.
  const first = useRef(0)
  const pageDecoder = decodePage(decodeItem)
  const resource = useResource((signal) => admin.get(path, pageDecoder, signal), deps)
  useEffect(() => {
    first.current++
    setPageProblem(null)
    if (resource.reply?.kind === 'ok') {
      setItems(resource.reply.body.items)
      setNext(resource.reply.body.next)
      setCurrent(true)
    }
  }, [resource.reply])
  // Declared after the effect above, so when an answer for the old path and
  // the new path arrive in one render, the list still ends empty.
  useEffect(() => {
    first.current++
    setItems([])
    setNext(undefined)
    setCurrent(false)
  }, [path])

  // read appends up to pages further pages, stopping at the end of the list,
  // at a failed read or when a refresh starts a new list. The caller bounds
  // pages; the reads run one after another, never side by side.
  async function read(pages: number) {
    let cursor = next
    const list = first.current
    const separator = path.includes('?') ? '&' : '?'
    setPaging(true)
    setPageProblem(null)
    for (let page = 0; cursor && page < pages; page++) {
      const reply = await admin.get(`${path}${separator}after=${encodeURIComponent(cursor)}`, pageDecoder)
      if (list !== first.current) break
      if (reply.kind !== 'ok') {
        if (reply.kind !== 'aborted') setPageProblem(reply)
        break
      }
      setItems((current) => [...current, ...reply.body.items])
      cursor = reply.body.next
      setNext(cursor)
    }
    setPaging(false)
  }

  return { ...resource, items, next, current, paging, pageProblem, more: () => read(1), rest: (pages: number) => read(pages) }
}

// Every read renews the administrator's session, so a page left open would
// stay signed in until the session's lifetime ends. Background reads
// therefore pause after this long without keyboard, pointer or touch input,
// and resume at the next input; while a trial or temporary rule is active
// they go on regardless.
const inactiveAfterMs = 10 * 60_000
let lastInput = Date.now()
for (const type of ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart']) {
  window.addEventListener(type, () => (lastInput = Date.now()), { capture: true, passive: true })
}

export function inactive(): boolean {
  return Date.now() - lastInput >= inactiveAfterMs
}

// liveMs is how often a visible page rereads what it shows: every second,
// so administrators never act on figures several seconds old. Each read is
// a small JSON answer from the admin listener; the 10-minute inactivity
// pause above still stops them on an unattended page.
export const liveMs = 1_000

// usePoll rereads every ms while the page is visible (ms null: no timer),
// and at once whenever the page becomes visible again, so a tab coming back
// to the front never goes on showing what it read before it was hidden.
// Unless keepAwake (a trial or temporary rule is active), it skips its reads
// while the page is inactive.
export function usePoll(refresh: () => void, ms: number | null, keepAwake: boolean) {
  const latest = useRef(refresh)
  latest.current = refresh
  const awake = useRef(keepAwake)
  awake.current = keepAwake
  useEffect(() => {
    const due = () => document.visibilityState === 'visible' && (awake.current || !inactive())
    const onVisible = () => {
      if (due()) latest.current()
    }
    document.addEventListener('visibilitychange', onVisible)
    const timer = ms === null ? undefined : setInterval(onVisible, ms)
    return () => {
      clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [ms])
}

type Phase<T> =
  | { state: 'idle' }
  | { state: 'pending'; request: MutationRequest }
  | { state: 'replied'; request: MutationRequest; reply: Reply<T> }

// useMutation sends one state-changing request at a time, so a double click
// cannot send two changes whose answers race. The result is the
// server's reply only; after any definite reply the view rereads its data.
// An unanswered request stays "outcome unknown" until the administrator
// refreshes or deliberately resends the identical request, and one that
// carries a request key is also listed on every page until its outcome is
// known (Outcomes). A refusal that arrives after its view was left is listed
// there too, because the view that would have shown it is gone. run resolves
// with the reply (nothing when another request was already in flight), also
// after the view was left.
export function useMutation<T = Outcome>(admin: Admin, decode: Decoder<T>, onSettled: () => void) {
  const [phase, setPhase] = useState<Phase<T>>({ state: 'idle' })
  const busy = useRef(false)
  const shown = useRef(true)
  const outcomes = useContext(Outcomes)
  useEffect(() => {
    shown.current = true
    return () => {
      shown.current = false
    }
  }, [])

  async function run(request: MutationRequest): Promise<Reply<T> | undefined> {
    // One change at a time per view: a double click never sends the same change twice.
    if (busy.current) return undefined
    busy.current = true
    setPhase({ state: 'pending', request })
    // The register's lifetime is taken when the request is sent: if the
    // administrator signs out before the answer arrives, the answer belongs
    // to a page state that no longer exists and changes nothing on screen.
    const since = outcomes?.lifetime()
    const reply = await admin.send(request, decode)
    busy.current = false
    if (outcomes && since !== outcomes.lifetime()) return reply
    setPhase({ state: 'replied', request, reply })
    if (outcomes && since !== undefined && request.key !== undefined) {
      if (reply.kind === 'unknown') outcomes.add(request, since)
      else if (reply.kind === 'refused' && !shown.current) outcomes.add(request, since, reply)
      else if (reply.kind === 'ok' || reply.kind === 'refused') outcomes.settle(request, since)
    }
    if (reply.kind !== 'unknown') onSettled()
    return reply
  }

  return {
    phase,
    pending: phase.state === 'pending',
    run,
    clear: () => setPhase({ state: 'idle' }),
  }
}

export type Mutation<T> = ReturnType<typeof useMutation<T>>

// Unresolved is a change that was sent but got no answer, or whose refusal
// arrived after its view was left. It is kept in this page's memory only,
// never in browser storage.
export interface Unresolved {
  // id is the transition the gateway records it under.
  id: string
  admin: string
  label: string
  request: MutationRequest
  sentAt: Date
  // answered says the gateway did answer, after the view was left.
  answered?: boolean
  // checked is the latest look-up that could not settle it.
  checked?: { at: Date; text: string }
  settled?: { tone: 'ok' | 'pending' | 'refused'; text: ReactNode }
}

export interface OutcomeRegister {
  items: Unresolved[]
  // lifetime changes each time the register is cleared by signing out. A
  // request records it when sent and passes it back with its answer, so an
  // answer from before the clear is ignored.
  lifetime(): number
  // add lists a change with no answer, or with the refusal its view missed.
  add(request: MutationRequest, since: number, refusal?: Reply<unknown>): void
  // settle drops a change whose view received a definite answer.
  settle(request: MutationRequest, since: number): void
  update(id: string, change: Partial<Unresolved>): void
  forget(id: string): void
}

export const Outcomes = createContext<OutcomeRegister | null>(null)

// Gateway is the gateway's status as read by the signed-in shell. It is
// reread on sign-in, on every change of view, after each change a view
// makes, when a deadline it shows passes, and every second (liveMs).
export interface Gateway extends Resource<Status> {
  // facts is the last status read successfully, kept while later reads fail.
  facts?: Status
  // version changes when the facts change or someone asks for a reread, so
  // reads that depend on the status run again then, not at every poll.
  version: number
  // critical says a trial or temporary rule is active, as last read.
  critical: boolean
}

export const GatewayState = createContext<Gateway | null>(null)

export function useGatewayState(): Gateway {
  const state = useContext(GatewayState)
  if (!state) throw new Error('useGatewayState outside the signed-in shell')
  return state
}

// Navigate opens a view from a part of the page that is not a view itself,
// such as the header's search.
export const Navigate = createContext<((view: View, handoff?: Handoff) => void) | null>(null)

// Can gives parts of the page that are not views, such as the header's search
// and account links, the signed-in administrator's permissions. Like a view's
// can(), it only decides what to offer; the server decides what is allowed.
export const Can = createContext<(permission: Permission) => boolean>(() => false)
