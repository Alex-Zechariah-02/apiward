// The outcome register's state: the changes listed until their outcome is
// known, each result found, the request of each listed change and of each answered
// draft save, and each draft change withdrawn or read as gone kept until sign-out, and the words for a gateway answer.

import { useCallback, useMemo, useRef, useState } from 'react'
import { committedAnyway, describe, type MutationRequest, type Reply } from '../shared/api'
import { committedMessage, refusedMessage } from '../shared/messages'
import type { Checked, Found, OutcomeRegister, Phase, Settled, Unresolved } from '../shared/register'

// transitionOf names the transition the gateway records a keyed request
// under: the administrator's name and the request key.
function transitionOf(admin: string, request: MutationRequest): string {
  return `admin:${admin}:${request.key}`
}

// unsettledText says what a gateway answer that left the outcome unknown means.
export function unsettledText(code: string): string {
  return `The gateway answered ${code}, which does not say whether this change was applied.`
}

// storedDraft is the draft change a successful draft save answered with: its
// receipt names the ID, also when the gateway could not read the record back.
function storedDraft(body: unknown): number | undefined {
  if (typeof body !== 'object' || body === null || !('receipt' in body)) return undefined
  const receipt = body.receipt
  if (typeof receipt !== 'object' || receipt === null || !('candidate' in receipt)) return undefined
  return typeof receipt.candidate === 'number' ? receipt.candidate : undefined
}

// settlement says what a definite answer to a tracked change means.
export function settlement(reply: Extract<Reply<unknown>, { kind: 'ok' | 'refused' }>): Settled {
  if (reply.kind === 'ok') {
    const candidate = storedDraft(reply.body)
    if (candidate === undefined) return { tone: 'ok', text: 'Applied: the gateway answered with its receipt.' }
    return { tone: 'ok', text: `Applied: saved as draft change ${candidate}.`, candidate }
  }
  const code = reply.outcome?.reason ?? reply.error
  if (committedAnyway(reply)) {
    const words = committedMessage(code)
    return { tone: 'pending', text: `${words.title}. ${words.action} (${code})`, candidate: reply.outcome?.candidate }
  }
  const words = refusedMessage(code)
  return { tone: 'refused', text: `Not applied: the gateway refused it. ${words.title}. ${words.action} (${code})` }
}

// withdrawal is the draft change that request withdraws, or undefined for another request.
function withdrawal(request: MutationRequest): number | undefined {
  const id = request.method === 'DELETE' ? /^\/admin\/candidates\/(\d+)$/.exec(request.path)?.[1] : undefined
  return id === undefined ? undefined : Number(id)
}

// ended adds the draft change that request withdrew, once result says that it did.
function ended(withdrawn: ReadonlySet<number>, request: MutationRequest, result: Settled): ReadonlySet<number> {
  const id = withdrawal(request)
  return id === undefined || result.tone === 'refused' ? withdrawn : new Set(withdrawn).add(id)
}

// answered is the gateway's answer that left a change's outcome unknown, when one arrived.
export function answered(phase: Phase): string | undefined {
  return phase.kind === 'sending' ? undefined : phase.code
}

// Ledger is the register's state: the listed changes, each result found in
// this lifetime by transition, and the requests an editor can match to its
// document: each change listed with no answer its view showed, and each draft
// save whose view showed the draft change it stored. A result outlives its dismissed entry, so a later
// unknown answer to the same request never lists the change as open again, and
// an editor can still learn what a dismissed change stored, unless that draft
// change was read as withdrawn since.
interface Ledger {
  items: Unresolved[]
  known: ReadonlyMap<string, Settled>
  requests: ReadonlyMap<string, MutationRequest>
  withdrawn: ReadonlySet<number>
}

const blank: Ledger = { items: [], known: new Map(), requests: new Map(), withdrawn: new Set() }

// learn adds result for id unless a result is already known: the first is final.
function learn(known: ReadonlyMap<string, Settled>, id: string, result: Settled): ReadonlyMap<string, Settled> {
  return known.has(id) ? known : new Map(known).set(id, result)
}

// useOutcomeRegister keeps the changes whose answer was lost, and the
// refusals that arrived after their view was left, for the signed-in
// administrator, in this page's memory only. A new sign-in by the same
// administrator, after the session ended, still sees them; signing out
// clears them. Clearing also starts a new lifetime: a request sent before
// it, whose answer arrives later, can neither list itself again nor settle
// anything, even when the same administrator has signed in again since.
// The list has no maximum: each entry is a change the administrator made by
// hand, and dropping one would hide a change that may have been applied.
// Every phase change goes through list, check or resolve, and a settled
// phase is final. Each update reads the latest state, because an answer
// arrives through the register a view held when it sent the request.
export function useOutcomeRegister(admin: string | null): OutcomeRegister & { clear: () => void } {
  const [ledger, setLedger] = useState<Ledger>(blank)
  const lifetime = useRef(0)
  const current = useCallback(() => lifetime.current, [])
  // list puts request in phase, in place of an earlier entry for the same
  // transition, and keeps the time the first entry was sent.
  const list = useCallback(
    (request: MutationRequest, since: number, phase: Phase) => {
      if (!admin || since !== lifetime.current) return
      const id = transitionOf(admin, request)
      setLedger((state) => {
        if (state.known.has(id)) return state
        const sentAt = state.items.find((item) => item.id === id)?.sentAt ?? new Date()
        const items = [...state.items.filter((item) => item.id !== id), { id, admin, label: describe(request), request, sentAt, phase }]
        const requests = phase.kind === 'sending' ? state.requests : new Map(state.requests).set(id, request)
        if (phase.kind !== 'settled') return { ...state, items, requests }
        return { items, known: learn(state.known, id, phase.result), requests, withdrawn: ended(state.withdrawn, request, phase.result) }
      })
    },
    [admin],
  )
  const track = useCallback((request: MutationRequest, since: number) => list(request, since, { kind: 'sending' }), [list])
  const add = useCallback(
    (request: MutationRequest, since: number, reply: Reply<unknown>) => {
      if (reply.kind === 'refused' || reply.kind === 'ok') list(request, since, { kind: 'settled', result: settlement(reply), answered: true })
      else if (reply.kind === 'unknown' && reply.code !== undefined) {
        list(request, since, { kind: 'open', code: reply.code, checked: { at: new Date(), text: unsettledText(reply.code) } })
      } else list(request, since, { kind: 'open' })
    },
    [list],
  )
  const find = useCallback(
    (match: (request: MutationRequest) => boolean) =>
      ledger.items.find((item) => item.admin === admin && item.phase.kind !== 'settled' && match(item.request)),
    [ledger.items, admin],
  )
  const check = useCallback((id: string, checked: Checked) => {
    setLedger((state) => ({
      ...state,
      items: state.items.map((item) => (item.id === id && item.phase.kind === 'open' ? { ...item, phase: { ...item.phase, checked } } : item)),
    }))
  }, [])
  const resolve = useCallback((id: string, result: Settled) => {
    setLedger((state) => {
      if (state.known.has(id)) return state
      const items = state.items.map((item) =>
        item.id === id ? { ...item, phase: { kind: 'settled' as const, result, answered: false, code: answered(item.phase) } } : item,
      )
      const request = state.items.find((item) => item.id === id)?.request
      return { ...state, items, known: learn(state.known, id, result), withdrawn: request ? ended(state.withdrawn, request, result) : state.withdrawn }
    })
  }, [])
  const forget = useCallback((id: string) => setLedger((state) => ({ ...state, items: state.items.filter((item) => item.id !== id) })), [])
  // A definite answer received in a view settles the change there, where the
  // answer is shown: it is no longer listed, and every view that waits on the
  // same request (the Designer after a resend from Changes) learns its result.
  // The request of a save that stored a draft change is kept, so the Designer
  // counts a draft of the same document as saved.
  const settle = useCallback(
    (request: MutationRequest, since: number, reply: Reply<unknown>) => {
      if (!admin || since !== lifetime.current) return
      const id = transitionOf(admin, request)
      setLedger((state) => {
        const items = state.items.filter((item) => item.id !== id)
        if (reply.kind !== 'ok' && reply.kind !== 'refused') return { ...state, items }
        const result = settlement(reply)
        const requests = result.candidate === undefined ? state.requests : new Map(state.requests).set(id, request)
        return { items, known: learn(state.known, id, result), requests, withdrawn: ended(state.withdrawn, request, result) }
      })
    },
    [admin],
  )
  const result = useCallback(
    (request: MutationRequest) => (admin && request.key !== undefined ? ledger.known.get(transitionOf(admin, request)) : undefined),
    [admin, ledger.known],
  )
  const results = useCallback(
    (match: (request: MutationRequest) => boolean) => {
      const found: Found[] = []
      for (const [id, request] of ledger.requests) {
        const known = ledger.known.get(id)
        const gone = known?.candidate !== undefined && ledger.withdrawn.has(known.candidate)
        if (admin && known && !gone && id === transitionOf(admin, request) && match(request)) found.push({ request, result: known })
      }
      return found
    },
    [admin, ledger.requests, ledger.known, ledger.withdrawn],
  )
  const withdraw = useCallback((candidate: number) => {
    setLedger((state) => (state.withdrawn.has(candidate) ? state : { ...state, withdrawn: new Set(state.withdrawn).add(candidate) }))
  }, [])
  const gone = useCallback((candidate: number) => ledger.withdrawn.has(candidate), [ledger.withdrawn])
  const clear = useCallback(() => {
    lifetime.current++
    setLedger(blank)
  }, [])
  return useMemo(
    () => ({ items: ledger.items, lifetime: current, track, add, settle, find, check, resolve, forget, result, results, withdraw, gone, clear }),
    [ledger.items, current, track, add, settle, find, check, resolve, forget, result, results, withdraw, gone, clear],
  )
}
