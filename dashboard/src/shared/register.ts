// The register of administrative changes whose outcome the Dashboard does not
// know yet: the shape every page reads and the context that carries it.

import { createContext, type ReactNode } from 'react'
import type { MutationRequest, Reply } from './api'

// Settled is a definite result: its tone, the words that report it, and the
// draft change a committed draft save stored, when the answer named it.
export interface Settled {
  tone: 'ok' | 'pending' | 'refused'
  text: ReactNode
  candidate?: number
}

// Checked is a look-up or resend that could not settle a change, and when it ran.
export interface Checked {
  at: Date
  text: string
}

// Phase is where a tracked change stands. sending: its request waits for its
// answer, which its own view shows, so it is not listed. open: the answer was
// lost or left the outcome unknown; code is the gateway's answer when one
// arrived. settled: a definite result, final for its transition; answered
// says the gateway refused it after its view was left.
export type Phase =
  | { kind: 'sending' }
  | { kind: 'open'; code?: string; checked?: Checked }
  | { kind: 'settled'; result: Settled; answered: boolean; code?: string }

// Unresolved is a change that was sent and has no definite answer yet, or
// whose result is listed until dismissed. It is kept in this page's memory
// only, never in browser storage.
export interface Unresolved {
  // id is the transition the gateway records it under.
  id: string
  admin: string
  label: string
  request: MutationRequest
  sentAt: Date
  phase: Phase
}

// Found is a change with its definite result: one listed because its view did not show its answer, or a draft save answered in its view.
export interface Found {
  request: MutationRequest
  result: Settled
}

export interface OutcomeRegister {
  items: Unresolved[]
  // lifetime changes each time the register is cleared by signing out. A
  // request records it when sent and passes it back with its answer, so an
  // answer from before the clear is ignored.
  lifetime(): number
  // track lists a keyed change while it waits for its answer, so a page opened again meanwhile still knows it.
  track(request: MutationRequest, since: number): void
  // add lists a change whose outcome is unknown, or with the answer its view missed.
  add(request: MutationRequest, since: number, reply: Reply<unknown>): void
  // settle drops a change whose view received a definite answer, and keeps that answer's result.
  settle(request: MutationRequest, since: number, reply: Reply<unknown>): void
  // find returns the signed-in administrator's change with no definite answer that match picks, if any.
  find(match: (request: MutationRequest) => boolean): Unresolved | undefined
  // check records a look-up or resend that left an open change open; a send in flight or a result is kept.
  check(id: string, checked: Checked): void
  // resolve records a definite result found for a change; an earlier result is kept.
  resolve(id: string, result: Settled): void
  // forget stops listing a change; a result found for it is still known.
  forget(id: string): void
  // result is the definite result found for request's transition until sign-out, listed or dismissed.
  result(request: MutationRequest): Settled | undefined
  // results lists each change once listed with no answer its view showed, and each draft save whose view showed the
  // draft change it stored, whose request match picks and whose result is known, until sign-out, listed or dismissed,
  // except a result that stored a draft change since read as withdrawn, gone or used.
  results(match: (request: MutationRequest) => boolean): Found[]
  // withdraw records a draft change read as withdrawn, gone or used, until sign-out: results no longer returns the result
  // that stored it, so no editor counts it as saved again.
  withdraw(candidate: number): void
  // gone says a draft change was recorded so, or that the gateway confirmed its withdrawal sent from this page.
  gone(candidate: number): boolean
}

export const Outcomes = createContext<OutcomeRegister | null>(null)
