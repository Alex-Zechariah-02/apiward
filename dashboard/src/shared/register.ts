// The register of administrative changes whose outcome the Dashboard does not
// know yet: the shape every page reads and the context that carries it.

import { createContext, type ReactNode } from 'react'
import type { MutationRequest, Reply } from './api'

// Unresolved is a change that was sent and has no definite answer yet: one
// still waiting for its answer (sending), one whose answer was lost or left
// its outcome unknown, or one whose refusal arrived after its view was left.
// It is kept in this page's memory only, never in browser storage.
export interface Unresolved {
  // id is the transition the gateway records it under.
  id: string
  admin: string
  label: string
  request: MutationRequest
  sentAt: Date
  // sending says the request is still waiting for its answer; it is not listed until that answer is lost.
  sending?: boolean
  // code is the gateway's answer that left the outcome unknown, when one arrived.
  code?: string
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
  // track lists a keyed change while it waits for its answer, so a page opened again meanwhile still knows it.
  track(request: MutationRequest, since: number): void
  // add lists a change whose outcome is unknown, or with the refusal its view missed.
  add(request: MutationRequest, since: number, reply: Reply<unknown>): void
  // settle drops a change whose view received a definite answer.
  settle(request: MutationRequest, since: number): void
  // find returns the signed-in administrator's change with no definite answer that match picks, if any.
  find(match: (request: MutationRequest) => boolean): Unresolved | undefined
  update(id: string, change: Partial<Unresolved>): void
  forget(id: string): void
}

export const Outcomes = createContext<OutcomeRegister | null>(null)
