// The Designer's save lifecycle: one state per draft, changed only by steps that name the save's request key,
// so an answer to another save, or from an earlier page, leaves the state as it is.

import type { MutationRequest, Policy } from '../../shared/api'

// Stored is a draft change a save of this draft stored, with the document it holds: saving that document again
// would only store a duplicate while the change stands. id is missing when a lost answer's later result named none.
// withdrawn: a read found the change withdrawn or gone, so it no longer counts as saved and is never learned again.
export interface Stored {
  document: Policy
  id?: number
  withdrawn: boolean
}

// Save is a draft's save state. idle: no save of this draft waits for an answer. watching: another editor's save of
// document, this draft's document on its base, has no definite answer; its result settles the draft as its own would,
// and a save this draft sends replaces it. sending: the save keyed key waits for its answer. unknown: that save's
// answer was lost, so until a result settles it only the identical request may be sent again; code is the gateway's
// answer when one came without settling it. stored lists each draft change the draft's saves, watched saves and
// learned saves stored: a result for one document never ends the saved state of another.
export type Save =
  | { state: 'idle'; stored: readonly Stored[] }
  | { state: 'watching'; request: MutationRequest; document: Policy; stored: readonly Stored[] }
  | { state: 'sending'; key: string; stored: readonly Stored[] }
  | { state: 'unknown'; request: MutationRequest; document: Policy; code?: string; stored: readonly Stored[] }

// Step is what happens to a save: another editor's save of the draft's document is found, it is sent, its answer is
// lost, it stores a change, it is refused, a stored change is withdrawn, or a change that a save of the draft's
// document with a lost answer stored is learned after that save's result was found elsewhere.
export type Step =
  | { kind: 'watch'; request: MutationRequest; document: Policy }
  | { kind: 'send'; key: string }
  | { kind: 'lose'; request: MutationRequest; document: Policy; code?: string }
  | { kind: 'store'; key: string; document: Policy; id?: number }
  | { kind: 'refuse'; key: string }
  | { kind: 'withdraw'; id: number }
  | { kind: 'learn'; document: Policy; id?: number }

// waiting is the key of the save whose result settles the draft, or undefined when the draft is idle.
export function waiting(save: Save): string | undefined {
  if (save.state === 'sending') return save.key
  if (save.state === 'unknown' || save.state === 'watching') return save.request.key
  return undefined
}

// ready says no save this draft sent waits for an answer, so the draft may send one.
export function ready(save: Save): boolean {
  return save.state === 'idle' || save.state === 'watching'
}

// advance is the save after step. A step the state does not allow returns save itself: a watch or a send while a
// save this draft sent waits, a watch of the save already watched, an answer or a lost answer for another key, a
// withdrawal of a change not standing, a learned change already listed.
export function advance(save: Save, step: Step): Save {
  const key = waiting(save)
  switch (step.kind) {
    case 'watch':
      if (!ready(save) || key === step.request.key) return save
      return { state: 'watching', request: step.request, document: step.document, stored: save.stored }
    case 'send':
      return ready(save) ? { state: 'sending', key: step.key, stored: save.stored } : save
    case 'lose':
      if (save.state !== 'sending' || save.key !== step.request.key) return save
      return { state: 'unknown', request: step.request, document: step.document, code: step.code, stored: save.stored }
    case 'store':
      if (key === undefined || key !== step.key) return save
      return { state: 'idle', stored: [...save.stored.filter((item) => step.id === undefined || item.id !== step.id), { document: step.document, id: step.id, withdrawn: false }] }
    case 'refuse':
      return key !== undefined && key === step.key ? { state: 'idle', stored: save.stored } : save
    case 'withdraw':
      if (!save.stored.some((item) => item.id === step.id && !item.withdrawn)) return save
      return { ...save, stored: save.stored.map((item) => (item.id === step.id ? { ...item, withdrawn: true } : item)) }
    case 'learn':
      if (step.id !== undefined && save.stored.some((item) => item.id === step.id)) return save
      return { ...save, stored: [...save.stored, { document: step.document, id: step.id, withdrawn: false }] }
  }
}
