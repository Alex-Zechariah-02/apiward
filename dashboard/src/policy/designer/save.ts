// The Designer's save lifecycle: one state per draft, changed only by steps that name the save's request key,
// so an answer to another save, or from an earlier page, leaves the state as it is.

import type { MutationRequest, Policy } from '../../shared/api'

// Stored is the draft change a save of this draft stored, with the document it holds: saving that document again
// would only store a duplicate while the change stands. id is missing when a lost answer's later result named none.
export interface Stored {
  document: Policy
  id?: number
}

// Save is a draft's save state. idle: no save of this draft waits for an answer. watching: another editor's save of
// document, this draft's document on its base, has no definite answer; its result settles the draft as its own would,
// and a save this draft sends replaces it. sending: the save keyed key waits for its answer. unknown: that save's
// answer was lost, so until a result settles it only the identical request may be sent again; code is the gateway's
// answer when one came without settling it. stored is the last draft change this draft stored, kept through later
// saves until one stores another or the change is withdrawn.
export type Save =
  | { state: 'idle'; stored?: Stored }
  | { state: 'watching'; request: MutationRequest; document: Policy; stored?: Stored }
  | { state: 'sending'; key: string; stored?: Stored }
  | { state: 'unknown'; request: MutationRequest; document: Policy; code?: string; stored?: Stored }

// Step is what happens to a save: another editor's save of the draft's document is found, it is sent, its answer is
// lost, it stores a change, it is refused, or a stored change is withdrawn.
export type Step =
  | { kind: 'watch'; request: MutationRequest; document: Policy }
  | { kind: 'send'; key: string }
  | { kind: 'lose'; request: MutationRequest; document: Policy; code?: string }
  | { kind: 'store'; key: string; document: Policy; id?: number }
  | { kind: 'refuse'; key: string }
  | { kind: 'withdraw'; id: number }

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
// withdrawal of another change.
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
      return key !== undefined && key === step.key ? { state: 'idle', stored: { document: step.document, id: step.id } } : save
    case 'refuse':
      return key !== undefined && key === step.key ? { state: 'idle', stored: save.stored } : save
    case 'withdraw':
      return save.stored?.id === step.id ? { ...save, stored: undefined } : save
  }
}
