// Shared candidate helpers: validated draft queries, typed selection and save requests.

import type { Candidate, MutationRequest, Page, Reply } from '../shared/api'
import { decodeCandidate, decodePage } from '../shared/decode'
import { canonical } from '../shared/diff'
import { useResource } from '../shared/hooks'
import { newKey, type Admin } from '../shared/http'
import type { OutcomeRegister, Unresolved } from '../shared/register'
import { jsonProblem } from '../shared/json'

// readCandidates reads every page of the draft list: the gateway keeps more
// draft changes than one page holds, and lists the oldest first.
async function readCandidates(admin: Admin, signal: AbortSignal): Promise<Reply<Page<Candidate>>> {
  const items: Candidate[] = []
  let after: string | undefined
  for (;;) {
    const cursor = after === undefined ? '' : `&after=${encodeURIComponent(after)}`
    const reply = await admin.get(`/admin/candidates?limit=100${cursor}`, decodePage(decodeCandidate), signal)
    if (reply.kind !== 'ok') return reply
    items.push(...reply.body.items)
    if (reply.body.next === undefined) return { ...reply, body: { items } }
    after = reply.body.next
  }
}

// useValidatedCandidates lists the draft changes the gateway has validated,
// from the last list read successfully, so a failed reread changes no choice
// on screen; read says the latest read succeeded, failed that it did not;
// refresh reads it again.
export function useValidatedCandidates(admin: Admin): { items: Candidate[]; read: boolean; failed: boolean; refresh: () => void } {
  const drafts = useResource((signal) => readCandidates(admin, signal), [])
  const read = drafts.reply?.kind === 'ok'
  const items = drafts.last?.body.items.filter((c) => c.status === 'validated') ?? []
  return { items, read, failed: drafts.failed, refresh: drafts.refresh }
}

export function parseCandidateChoice(value: string, candidates: readonly Candidate[]): number | null {
  if (!value) return null
  const id = Number(value)
  return candidates.some((c) => c.id === id) ? id : null
}

// candidateBody is the save request body for raw JSON text, so the gateway's
// strict decoder checks the exact document reviewed by the admin.
export function candidateBody(rawPolicy: string): string {
  return `{"policy":${rawPolicy}}`
}

// savedPolicy is the canonical form of the policy a draft save's body carries, or undefined for a body that holds
// none. A body that JSON.parse reads differently from its text (a rounded number, a repeated member) holds a document
// no parsed policy is, so it matches none.
function savedPolicy(rawBody: string | undefined): string | undefined {
  if (rawBody === undefined) return undefined
  try {
    const parsed: unknown = JSON.parse(rawBody)
    if (jsonProblem(rawBody) !== undefined) return undefined
    return typeof parsed === 'object' && parsed !== null && 'policy' in parsed ? canonical(parsed.policy) : undefined
  } catch {
    // A body that is not JSON carries no policy to match.
    return undefined
  }
}

// outstandingSave is the signed-in administrator's save of rawPolicy on base
// with no definite answer, sent from either editor: a new save would carry a
// new request key and could store a second draft change. The Changes editor's
// text is its document, so it matches the exact text.
export function outstandingSave(register: OutcomeRegister | null, rawPolicy: string, base: string | undefined): Unresolved | undefined {
  const body = candidateBody(rawPolicy)
  return register?.find((request) => request.method === 'POST' && request.path === '/admin/candidates' && request.rawBody === body && request.ifMatch === base)
}

// outstandingPolicy is outstandingSave for a parsed policy, as the Designer holds
// it: a save from the Changes page matches in any formatting.
export function outstandingPolicy(register: OutcomeRegister | null, policy: unknown, base: string | undefined): Unresolved | undefined {
  const wanted = canonical(policy)
  return register?.find(
    (request) => request.method === 'POST' && request.path === '/admin/candidates' && request.ifMatch === base && savedPolicy(request.rawBody) === wanted,
  )
}

export function candidateSaveRequest(rawPolicy: string, ifMatch?: string): MutationRequest {
  return { method: 'POST', path: '/admin/candidates', rawBody: candidateBody(rawPolicy), ifMatch, key: newKey() }
}
