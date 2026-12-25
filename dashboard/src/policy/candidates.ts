// Shared candidate helpers: validated draft queries, typed selection, save requests, and whether a document is saved already.

import { useContext, useEffect } from 'react'
import type { Candidate, MutationRequest, Page, Reply } from '../shared/api'
import { decodeCandidate, decodePage, decodeProvisional } from '../shared/decode'
import { canonical } from '../shared/diff'
import { useGatewayState } from '../shared/context'
import { useRereadWhen, useResource } from '../shared/hooks'
import { newKey, type Admin } from '../shared/http'
import { Outcomes, type OutcomeRegister, type Settled, type Unresolved } from '../shared/register'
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

// readStanding reads whether draft change id still stands: it can go on trial, or it is on trial now. The trial is
// read after the change, so for an activated change no trial, or another one, means that its own has ended.
async function readStanding(admin: Admin, id: number, signal: AbortSignal): Promise<Reply<boolean>> {
  const change = await admin.get(`/admin/candidates/${id}`, decodeCandidate, signal)
  if (change.kind !== 'ok') return change
  if (change.body.status !== 'established') return { ...change, body: change.body.status === 'validated' }
  const trial = await admin.get('/admin/provisional', decodeProvisional, signal)
  if (trial.kind === 'ok') return { ...trial, body: trial.body.activation.candidate === id }
  return trial.kind === 'refused' && trial.status === 404 ? { ...change, body: false } : trial
}

// useStanding follows draft change id, which stored an editor's document: gone says a read, or a withdrawal the
// register knows, showed that it no longer stands, so the document can be saved again. The register keeps that until
// sign-out, so no editor counts the change again and a later failed read cannot bring it back. A failed read alone
// changes nothing.
export function useStanding(admin: Admin, id: number | undefined): { gone: boolean; refresh: () => void } {
  const outcomes = useContext(Outcomes)
  const standing = useResource<boolean>(
    (signal) => (id !== undefined ? readStanding(admin, id, signal) : Promise.resolve({ kind: 'aborted' })),
    [id],
  )
  const reply = standing.reply
  const gone =
    id !== undefined &&
    (outcomes?.gone(id) === true || (reply?.kind === 'ok' && !reply.body) || (reply?.kind === 'refused' && reply.status === 404))
  useEffect(() => {
    if (gone) outcomes?.withdraw(id)
  }, [gone, id, outcomes])
  // A status change made elsewhere can come with a withdrawal, so the change is read again too.
  useRereadWhen(useGatewayState().version, () => {
    if (id !== undefined) standing.refresh()
  })
  return { gone, refresh: standing.refresh }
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

// savesPolicy picks a draft save of rawPolicy on base, in any formatting. A text that JSON.parse reads differently
// matches only a save of that exact text.
function savesPolicy(rawPolicy: string, base: string | undefined): (request: MutationRequest) => boolean {
  const body = candidateBody(rawPolicy)
  const wanted = savedPolicy(body)
  return (request) =>
    request.method === 'POST' &&
    request.path === '/admin/candidates' &&
    request.ifMatch === base &&
    (request.rawBody === body || (wanted !== undefined && savedPolicy(request.rawBody) === wanted))
}

// outstandingPolicy is outstandingSave in any formatting, for the Designer, which holds a parsed policy.
export function outstandingPolicy(register: OutcomeRegister | null, rawPolicy: string, base: string | undefined): Unresolved | undefined {
  return register?.find(savesPolicy(rawPolicy, base))
}

// committedPolicy lists the results that stored a draft change for the signed-in administrator's saves of rawPolicy
// on base, from either editor: each change holds that document, so a new save would store a duplicate. A result found for a dismissed change still counts.
export function committedPolicy(register: OutcomeRegister | null, rawPolicy: string, base: string | undefined): Settled[] {
  const found = register?.results(savesPolicy(rawPolicy, base)) ?? []
  return found.map((item) => item.result).filter((result) => result.tone !== 'refused')
}

export function candidateSaveRequest(rawPolicy: string, ifMatch?: string): MutationRequest {
  return { method: 'POST', path: '/admin/candidates', rawBody: candidateBody(rawPolicy), ifMatch, key: newKey() }
}
