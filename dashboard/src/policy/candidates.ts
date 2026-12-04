// Shared candidate helpers: validated draft queries, typed selection and save requests.

import type { Candidate, MutationRequest } from '../shared/api'
import { decodeCandidate, decodePage } from '../shared/decode'
import { useResource } from '../shared/hooks'
import { newKey, type Admin } from '../shared/http'

// useValidatedCandidates lists the draft changes the gateway has validated;
// refresh reads the list again.
export function useValidatedCandidates(admin: Admin): { items: Candidate[]; refresh: () => void } {
  const drafts = useResource((signal) => admin.get('/admin/candidates', decodePage(decodeCandidate), signal), [])
  const items = drafts.reply?.kind === 'ok' ? drafts.reply.body.items.filter((c) => c.status === 'validated') : []
  return { items, refresh: drafts.refresh }
}

export function parseCandidateChoice(value: string, candidates: readonly Candidate[]): number | null {
  if (!value) return null
  const id = Number(value)
  return candidates.some((c) => c.id === id) ? id : null
}

// candidateSaveRequest builds the POST /admin/candidates request with raw JSON text
// so the gateway's strict decoder checks the exact document reviewed by the admin.
export function candidateSaveRequest(rawPolicy: string, ifMatch?: string): MutationRequest {
  return { method: 'POST', path: '/admin/candidates', rawBody: `{"policy":${rawPolicy}}`, ifMatch, key: newKey() }
}
