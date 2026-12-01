// Shared candidate helpers: validated draft queries and typed draft selection.

import type { Candidate } from '../shared/api'
import { decodeCandidate, decodePage } from '../shared/decode'
import { useResource } from '../shared/hooks'
import type { Admin } from '../shared/http'

// useValidatedCandidates reads the open validated draft changes that Advice
// and Access Checker can evaluate against.
export function useValidatedCandidates(admin: Admin): Candidate[] {
  const drafts = useResource((signal) => admin.get('/admin/candidates', decodePage(decodeCandidate), signal), [])
  return drafts.reply?.kind === 'ok' ? drafts.reply.body.items.filter((c) => c.status === 'validated') : []
}

// parseCandidateChoice maps a <select> value to a listed draft ID, or null for the policy in force.
export function parseCandidateChoice(value: string, candidates: readonly Candidate[]): number | null {
  if (!value) return null
  const id = Number(value)
  return candidates.some((c) => c.id === id) ? id : null
}
