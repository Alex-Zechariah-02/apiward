// Runtime decoders for access-control responses: blocked accounts, blocked
// client addresses and Access Checker answers.

import { bad, bool, isRecord, nullableStr, ok, str, strArray, type Decoder } from '../shared/decode'

export interface BlockedAccount {
  subject: string
  reason: string
  blocked_by: string
  blocked_at: string
  // etag is the gateway's tag for this entry; an unblock sends it.
  etag: string
}

export interface BlockedAddress {
  range: string
  reason: string
  blocked_by: string
  blocked_at: string
  expires_at: string | null
  etag: string
}

export interface AccessAnswer {
  decision: 'allowed' | 'refused'
  code: string | null
  check: 'route' | 'access' | 'blocked' | 'role' | 'forward' | null
  operation: string | null
  public: boolean
  forwarded_path: string | null
  roles: string[]
  ignored_roles: string[]
  generation: string
  candidate: number | null
  not_checked: string[]
}

export const decodeBlockedAccount: Decoder<BlockedAccount> = (raw) => {
  if (!isRecord(raw)) return bad
  const subject = str(raw.subject), reason = str(raw.reason), blocked_by = str(raw.blocked_by), blocked_at = str(raw.blocked_at)
  const etag = str(raw.etag)
  return subject !== undefined && reason !== undefined && blocked_by !== undefined && blocked_at !== undefined && etag !== undefined
    ? ok({ subject, reason, blocked_by, blocked_at, etag }) : bad
}

export const decodeUnblockedAccount: Decoder<{ subject: string; unblocked: boolean }> = (raw) => {
  if (!isRecord(raw)) return bad
  const subject = str(raw.subject), unblocked = bool(raw.unblocked)
  return subject !== undefined && unblocked !== undefined ? ok({ subject, unblocked }) : bad
}

export const decodeBlockedAddress: Decoder<BlockedAddress> = (raw) => {
  if (!isRecord(raw)) return bad
  const range = str(raw.range), reason = str(raw.reason), blocked_by = str(raw.blocked_by), blocked_at = str(raw.blocked_at)
  const expires_at = nullableStr(raw.expires_at), etag = str(raw.etag)
  return range !== undefined && reason !== undefined && blocked_by !== undefined && blocked_at !== undefined && expires_at.ok && etag !== undefined
    ? ok({ range, reason, blocked_by, blocked_at, expires_at: expires_at.value, etag }) : bad
}

export const decodeUnblockedAddress: Decoder<{ range: string; unblocked: boolean }> = (raw) => {
  if (!isRecord(raw)) return bad
  const range = str(raw.range), unblocked = bool(raw.unblocked)
  return range !== undefined && unblocked !== undefined ? ok({ range, unblocked }) : bad
}

const checks = new Set(['route', 'access', 'blocked', 'role', 'forward'])

export const decodeAccessAnswer: Decoder<AccessAnswer> = (raw) => {
  if (!isRecord(raw)) return bad
  const decision = raw.decision === 'allowed' || raw.decision === 'refused' ? raw.decision : undefined
  const check = raw.check === null ? null : typeof raw.check === 'string' && checks.has(raw.check) ? (raw.check as AccessAnswer['check']) : undefined
  const code = nullableStr(raw.code), operation = nullableStr(raw.operation), forwarded_path = nullableStr(raw.forwarded_path)
  const pub = bool(raw.public), generation = str(raw.generation)
  const roles = strArray(raw.roles), ignored_roles = strArray(raw.ignored_roles), not_checked = strArray(raw.not_checked)
  const candidate = raw.candidate === null ? null : typeof raw.candidate === 'number' && Number.isFinite(raw.candidate) ? raw.candidate : undefined
  if (
    !decision || check === undefined || !code.ok || !operation.ok || !forwarded_path.ok ||
    pub === undefined || generation === undefined || !roles.ok || !ignored_roles.ok || !not_checked.ok || candidate === undefined
  ) return bad
  return ok({
    decision, code: code.value, check, operation: operation.value, public: pub,
    forwarded_path: forwarded_path.value, roles: roles.value, ignored_roles: ignored_roles.value,
    generation, candidate, not_checked: not_checked.value,
  })
}
