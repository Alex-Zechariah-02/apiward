// Runtime decoders for Admin API JSON responses and refusal envelopes.
// Every HTTP reply passes through a decoder at the shared transport boundary,
// so malformed or mismatched shapes become unknown replies instead of casts.

import type {
  Activation,
  Candidate,
  ControlChange,
  GatewayBuild,
  HistoryEntry,
  Outcome,
  Override,
  OverridesView,
  Page,
  Permission,
  Policy,
  ProvisionalView,
  Reply,
  Revision,
  SessionInfo,
  Status,
} from './api'

export type Decoded<T> = { ok: true; value: T } | { ok: false }
export type Decoder<T> = (raw: unknown) => Decoded<T>

export function ok<T>(value: T): Decoded<T> {
  return { ok: true, value }
}

export const bad: Decoded<never> = { ok: false }

export const anyBody: Decoder<unknown> = (raw) => ok(raw)

export function isRecord(raw: unknown): raw is Record<string, unknown> {
  return typeof raw === 'object' && raw !== null && !Array.isArray(raw)
}

export function str(raw: unknown): string | undefined {
  return typeof raw === 'string' ? raw : undefined
}

export function num(raw: unknown): number | undefined {
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : undefined
}

export function bool(raw: unknown): boolean | undefined {
  return typeof raw === 'boolean' ? raw : undefined
}

export function optStr(raw: unknown): Decoded<string | undefined> {
  if (raw === undefined || raw === null) return ok(undefined)
  return typeof raw === 'string' ? ok(raw) : bad
}

export function optNum(raw: unknown): Decoded<number | undefined> {
  if (raw === undefined || raw === null) return ok(undefined)
  return typeof raw === 'number' && Number.isFinite(raw) ? ok(raw) : bad
}

export function nullableStr(raw: unknown): Decoded<string | null> {
  if (raw === null || raw === undefined) return ok(null)
  return typeof raw === 'string' ? ok(raw) : bad
}

export function strArray(raw: unknown): Decoded<string[]> {
  if (!Array.isArray(raw) || !raw.every((x): x is string => typeof x === 'string')) return bad
  return ok(raw)
}

export function decodeArray<T>(raw: unknown, item: Decoder<T>): Decoded<T[]> {
  if (!Array.isArray(raw)) return bad
  const out: T[] = []
  for (const entry of raw) {
    const parsed = item(entry)
    if (!parsed.ok) return bad
    out.push(parsed.value)
  }
  return ok(out)
}

export function decodeList<T>(item: Decoder<T>): Decoder<{ items: T[] }> {
  return (raw) => {
    if (!isRecord(raw)) return bad
    const items = decodeArray(raw.items, item)
    return items.ok ? ok({ items: items.value }) : bad
  }
}

export function decodePage<T>(item: Decoder<T>): Decoder<Page<T>> {
  return (raw) => {
    if (!isRecord(raw)) return bad
    const items = decodeArray(raw.items, item)
    const next = optStr(raw.next)
    if (!items.ok || !next.ok) return bad
    return ok({ items: items.value, next: next.value })
  }
}

const permissionSet = new Set<Permission>(['read', 'read_history', 'manage_subjects', 'manage_policy'])

function isPermission(value: unknown): value is Permission {
  return typeof value === 'string' && permissionSet.has(value as Permission)
}

export const decodeSession: Decoder<SessionInfo> = (raw) => {
  if (!isRecord(raw)) return bad
  const name = str(raw.name)
  const csrf = str(raw.csrf_token)
  const expires = str(raw.expires_at)
  if (!name || !csrf || !expires || !Array.isArray(raw.permissions) || !raw.permissions.every(isPermission)) return bad
  return ok({ name, permissions: raw.permissions, csrf_token: csrf, expires_at: expires })
}

export const decodeHealth: Decoder<{ state: string }> = (raw) => {
  if (!isRecord(raw)) return bad
  const state = str(raw.state)
  return state !== undefined ? ok({ state }) : bad
}

export const decodeOutcome: Decoder<Outcome> = (raw) => {
  if (!isRecord(raw)) return bad
  const transition_id = optStr(raw.transition_id)
  const outcome = optStr(raw.outcome)
  const reason = optStr(raw.reason)
  const field = optStr(raw.field)
  const revision = optNum(raw.revision)
  const generation = optStr(raw.generation)
  const candidate = optNum(raw.candidate)
  const provisional = optNum(raw.provisional)
  const rollback_target = optNum(raw.rollback_target)
  const deadline = optStr(raw.deadline)
  const disposition = optStr(raw.disposition)
  const override = optNum(raw.override)
  const target = optStr(raw.target)
  const expires_at = optStr(raw.expires_at)
  if (
    !transition_id.ok || !outcome.ok || !reason.ok || !field.ok || !revision.ok ||
    !generation.ok || !candidate.ok || !provisional.ok || !rollback_target.ok ||
    !deadline.ok || !disposition.ok || !override.ok || !target.ok || !expires_at.ok
  ) return bad
  return ok({
    transition_id: transition_id.value, outcome: outcome.value, reason: reason.value, field: field.value,
    revision: revision.value, generation: generation.value, candidate: candidate.value,
    provisional: provisional.value, rollback_target: rollback_target.value, deadline: deadline.value,
    disposition: disposition.value, override: override.value, target: target.value, expires_at: expires_at.value,
  })
}

export function decodeRefusal(body: unknown, status: number, etag: string | null): Extract<Reply<never>, { kind: 'refused' }> {
  if (!isRecord(body)) return { kind: 'refused', status, error: `http_${status}`, etag }
  const error = str(body.error) ?? str(body.reason) ?? `http_${status}`
  const field = str(body.field)
  const parsed = typeof body.outcome === 'string' ? decodeOutcome(body) : undefined
  return { kind: 'refused', status, error, field, outcome: parsed?.ok ? parsed.value : undefined, etag }
}

function decodeBuild(raw: unknown): Decoded<GatewayBuild> {
  if (!isRecord(raw)) return bad
  const version = str(raw.version)
  const go = str(raw.go)
  const modules = decodeArray(raw.modules, (m) => {
    if (!isRecord(m)) return bad
    const id = str(m.id), phase = str(m.phase), ver = str(m.version)
    return id !== undefined && phase !== undefined && ver !== undefined ? ok({ id, phase, version: ver }) : bad
  })
  if (version === undefined || go === undefined || !modules.ok) return bad
  return ok({ version, go, modules: modules.value })
}

export const decodeStatus: Decoder<Status> = (raw) => {
  if (!isRecord(raw)) return bad
  const state = str(raw.state), admission = str(raw.admission), jwt = str(raw.jwt_key_sha256)
  const auditFailed = bool(raw.audit_failed), build = decodeBuild(raw.build)
  if (state === undefined || admission === undefined || jwt === undefined || auditFailed === undefined || !build.ok) return bad
  const overrides = raw.overrides === undefined ? ok(undefined) : decodeArray(raw.overrides, (x) => {
    const n = num(x)
    return n !== undefined ? ok(n) : bad
  })
  const revision = optNum(raw.revision), confirmed = optNum(raw.confirmed), provisional = optNum(raw.provisional)
  const generation = optStr(raw.generation), profile = optStr(raw.profile), not_after = optStr(raw.not_after)
  const deadline = optStr(raw.deadline), stored_authority = optStr(raw.stored_authority)
  if (!overrides.ok || !revision.ok || !confirmed.ok || !provisional.ok || !generation.ok || !profile.ok || !not_after.ok || !deadline.ok || !stored_authority.ok) return bad
  return ok({
    state, admission, audit_failed: auditFailed, jwt_key_sha256: jwt, build: build.value,
    revision: revision.value, generation: generation.value, profile: profile.value, overrides: overrides.value,
    not_after: not_after.value, confirmed: confirmed.value, provisional: provisional.value,
    deadline: deadline.value, stored_authority: stored_authority.value,
  })
}

function decodePolicy(raw: unknown): Decoded<Policy> {
  if (!isRecord(raw)) return bad
  if (
    num(raw.schema_version) === undefined || str(raw.profile) === undefined ||
    !Array.isArray(raw.upstreams) || !Array.isArray(raw.apis) || !Array.isArray(raw.operations) ||
    !Array.isArray(raw.roles) || !Array.isArray(raw.permits)
  ) return bad
  return ok(raw as unknown as Policy)
}

export const decodeRevision: Decoder<Revision> = (raw) => {
  if (!isRecord(raw)) return bad
  const id = num(raw.id), origin = str(raw.origin), checksum = str(raw.checksum)
  const actor = str(raw.actor), created_at = str(raw.created_at), parent = optNum(raw.parent)
  const doc = raw.document === undefined ? ok(undefined) : decodePolicy(raw.document)
  if (id === undefined || origin === undefined || checksum === undefined || actor === undefined || created_at === undefined || !parent.ok || !doc.ok) return bad
  return ok({ id, parent: parent.value, origin, checksum, actor, created_at, document: doc.value })
}

export const decodeCandidate: Decoder<Candidate> = (raw) => {
  if (!isRecord(raw)) return bad
  const id = num(raw.id), checksum = str(raw.checksum), status = str(raw.status)
  const actor = str(raw.actor), created_at = str(raw.created_at)
  const deny_all = bool(raw.deny_all), active = bool(raw.active), parent = optNum(raw.parent)
  const doc = raw.document === undefined ? ok(undefined) : decodePolicy(raw.document)
  if (id === undefined || checksum === undefined || status === undefined || actor === undefined || created_at === undefined || deny_all === undefined || active === undefined || !parent.ok || !doc.ok) return bad
  return ok({ id, parent: parent.value, checksum, deny_all, status, actor, created_at, active, document: doc.value })
}

export const decodeActivation: Decoder<Activation> = (raw) => {
  if (!isRecord(raw)) return bad
  const revision = num(raw.revision), candidate = num(raw.candidate), rollback_target = num(raw.rollback_target)
  const deadline = str(raw.deadline), activated_at = str(raw.activated_at), actor = str(raw.actor)
  const disposition = optStr(raw.disposition), resolved_at = optStr(raw.resolved_at)
  const resolved_by = optStr(raw.resolved_by), resolution = optStr(raw.resolution)
  if (revision === undefined || candidate === undefined || rollback_target === undefined || deadline === undefined || activated_at === undefined || actor === undefined || !disposition.ok || !resolved_at.ok || !resolved_by.ok || !resolution.ok) return bad
  return ok({ revision, candidate, rollback_target, deadline, activated_at, actor, disposition: disposition.value, resolved_at: resolved_at.value, resolved_by: resolved_by.value, resolution: resolution.value })
}

const decodeControlChange: Decoder<ControlChange> = (raw) => {
  if (!isRecord(raw)) return bad
  const control = str(raw.control), target = str(raw.target)
  return control !== undefined && target !== undefined ? ok({ control, target }) : bad
}

export const decodeProvisional: Decoder<ProvisionalView> = (raw) => {
  if (!isRecord(raw)) return bad
  const activation = decodeActivation(raw.activation), changes = decodeArray(raw.changes, decodeControlChange)
  const generation = optStr(raw.generation)
  if (!activation.ok || !changes.ok || !generation.ok) return bad
  return ok({ activation: activation.value, changes: changes.value, generation: generation.value })
}

export const decodeOverride: Decoder<Override> = (raw) => {
  if (!isRecord(raw)) return bad
  const id = num(raw.id), base_revision = num(raw.base_revision)
  const type = str(raw.type), control = str(raw.control), operation = str(raw.operation)
  const target = str(raw.target), created_at = str(raw.created_at), expires_at = str(raw.expires_at)
  const actor = str(raw.actor), creation = str(raw.creation), status = str(raw.status)
  const role = optStr(raw.role), count = optNum(raw.count)
  const resolved_at = optStr(raw.resolved_at), resolved_by = optStr(raw.resolved_by), resolution = optStr(raw.resolution)
  if (id === undefined || base_revision === undefined || type === undefined || control === undefined || operation === undefined || target === undefined || created_at === undefined || expires_at === undefined || actor === undefined || creation === undefined || status === undefined || !role.ok || !count.ok || !resolved_at.ok || !resolved_by.ok || !resolution.ok) return bad
  return ok({ id, type, control, operation, role: role.value, count: count.value, target, base_revision, created_at, expires_at, actor, creation, status, resolved_at: resolved_at.value, resolved_by: resolved_by.value, resolution: resolution.value })
}

export const decodeOverrides: Decoder<OverridesView> = (raw) => {
  if (!isRecord(raw)) return bad
  const revision = num(raw.revision), confirmed = num(raw.confirmed), provisional = optNum(raw.provisional)
  const overrides = decodeArray(raw.overrides, decodeOverride), generation = optStr(raw.generation)
  const genOverrides = raw.generation_overrides === undefined ? ok(undefined) : decodeArray(raw.generation_overrides, (x) => {
    const n = num(x)
    return n !== undefined ? ok(n) : bad
  })
  if (revision === undefined || confirmed === undefined || !provisional.ok || !overrides.ok || !generation.ok || !genOverrides.ok) return bad
  return ok({ revision, confirmed, provisional: provisional.value, overrides: overrides.value, generation: generation.value, generation_overrides: genOverrides.value })
}

export const decodeHistoryEntry: Decoder<HistoryEntry> = (raw) => {
  if (!isRecord(raw)) return bad
  const seq = num(raw.seq), transition_id = str(raw.transition_id), kind = str(raw.kind)
  const actor = str(raw.actor), target = str(raw.target), outcome = str(raw.outcome), recorded_at = str(raw.recorded_at)
  const expected_revision = optNum(raw.expected_revision), reason = optStr(raw.reason)
  const revision = optNum(raw.revision), candidate = optNum(raw.candidate)
  const published_at = optStr(raw.published_at), published_by = optStr(raw.published_by), audited_at = optStr(raw.audited_at)
  if (seq === undefined || transition_id === undefined || kind === undefined || actor === undefined || target === undefined || outcome === undefined || recorded_at === undefined || !expected_revision.ok || !reason.ok || !revision.ok || !candidate.ok || !published_at.ok || !published_by.ok || !audited_at.ok) return bad
  return ok({ seq, transition_id, kind, actor, target, expected_revision: expected_revision.value, outcome, reason: reason.value, revision: revision.value, candidate: candidate.value, recorded_at, published_at: published_at.value, published_by: published_by.value, audited_at: audited_at.value })
}

export const decodeStaged: Decoder<{ receipt: Outcome; candidate: Candidate }> = (raw) => {
  if (!isRecord(raw)) return bad
  const receipt = decodeOutcome(raw.receipt), candidate = decodeCandidate(raw.candidate)
  return receipt.ok && candidate.ok ? ok({ receipt: receipt.value, candidate: candidate.value }) : bad
}

export const decodeLimits: Decoder<Record<string, { used: number; max: number }>> = (raw) => {
  if (!isRecord(raw)) return bad
  const out: Record<string, { used: number; max: number }> = {}
  for (const [k, v] of Object.entries(raw)) {
    if (!isRecord(v)) return bad
    const used = num(v.used), max = num(v.max)
    if (used === undefined || max === undefined) return bad
    out[k] = { used, max }
  }
  return ok(out)
}
