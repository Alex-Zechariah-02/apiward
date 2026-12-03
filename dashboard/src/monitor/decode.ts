// Runtime decoders for monitoring responses: request events, traffic summaries
// and security log search pages.

import type { Decision, Stage } from '../shared/checks'
import { bad, bool, decodeArray, isRecord, nullableStr, num, ok, optStr, str, strArray, type Decoded, type Decoder } from '../shared/decode'
import type { RequestEvent } from './requests'
import type { Traffic } from './summary'

const decisions = new Set<Decision>(['allowed', 'refused', 'failed', 'upstream_failed', 'unknown'])
const stages = new Set<Stage>(['route', 'access', 'token', 'blocked', 'permit', 'rate', 'validation', 'record', 'forward'])

function isDecision(raw: unknown): raw is Decision {
  return typeof raw === 'string' && decisions.has(raw as Decision)
}

function isStage(raw: unknown): raw is Stage {
  return typeof raw === 'string' && stages.has(raw as Stage)
}

function optNullableStr(raw: unknown): Decoded<string | null | undefined> {
  if (raw === undefined) return ok(undefined)
  return nullableStr(raw)
}

export const decodeRequestEvent: Decoder<RequestEvent> = (raw) => {
  if (!isRecord(raw)) return bad
  const request_id = str(raw.request_id), time = str(raw.time), method = str(raw.method), path = str(raw.path)
  const client_address = str(raw.client_address), generation = str(raw.generation)
  const status = num(raw.status), duration_ms = num(raw.duration_ms)
  const operation = nullableStr(raw.operation), api = nullableStr(raw.api), subject = nullableStr(raw.subject), code = nullableStr(raw.code)
  const roles = strArray(raw.roles), upstream = optNullableStr(raw.upstream), forwarded_path = optNullableStr(raw.forwarded_path)
  if (
    request_id === undefined || time === undefined || method === undefined || path === undefined ||
    client_address === undefined || generation === undefined || status === undefined || duration_ms === undefined ||
    !isDecision(raw.decision) || !isStage(raw.stage) ||
    !operation.ok || !api.ok || !subject.ok || !code.ok || !roles.ok || !upstream.ok || !forwarded_path.ok
  ) return bad
  if (raw.path_truncated !== undefined && raw.path_truncated !== true) return bad
  return ok({
    request_id, time, method, path, operation: operation.value, api: api.value, subject: subject.value,
    roles: roles.value, client_address, decision: raw.decision, status, stage: raw.stage, code: code.value,
    generation, duration_ms, upstream: upstream.value, forwarded_path: forwarded_path.value,
    path_truncated: raw.path_truncated,
  })
}

const decodeApiRow: Decoder<Traffic['by_api'][number]> = (raw) => {
  if (!isRecord(raw)) return bad
  const api = str(raw.api), total = num(raw.total), allowed = num(raw.allowed), refused = num(raw.refused)
  const p50_ms = num(raw.p50_ms), p95_ms = num(raw.p95_ms)
  return api !== undefined && total !== undefined && allowed !== undefined && refused !== undefined && p50_ms !== undefined && p95_ms !== undefined
    ? ok({ api, total, allowed, refused, p50_ms, p95_ms }) : bad
}

const decodeReasonRow: Decoder<Traffic['refusal_reasons'][number]> = (raw) => {
  if (!isRecord(raw)) return bad
  const code = str(raw.code), count = num(raw.count)
  return code !== undefined && count !== undefined ? ok({ code, count }) : bad
}

const decodeSecondRow: Decoder<Traffic['per_second'][number]> = (raw) => {
  if (!isRecord(raw)) return bad
  const at = str(raw.at), allowed = num(raw.allowed), refused = num(raw.refused)
  return at !== undefined && allowed !== undefined && refused !== undefined ? ok({ at, allowed, refused }) : bad
}

const decodeOperationRow: Decoder<NonNullable<Traffic['by_operation']>[number]> = (raw) => {
  if (!isRecord(raw)) return bad
  const operation = str(raw.operation), api = str(raw.api), total = num(raw.total), allowed = num(raw.allowed)
  const refused = num(raw.refused), p50_ms = num(raw.p50_ms), p95_ms = num(raw.p95_ms)
  return operation !== undefined && api !== undefined && total !== undefined && allowed !== undefined && refused !== undefined && p50_ms !== undefined && p95_ms !== undefined
    ? ok({ operation, api, total, allowed, refused, p50_ms, p95_ms }) : bad
}

const decodeTopRefusedRow: Decoder<NonNullable<Traffic['top_refused']>[number]> = (raw) => {
  if (!isRecord(raw)) return bad
  const kind = raw.kind === 'account' || raw.kind === 'address' ? raw.kind : undefined
  const id = str(raw.id), refused = num(raw.refused), latest_code = str(raw.latest_code)
  return kind && id !== undefined && refused !== undefined && latest_code !== undefined ? ok({ kind, id, refused, latest_code }) : bad
}

const decodeLatencyRow: Decoder<NonNullable<Traffic['latency']>[number]> = (raw) => {
  if (!isRecord(raw)) return bad
  const at = str(raw.at), count = num(raw.count), p50_ms = num(raw.p50_ms), p95_ms = num(raw.p95_ms)
  return at !== undefined && count !== undefined && p50_ms !== undefined && p95_ms !== undefined ? ok({ at, count, p50_ms, p95_ms }) : bad
}

function decodePrevious(raw: unknown): Decoded<Traffic['previous']> {
  if (raw === undefined || raw === null) return ok(raw)
  if (!isRecord(raw)) return bad
  const total = num(raw.total), allowed = num(raw.allowed), refused = num(raw.refused)
  return total !== undefined && allowed !== undefined && refused !== undefined ? ok({ total, allowed, refused }) : bad
}

export const decodeTraffic: Decoder<Traffic> = (raw) => {
  if (!isRecord(raw)) return bad
  const window_seconds = num(raw.window_seconds), total = num(raw.total), allowed = num(raw.allowed), refused = num(raw.refused)
  const by_api = decodeArray(raw.by_api, decodeApiRow)
  const refusal_reasons = decodeArray(raw.refusal_reasons, decodeReasonRow)
  const per_second = decodeArray(raw.per_second, decodeSecondRow)
  const by_operation = raw.by_operation === undefined ? ok(undefined) : decodeArray(raw.by_operation, decodeOperationRow)
  const top_refused = raw.top_refused === undefined ? ok(undefined) : decodeArray(raw.top_refused, decodeTopRefusedRow)
  const previous = decodePrevious(raw.previous)
  const latency = raw.latency === undefined ? ok(undefined) : decodeArray(raw.latency, decodeLatencyRow)
  const covers_from = optStr(raw.covers_from)
  const complete = raw.complete === undefined ? undefined : bool(raw.complete)
  if (
    window_seconds === undefined || total === undefined || allowed === undefined || refused === undefined ||
    !by_api.ok || !refusal_reasons.ok || !per_second.ok || !by_operation.ok || !top_refused.ok ||
    !previous.ok || !latency.ok || !covers_from.ok || (raw.complete !== undefined && complete === undefined)
  ) return bad
  return ok({
    window_seconds, total, allowed, refused, by_api: by_api.value, refusal_reasons: refusal_reasons.value,
    per_second: per_second.value, by_operation: by_operation.value, top_refused: top_refused.value,
    previous: previous.value, latency: latency.value, covers_from: covers_from.value, complete,
  })
}

export interface LogPage {
  items: RequestEvent[]
  next: string | null
  complete: boolean
  files_searched: string[]
  files_missing: string[]
  unreadable_lines: number
}

export const decodeLogPage: Decoder<LogPage> = (raw) => {
  if (!isRecord(raw)) return bad
  const items = decodeArray(raw.items, decodeRequestEvent)
  const next = nullableStr(raw.next)
  const complete = bool(raw.complete)
  const files_searched = strArray(raw.files_searched)
  const files_missing = strArray(raw.files_missing)
  const unreadable_lines = num(raw.unreadable_lines)
  if (!items.ok || !next.ok || complete === undefined || !files_searched.ok || !files_missing.ok || unreadable_lines === undefined) return bad
  return ok({ items: items.value, next: next.value, complete, files_searched: files_searched.value, files_missing: files_missing.value, unreadable_lines })
}

export const decodeDropped: Decoder<{ count: number }> = (raw) => {
  if (!isRecord(raw)) return bad
  const count = num(raw.count)
  return count !== undefined && Number.isInteger(count) && count >= 0 ? ok({ count }) : bad
}

export function decodeStreamData<T>(raw: unknown, decode: Decoder<T>): Decoded<T> {
  if (typeof raw !== 'string') return bad
  try {
    return decode(JSON.parse(raw))
  } catch {
    return bad
  }
}
