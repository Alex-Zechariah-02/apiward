// The Admin API's request events and traffic summaries as the Dashboard reads
// them: their types, their runtime decoders and the name of each API they count.
// Every page that shows requests or traffic reads them from here.

import { decisions, stages } from './contract'
import type { Decision, Stage } from './checks'
import { capital } from './rules'
import { bad, bool, decodeArray, isRecord, nullableStr, num, ok, optStr, str, strArray, type Decoded, type Decoder } from './decode'

// Request events as the gateway records them.
export const checkResults = ['PASS', 'REJECT', 'FAIL', 'NE', 'NA'] as const
export type CheckResult = (typeof checkResults)[number]

export interface CheckResults {
  ingress: CheckResult
  route: CheckResult
  access: CheckResult
  token: CheckResult
  blocked: CheckResult
  role: CheckResult
  rate: CheckResult
  validation: CheckResult
  record: CheckResult
}

export interface RequestEvent {
  request_id: string
  time: string
  method: string
  path: string
  operation: string | null
  api: string | null
  subject: string | null
  roles: string[]
  client_address: string
  decision: Decision
  status: number
  stage: Stage
  code: string | null
  generation: string
  checks: CheckResults | null
  version: number | null
  temporary_rules: number[]
  duration_ms: number
  // The service address the request was bound to, and the path sent to it
  // when the endpoint's forward rule changed it.
  upstream?: string | null
  forwarded_path?: string | null
  modules?: Record<string, CheckResult>
  // path_truncated says the gateway recorded only the start of a long path.
  path_truncated?: true
}

export interface Traffic {
  window_seconds: number
  total: number
  allowed: number
  refused: number
  by_api: { api: string; total: number; allowed: number; refused: number; p50_ms: number; p95_ms: number }[]
  refusal_reasons: { code: string; module?: string; count: number }[]
  per_second: { at: string; allowed: number; refused: number }[]
  // The busiest endpoints, who was refused most, the window before this one
  // (null when this process started after it or dropped requests from it) and
  // response time per chart interval.
  by_operation?: { operation: string; api: string; total: number; allowed: number; refused: number; p50_ms: number; p95_ms: number }[]
  top_refused?: { kind: 'account' | 'address'; id: string; refused: number; latest_code: string; module?: string }[]
  previous?: { total: number; allowed: number; refused: number } | null
  latency?: { at: string; count: number; p50_ms: number; p95_ms: number }[]
  // The window is complete from covers_from; before it the process had not
  // started recording or dropped requests (complete false).
  covers_from?: string
  complete?: boolean
}

const decisionSet = new Set<string>(decisions)
const stageSet = new Set<string>(stages)
const checkResultSet = new Set<string>(checkResults)

function isDecision(raw: unknown): raw is Decision {
  return typeof raw === 'string' && decisionSet.has(raw)
}

function isStage(raw: unknown): raw is Stage {
  return typeof raw === 'string' && stageSet.has(raw)
}

function isCheckResult(raw: unknown): raw is CheckResult {
  return typeof raw === 'string' && checkResultSet.has(raw)
}

function decodeCheckResults(raw: unknown): Decoded<CheckResults | null> {
  if (raw === null) return ok(null)
  if (!isRecord(raw)) return bad
  const { ingress, route, access, token, blocked, role, rate, validation, record } = raw
  if (
    !isCheckResult(ingress) || !isCheckResult(route) || !isCheckResult(access) ||
    !isCheckResult(token) || !isCheckResult(blocked) || !isCheckResult(role) ||
    !isCheckResult(rate) || !isCheckResult(validation) || !isCheckResult(record)
  ) return bad
  return ok({ ingress, route, access, token, blocked, role, rate, validation, record })
}

function decodeNullableInt(raw: unknown): Decoded<number | null> {
  if (raw === null) return ok(null)
  const n = num(raw)
  return n !== undefined && Number.isInteger(n) ? ok(n) : bad
}

function decodeIntArray(raw: unknown): Decoded<number[]> {
  return decodeArray(raw, (item) => {
    const n = num(item)
    return n !== undefined && Number.isInteger(n) ? ok(n) : bad
  })
}

function decodeModules(raw: unknown): Decoded<Record<string, CheckResult> | undefined> {
  if (raw === undefined) return ok(undefined)
  if (!isRecord(raw)) return bad
  const out = Object.create(null) as Record<string, CheckResult>
  for (const [id, value] of Object.entries(raw)) {
    if (!isCheckResult(value)) return bad
    out[id] = value
  }
  return ok(out)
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
  const checks = decodeCheckResults(raw.checks), version = decodeNullableInt(raw.version), temporary_rules = decodeIntArray(raw.temporary_rules)
  const modules = decodeModules(raw.modules)
  if (
    request_id === undefined || time === undefined || method === undefined || path === undefined ||
    client_address === undefined || generation === undefined || status === undefined || duration_ms === undefined ||
    !isDecision(raw.decision) || !isStage(raw.stage) ||
    !operation.ok || !api.ok || !subject.ok || !code.ok || !roles.ok || !upstream.ok || !forwarded_path.ok ||
    !checks.ok || !version.ok || !temporary_rules.ok || !modules.ok
  ) return bad
  if (raw.path_truncated !== undefined && raw.path_truncated !== true) return bad
  return ok({
    request_id, time, method, path, operation: operation.value, api: api.value, subject: subject.value,
    roles: roles.value, client_address, decision: raw.decision, status, stage: raw.stage, code: code.value,
    generation, checks: checks.value, version: version.value, temporary_rules: temporary_rules.value,
    duration_ms, upstream: upstream.value, forwarded_path: forwarded_path.value,
    modules: modules.value, path_truncated: raw.path_truncated,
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
  const code = str(raw.code), count = num(raw.count), module = optStr(raw.module)
  return code !== undefined && count !== undefined && module.ok ? ok({ code, module: module.value, count }) : bad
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
  const id = str(raw.id), refused = num(raw.refused), latest_code = str(raw.latest_code), module = optStr(raw.module)
  return kind && id !== undefined && refused !== undefined && latest_code !== undefined && module.ok ? ok({ kind, id, refused, latest_code, module: module.value }) : bad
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

// apiName names an API; the gateway counts requests that matched no route
// under "unknown".
export function apiName(id: string): string {
  if (id === 'unknown') return 'No route matched'
  return capital(id)
}
