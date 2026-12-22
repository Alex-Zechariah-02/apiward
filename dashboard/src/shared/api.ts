// The protected Admin API's types, and the plain names of its changes.
// Nothing here decides what an administrator may do; the server checks
// every call.

import { etagPattern, pageSize, type Permission } from './contract'
import type { ApiEntry, When } from './rules'

export type { Permission }

export interface SessionInfo {
  name: string
  permissions: Permission[]
  csrf_token: string
  expires_at: string
}

// Outcome is the controller's receipt for a mutation, or its refusal.
export interface Outcome {
  transition_id?: string
  outcome?: string
  reason?: string
  field?: string
  revision?: number
  generation?: string
  candidate?: number
  provisional?: number
  rollback_target?: number
  deadline?: string
  disposition?: string
  override?: number
  target?: string
  expires_at?: string
}

export interface Status {
  state: string
  // admission says whether protected requests are admitted now: "ready", or
  // the reason they are not.
  admission: string
  audit_failed: boolean
  jwt_key_sha256: string
  revision?: number
  generation?: string
  profile?: string
  overrides?: number[]
  not_after?: string
  confirmed?: number
  provisional?: number
  deadline?: string
  // "unreadable" when the gateway could not read its stored policy for this
  // answer: confirmed, provisional and deadline are then unknown, not absent.
  stored_authority?: string
  // build names the running binary and every control compiled into it.
  build: GatewayBuild
  changes: string // moves on every policy publication and blocked-list change, so pages reread
}

export interface GatewayBuild {
  version: string
  go: string
  modules: { id: string; phase: string; version: string }[]
}

interface RateRule {
  algorithm: string
  count: number
  window_seconds: number
  // "subject" counts per account; "client_address" per client address, the
  // only key a public operation may use.
  key: string
}

export interface Operation {
  id: string
  api: string
  method: string
  target: string
  access: string
  auth: string
  body?: { max_bytes: number; schema: unknown }
  headers?: unknown
  rate?: RateRule
  when?: When
  // Members owned by compiled-in modules, by module ID; the gateway checks them.
  [module: string]: unknown
}

// Upstream is a service address: either dial (an address on the gateway's
// computer, plain HTTP) or, from schema version 5, url (an http or https
// origin), with an optional TLS profile and the Host header it receives.
export interface Upstream {
  id: string
  dial?: string
  url?: string
  tls?: string
  host?: 'inbound' | 'upstream'
}

// upstreamAddress is the address an upstream names, in either form.
export function upstreamAddress(upstream: Upstream | undefined): string {
  return upstream?.url ?? upstream?.dial ?? ''
}

// Policy is a schema version 4 or 5 document. It names no accounts: roles
// come from the trusted issuer's tokens and blocking is a separate list.
export interface Policy {
  schema_version: number
  profile: string
  upstreams: Upstream[]
  apis: ApiEntry[]
  operations: Operation[]
  roles: { id: string }[]
  permits: { role: string; operation: string }[]
}

export interface Revision {
  id: number
  parent?: number
  origin: string
  checksum: string
  actor: string
  created_at: string
  document?: Policy
}

export interface Candidate {
  id: number
  parent?: number
  checksum: string
  deny_all: boolean
  status: string
  actor: string
  created_at: string
  document?: Policy
}

// Staged is the answer to a saved draft change: saved is the ID its receipt
// names, and candidate is null when the gateway could not read the record back.
export interface Staged {
  receipt: Outcome
  saved: number
  candidate: Candidate | null
}

export interface Activation {
  revision: number
  candidate: number
  rollback_target: number
  deadline: string
  activated_at: string
  actor: string
  disposition?: string
  resolved_at?: string
  resolved_by?: string
  resolution?: string
}

export interface ControlChange {
  control: string
  target: string
}

export interface ProvisionalView {
  activation: Activation
  changes: ControlChange[]
  generation?: string
}

export interface Override {
  id: number
  type: string
  control: string
  operation: string
  role?: string
  count?: number
  target: string
  base_revision: number
  created_at: string
  expires_at: string
  actor: string
  creation: string
  status: string
  resolved_at?: string
  resolved_by?: string
  resolution?: string
}

export interface OverridesView {
  revision: number
  confirmed: number
  provisional?: number
  overrides: Override[]
  generation?: string
  generation_overrides?: number[]
}

export interface HistoryEntry {
  seq: number
  transition_id: string
  kind: string
  actor: string
  target: string
  expected_revision?: number
  outcome: string
  reason?: string
  revision?: number
  candidate?: number
  recorded_at: string
  published_at?: string
  published_by?: string
  audited_at?: string
}

export interface Page<T> {
  items: T[]
  next?: string
}

// Reply is what one call produced. "unknown" means the request may or may not
// have reached the server: a mutation in that state must be checked before it
// is described as applied or not applied.
// An ok reply's date is the gateway's clock when it answered (its Date
// header), so figures over a time window can be placed without trusting the
// browser's clock.
export type Reply<T> =
  // inexact is the first number in the answer that the browser rounded.
  | { kind: 'ok'; status: number; body: T; etag: string | null; date?: number; inexact?: string }
  // reason is the refusal's own reason when the answer names one beside its error (a refused password).
  // reached is the endpoint an access check's path reaches when it is not the one asked about (null: none).
  // wait is the seconds after which the answer says to ask again (its Retry-After).
  | { kind: 'refused'; status: number; error: string; field?: string; reason?: string; reached?: string | null; outcome?: Outcome; etag: string | null; wait?: number }
  // code is the gateway's answer when one arrived but could not say whether the change was applied.
  | { kind: 'unknown'; message: string; code?: string }
  | { kind: 'aborted' }

// MutationRequest is a complete state-changing call. Resending the same
// object resends the same Idempotency-Key and body, which the server answers
// with its recorded receipt instead of acting twice. body and rawBody are
// mutually exclusive; rawBody is sent byte for byte so the server's strict
// decoder judges the administrator's own text.
interface MutationBase {
  method: 'POST' | 'PUT' | 'DELETE'
  path: string
  ifMatch?: string
  key?: string
}

export type MutationRequest =
  | (MutationBase & { body?: undefined; rawBody?: undefined })
  | (MutationBase & { body: unknown; rawBody?: undefined })
  | (MutationBase & { rawBody: string; body?: undefined })

// committedAnyway says whether a non-success answer still reports a
// committed change: in force but not yet recorded in the security log, or
// stored but not activated. Such a change is never shown as refused. Only the
// answer's outcome says so: a refusal whose own record is missing carries
// the same code, OUTCOME_AUDIT_PENDING.
export function committedAnyway(reply: { outcome?: Outcome }): boolean {
  return reply.outcome?.outcome === 'committed'
}

// describe names a state-changing request in plain words, for the list of
// changes whose outcome is unknown.
export function describe(request: MutationRequest): string {
  const body = (request.body ?? {}) as { revision?: number; candidate?: number }
  // Admin API paths are /admin/<resource>/<id>/<action>.
  const [, , resource, id, action] = request.path.split('/')
  const name = id === undefined ? '' : decodeURIComponent(id)
  if (resource === 'candidates') return request.method === 'DELETE' ? `Withdraw draft change ${name}` : saveLabel(request.ifMatch)
  if (resource === 'provisional') {
    if (id === 'confirm') return `Keep version ${body.revision}`
    if (id === 'rollback') return `Undo version ${body.revision}`
    return `Put draft change ${body.candidate} on trial`
  }
  if (resource === 'overrides') return request.method === 'DELETE' ? `Revoke temporary rule ${name}` : 'Add a temporary rule'
  if (resource === 'blocked-accounts') return request.method === 'DELETE' ? `Unblock ${name}` : `Block ${name}`
  if (resource === 'blocked-addresses') return request.method === 'DELETE' ? `Unblock address ${name}` : `Block address ${name}`
  if (resource === 'keys' && id === 'reload' && action === undefined) return 'Reload the signing keys'
  return `${request.method} ${request.path}`
}

// saveLabel names a draft save by the version it was based on, so a save
// whose base is no longer active is not mistaken for one on the new version.
const etagForm = new RegExp(etagPattern)

function saveLabel(ifMatch: string | undefined): string {
  const base = ifMatch?.match(etagForm)?.[1]
  return base === undefined || base === '0' ? 'Save a draft change' : `Save a draft change based on version ${base}`
}

export const historyPageSize = pageSize
