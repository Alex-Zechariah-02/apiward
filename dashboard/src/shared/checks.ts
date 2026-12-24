// The gateway's request checks, in the fixed order it applies them, with one
// vocabulary for their results and an explanation of each check.

import { stages as order, type Control, type Decision, type Permission, type Refusal, type Stage, type Unchecked } from './contract'
import type { CheckResult, CheckResults, RequestEvent } from './wire'

export type { Decision, Stage }

export interface Check {
  id: Stage
  name: string
  // plain says what the check does, for an administrator new to policies.
  plain: string
  // technical says how it works and what the gateway answers when it refuses.
  technical: string
}

const ingressCheck = {
  id: 'ingress' as const,
  name: 'Ingress',
  plain: 'The gateway checks that the request is well-formed, within the size limit, and not from a blocked address before matching a route.',
  technical: 'Request form, canonical path, global body ceiling, in-flight limit and blocked-address list. Refusals: 400, 403 address_blocked, 413, 503 overloaded.',
}

const texts: Record<Stage, Omit<Check, 'id'>> = {
  route: {
    name: 'Route',
    plain: 'The gateway finds the endpoint that matches the request method and path. If no endpoint matches, it refuses the request.',
    technical: 'Matches against the active policy version; the most specific target wins. Refusals: 404 not_found, 405 method_not_allowed (with an Allow header).',
  },
  access: {
    name: 'Access',
    plain: 'The policy can close an endpoint to all callers. A closed endpoint refuses every request, also from signed-in accounts.',
    technical: 'Endpoint access "deny" refuses with 403 forbidden. Default deny: only endpoints set to "allow" continue.',
  },
  token: {
    name: 'Sign-In',
    plain: 'The request must carry a valid sign-in token from the trusted sign-in service. Public endpoints do not need one.',
    technical: 'RS256 JWT: signature by key ID (kid) from a trusted issuer, issuer, audience and expiry. Refusal: 401 unauthenticated. Skipped for auth "none".',
  },
  blocked: {
    name: 'Blocked List',
    plain: 'The gateway refuses an account that an administrator has blocked. A block takes effect at once, also when the token is still valid.',
    technical: 'The token subject is checked against the blocked-accounts list, which is separate from the policy. Refusal: 403 account_blocked.',
  },
  permit: {
    name: 'Role',
    plain: 'One of the account’s roles must have permission to call this endpoint.',
    technical: 'RBAC: roles come only from the verified token and count only if the policy defines them. Refusal: 403 forbidden.',
  },
  rate: {
    name: 'Rate',
    plain: 'Each account can send only a set number of requests in a period. Public endpoints count requests per client address.',
    technical: 'Weighted sliding-window limit per account, or per client IP for public endpoints. Refusal: 429 rate_limited.',
  },
  validation: {
    name: 'Body',
    plain: 'The gateway makes sure the request has the expected form: a JSON body of the permitted size, with the required fields and no unknown fields.',
    technical: 'Bounded JSON Schema validation, Content-Type and size limits, duplicate members; checked after the route, the sign-in, the roles and the rate limit, before the request is recorded. Refusals: 400 bad_request, 413, 415.',
  },
  record: {
    name: 'Record',
    plain: 'The gateway writes the request to the security log before it sends it on. If it cannot write the record, it refuses the request, so no request passes unrecorded.',
    technical: 'Durable request.admitted audit write, fail closed. Refusal: 503 gateway_unavailable. Also refused here when no active policy is loaded.',
  },
  forward: {
    name: 'Forward',
    plain: 'The gateway sends the request to the service address of the endpoint’s API and returns the answer.',
    technical: 'Reverse proxy to the bound service address only. Refusals: 502 upstream_unavailable; 504 upstream_timeout, where the outcome is unknown.',
  },
}

// stages is the gateway's own order of its checks, each with its words.
export const stages: Check[] = order.map((id) => ({ id, ...texts[id] }))

// The checks shown for one request, in gateway order: the nine recorded checks
// of event.checks followed by forwarding.
export interface RequestCheck {
  id: keyof CheckResults | 'forward'
  name: string
  plain: string
  technical: string
}

export const requestChecks: RequestCheck[] = [
  ingressCheck,
  ...stages.map((stage) => ({
    ...stage,
    id: (stage.id === 'permit' ? 'role' : stage.id) as keyof CheckResults | 'forward',
  })),
]

// The result of one check for one request, in the same words on every page.
export type StepState = 'passed' | 'refused' | 'unknown' | 'skipped' | 'unreached' | 'inapplicable' | 'unrecorded'

export const stepWords: Record<StepState, string> = {
  passed: 'Passed',
  refused: 'Refused Here',
  unknown: 'Outcome Unknown',
  skipped: 'Not Checked',
  unreached: 'Not Reached',
  inapplicable: 'Not Applicable',
  unrecorded: 'Not Recorded',
}

export const checkResultState: Record<CheckResult, StepState> = {
  PASS: 'passed',
  REJECT: 'refused',
  FAIL: 'unknown',
  NE: 'unreached',
  NA: 'inapplicable',
}

// The outcome of a whole request: failed is the gateway's own error,
// upstream_failed a service address that gave no complete answer, and
// unknown an admission reconciled after an unclean stop.
export const decisionWords: Record<Decision, string> = {
  allowed: 'Allowed',
  refused: 'Refused',
  failed: 'Gateway Error',
  upstream_failed: 'Outcome Unknown',
  unknown: 'Unknown (Unclean Stop)',
}

// refusedDecision is the one decision the word Refused names, in every filter
// and query: a gateway error or a cut-off service answer has its own word.
export const refusedDecision = 'refused' satisfies Decision

// The administrator permissions in plain words; the exact names stay beside them.
export const permissionWords: Record<string, string> = {
  read: 'View Status',
  read_history: 'View History',
  manage_subjects: 'Block Accounts',
  manage_policy: 'Change Policy',
} satisfies Record<Permission, string>

// uncheckedWords names each check the Access Checker cannot make, as the
// gateway lists it in an answer's not_checked (compile/access.go Decide).
export const uncheckedWords: Record<string, string> = {
  address: 'the client address allow list, which depends on where the request comes from',
  token: 'a valid sign-in token',
  rate: 'the rate limit, which depends on live traffic',
  body: 'the request body rules, which depend on the real body',
  modules: "the endpoint's added checks, which run only on a real request",
} satisfies Record<Unchecked, string>

// Plain words for the gateway's refusal codes; the code stays one
// hover away. A module may answer a code of its own, which shows as it is.
const reasons: Partial<Record<string, string>> = {
  bad_request: 'Request Refused by Validation',
  unauthenticated: 'Not Signed In or Token Not Accepted',
  forbidden: 'No Permission',
  account_blocked: 'Account Blocked',
  address_blocked: 'Address Blocked',
  address_not_allowed: 'Address Not Allowed for This API',
  cors_preflight: 'Browser Preflight Answered',
  cors_refused: 'Browser Preflight Refused',
  not_found: 'No Such Route',
  method_not_allowed: 'Method Not Allowed',
  payload_too_large: 'Body Too Large',
  unsupported_media_type: 'Body Not JSON',
  rate_limited: 'Too Many Requests',
  upstream_unavailable: 'Service Unreachable',
  gateway_unavailable: 'Gateway Could Not Record or Decide',
  upstream_timeout: 'Service Too Slow; Outcome Unknown',
  upstream_incomplete: 'Service Answer Cut Off; Outcome Unknown',
  internal_error: 'Gateway Error',
  path_not_canonical: 'Path Not in Canonical Form',
  overloaded: 'Gateway Busy; Request Not Sent',
  upstream_busy: 'Service Busy; Request Not Sent',
  max_forwards: 'Hop Limit Reached; Answered by the Gateway',
} satisfies Record<Refusal, string>

export function reasonOf(code: string | null): string {
  return code ? (reasons[code] ?? code) : 'Allowed'
}

// refusalOf gives the reason of one request. The refusal code of a module
// stays as it is, because a module can choose the text of a gateway code.
export function refusalOf({ code, modules }: Pick<RequestEvent, 'code' | 'modules'>): string {
  return code && Object.values(modules ?? {}).includes('REJECT') ? code : reasonOf(code)
}

// countedReason gives the reason of a group of refusals. The code of a module
// stays as it is, with the ID of the module that chose it.
export function countedReason(code: string | null, module?: string): string {
  return code && module ? `${code} (Module ${module})` : reasonOf(code)
}

// The kinds of control the gateway reports as changed, in plain words. A
// permit target is written "ROLE:operation".
export const controlWords: Record<string, string> = {
  upstream: 'service address',
  api: 'API',
  operation: 'endpoint',
  rate: 'rate limit',
  role: 'role',
  permit: 'permission',
} satisfies Record<Control, string>
