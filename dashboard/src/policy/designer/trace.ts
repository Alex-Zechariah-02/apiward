import { upstreamAddress, type Operation, type Policy } from '../../shared/api'
import { stages, type Check, type Stage, type StepState } from '../../shared/checks'
import { keyText } from '../../shared/rate'

// The Designer's trace: the checks one caller's request meets on one endpoint, in the gateway's order.

interface TraceStep {
  name: string
  // check explains the step; the blocked-address step, made before routing, has none.
  check?: Check
  state: Extract<StepState, 'passed' | 'refused' | 'inapplicable' | 'unreached'>
  text: string
}
export const traceExplanation =
  'This explains the policy document. The Gateway decides each request, and active temporary overrides can change the result.'

// Verdict is what one check makes of the request; refused and applicable say false and true when left out.
interface Verdict {
  text: string
  refused?: boolean
  applicable?: boolean
}

// who is "none" (no token) or "role:<id>" (a token carrying that role).
export function trace(policy: Policy, who: string, operation: Operation): TraceStep[] {
  const signIn = operation.auth !== 'none'
  const roles = who.startsWith('role:') ? [who.slice(5)] : []
  const permitted = policy.permits.some((permit) => permit.operation === operation.id && roles.includes(permit.role))
  const body = operation.body
    ? `body up to ${operation.body.max_bytes} B matching its schema (400 otherwise)`
    : 'no body accepted (400 if one is sent)'
  const headers =
    operation.headers && typeof operation.headers === 'object'
      ? (operation.headers as { properties?: Record<string, unknown> }).properties
      : undefined
  const api = policy.apis.find((item) => item.id === operation.api)
  const upstream = policy.upstreams.find((item) => item.id === api?.upstream)
  const verdicts: Record<Stage, Verdict> = {
    route: { text: `${operation.method} ${operation.target}. A request whose path also matches a more specific target is routed there instead.` },
    access: {
      text: operation.access === 'deny' ? '403 forbidden: the endpoint is set to Access: Deny.' : 'The endpoint allows requests.',
      refused: operation.access === 'deny',
    },
    token: {
      text: !signIn
        ? 'Public endpoint: no token is read.'
        : who === 'none'
          ? '401: a valid token is required'
          : 'A valid token from the trusted issuer is required; this trace does not verify one. Its roles are kept only if this policy defines them.',
      refused: who === 'none',
      applicable: signIn,
    },
    // Never refused here: the trace reads only the policy, not the blocked list.
    blocked: {
      text: signIn ? 'An account on the blocked list is refused (403 account_blocked). The list is kept apart from the policy.' : 'Public endpoint: no account to check.',
      applicable: signIn,
    },
    permit: {
      text: !signIn ? 'Public endpoint: no role to check.' : permitted ? 'A held role has permission.' : '403: no permission',
      refused: !permitted,
      applicable: signIn,
    },
    rate: {
      text: operation.rate
        ? `limited to ${operation.rate.count} per ${operation.rate.window_seconds} s per ${keyText(operation.rate.key)} (429 beyond)`
        : 'no rate limit',
    },
    validation: { text: `${body}${headers ? `; declared headers: ${Object.keys(headers).join(', ')}` : ''}` },
    record: { text: 'recorded in the security log before forwarding (503 if it cannot be written)' },
    forward: { text: `${operation.api} → ${upstream?.id ?? 'missing service address'} ${upstreamAddress(upstream)}` },
  }
  // The gateway refuses a blocked client address before it routes the request.
  const ingress: TraceStep = {
    name: 'Blocked Address',
    state: 'passed',
    text: 'A blocked client address is refused (403 address_blocked). Blocked addresses are kept apart from the policy.',
  }
  const steps = [ingress]
  let stopped = false
  for (const check of stages) {
    const { text, refused = false, applicable = true } = verdicts[check.id]
    const state = stopped ? 'unreached' : !applicable ? 'inapplicable' : refused ? 'refused' : 'passed'
    steps.push({ name: check.name, check, state, text: stopped ? '' : text })
    if (state === 'refused') stopped = true
  }
  return steps
}
