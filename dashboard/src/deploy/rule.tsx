// Adding a temporary rule: what each rule does, in words, and the step-by-step dialog.

import { useEffect, useEffectEvent, useId, useState, type ReactNode } from 'react'
import { newKey } from '../shared/http'
import type { Outcome, Override, Policy, Reply } from '../shared/api'
import { useMutation } from '../shared/hooks'
import { useQuestion } from '../shared/question'
import { decodeOutcome } from '../shared/decode'
import { MutationResult, Problem, Receipt } from '../shared/replies'
import { Badge, fieldError, MoreDetails } from '../shared/ui'
import { Wizard } from '../shared/dialogs'
import { duration, Time } from '../shared/time'
import type { ViewProps } from '../app/views'
import { defaultRuleSeconds, kinds, RuleAction, RuleLifetime, RuleTarget, type Kind, type Preset, useChoice } from './rule-steps'
import { maxRuleSeconds, minRuleCount, minRuleSeconds } from '../shared/contract'

const kindParts: Record<Kind, { control: 'permit' | 'rate' | 'operation'; type: 'exception' | 'containment' }> = {
  'permit-exception': { control: 'permit', type: 'exception' },
  'permit-containment': { control: 'permit', type: 'containment' },
  'rate-exception': { control: 'rate', type: 'exception' },
  'rate-containment': { control: 'rate', type: 'containment' },
  'operation-containment': { control: 'operation', type: 'containment' },
}

// An exception widens what the base allows and a containment narrows it; the
// Dashboard calls them allowing and restricting temporarily.
export function OverrideKind({ type }: { type: string }) {
  if (type === 'exception') {
    return (
      <Badge tone="pending" glyph="plus">
        Allow Temporarily
      </Badge>
    )
  }
  if (type === 'containment') {
    return (
      <Badge tone="refused" glyph="minus">
        Restrict Temporarily
      </Badge>
    )
  }
  return <Badge tone="neutral">{type}</Badge>
}

// overrideChange says in words what an override does to the base policy.
export function overrideChange(o: Pick<Override, 'type' | 'control' | 'operation' | 'role' | 'count'>, policy?: Policy): string {
  if (o.control === 'rate') {
    const base = policy?.operations.find((op) => op.id === o.operation)?.rate?.count
    return `${o.operation} limited to ${o.count} requests per window${base !== undefined ? ` (policy: ${base})` : ''}`
  }
  if (o.control === 'permit') return `${o.role} ${o.type === 'exception' ? 'may' : 'may not'} call ${o.operation}`
  return `${o.operation} blocked for everyone`
}
// AddRule is the one way to add a temporary rule: a dialog that starts with
// the quick rules and otherwise asks step by step, then shows every choice on
// one review before the gateway is asked. The result stays on the page.
export function AddRule(props: {
  admin: ViewProps['admin']
  policy: Policy
  etag: string | null
  confirmed: number
  created: () => void
  open: boolean
  onClose: () => void
}) {
  const id = useId()
  const [kind, setKind] = useState<Kind>('permit-exception')
  const [operation, setOperation] = useChoice(props.policy.operations)
  const [role, setRole] = useChoice(props.policy.roles)
  const [count, setCount] = useState(String(minRuleCount))
  const [seconds, setSeconds] = useState(String(defaultRuleSeconds))
  const [step, setStep] = useState(0)
  const [validation, setValidation] = useState<{ etag: string | null; open: boolean; seq: number; check: Reply<Outcome> | null; checking: boolean }>({
    etag: props.etag, open: props.open, seq: 0, check: null, checking: false,
  })
  const sameScope = validation.etag === props.etag && validation.open === props.open
  if (!sameScope) {
    setValidation({ etag: props.etag, open: props.open, seq: validation.seq + 1, check: null, checking: false })
    if (validation.etag !== props.etag && step > 0) setStep(0)
  }
  const { check, checking } = sameScope ? validation : { check: null, checking: false }
  const question = useQuestion()
  const resetCheck = () => {
    question.reset()
    setValidation((v) => ({ etag: props.etag, open: props.open, seq: v.seq + 1, check: null, checking: false }))
  }
  const abortCheck = useEffectEvent(() => question.reset())
  useEffect(() => {
    abortCheck()
  }, [props.etag, props.open])
  const mutation = useMutation(props.admin, decodeOutcome, props.created)

  const { control, type } = kindParts[kind]
  const lastReply = mutation.phase.state === 'replied' ? mutation.phase.reply : (check ?? undefined)
  const errors = {
    operation: fieldError(lastReply, 'operation'),
    role: fieldError(lastReply, 'role'),
    count: fieldError(lastReply, 'count'),
    seconds: fieldError(lastReply, 'expires_in_seconds'),
  }

  // The request names only the members its control takes; the server refuses
  // any other member rather than ignoring it.
  function body() {
    const request: Record<string, unknown> = { type, control, operation, expires_in_seconds: Number(seconds) }
    if (control === 'permit') request.role = role
    if (control === 'rate') request.count = Number(count)
    return request
  }

  async function validate() {
    const seq = validation.seq + 1
    setValidation({ etag: props.etag, open: props.open, seq, check: null, checking: true })
    const reply = await question.ask((signal) => props.admin.ask({ path: '/admin/overrides/validate', body: body(), ifMatch: props.etag ?? undefined }, decodeOutcome, signal))
    if (!reply) return
    setValidation((v) => (v.seq === seq ? { ...v, check: reply, checking: false } : v))
  }

  // A quick rule fills every step and goes straight to the review.
  function applyPreset(preset: Preset) {
    setKind(preset.kind)
    setOperation(preset.operation)
    if ('role' in preset) setRole(preset.role)
    if ('count' in preset) setCount(String(preset.count))
    setSeconds(String(preset.seconds))
    resetCheck()
    setStep(3)
  }

  function close() {
    props.onClose()
    setStep(0)
    resetCheck()
  }

  const base = props.policy.operations.find((op) => op.id === operation)
  const lifetime = Number(seconds)
  const lifetimeText = Number.isInteger(lifetime) && lifetime > 0 ? duration(lifetime) : `${seconds} seconds`
  // An allowance for a role that may already call the endpoint, or a
  // restriction for one that may not, changes nothing and the gateway refuses
  // it, so such a role is marked before it is chosen.
  const permitted = (roleId: string) => props.policy.permits.some((permit) => permit.role === roleId && permit.operation === operation)
  const roleNote = (roleId: string) => {
    if (control !== 'permit') return ''
    if (type === 'exception' && permitted(roleId)) return 'already allowed'
    if (type === 'containment' && !permitted(roleId)) return 'not allowed now'
    return ''
  }
  const checkResult =
    check?.kind === 'ok' ? (
      <div className="notice tone-ok">
        <p className="notice-title">The gateway would accept it now. Nothing has been created.</p>
        <p>
          If added now, it ends at <Time value={check.body.expires_at} />.
        </p>
        <MoreDetails
          facts={[
            ['Target', check.body.target],
            ['Expires', check.body.expires_at],
          ]}
        />
      </div>
    ) : check ? (
      <Problem reply={check} />
    ) : null
  // An edit forgets an earlier check.
  function edit<T>(set: (value: T) => void) {
    return (value: T) => {
      set(value)
      resetCheck()
    }
  }
  const sentence = overrideChange({ type, control, operation, role, count: Number(count) })
  const review: [string, ReactNode][] = [
    ['Action', kinds.find((k) => k.id === kind)?.label],
    [
      'Endpoint',
      <>
        <code>{operation}</code>
        {base ? <span className="muted"> {`${base.method} ${base.target}`}</span> : null}
      </>,
    ],
  ]
  const roleCell = <code>{role}</code>
  if (control === 'permit') review.push(['Role', roleCell])
  if (control === 'rate')
    review.push(['Requests per window', `${count}${base?.rate ? ` per ${base.rate.window_seconds} s (the policy allows ${base.rate.count})` : ''}`])
  review.push(['Lasts', `${lifetimeText} from the next request. It cannot be extended; it can be revoked early.`])
  review.push(['Policy', `Version ${props.confirmed} stays as it is.`])

  return (
    <>
      <MutationResult<Outcome>
        mutation={mutation}
        onRefresh={props.created}
        success={(o) => (
          <>
            <p className="notice-title">
              Rule {o.override} added. It ends at <Time value={o.expires_at} /> unless revoked earlier.
            </p>
            <p>The policy is unchanged. Active Rules shows whether the rule still applies.</p>
            <Receipt outcome={o} />
          </>
        )}
      />
      {props.open ? (
        <Wizard
          title="Add a Temporary Rule"
          finishLabel="Add Rule"
          finishDisabled={mutation.pending || !props.etag}
          step={step}
          onStep={setStep}
          onClose={close}
          onFinish={() => {
            if (!props.etag) return
            close()
            mutation.run({ method: 'POST', path: '/admin/overrides', body: body(), ifMatch: props.etag, key: newKey() })
          }}
          steps={[
            {
              title: 'What to Do',
              body: (
                <RuleAction id={id} policy={props.policy} kind={kind} edit={edit} setKind={setKind} applyPreset={applyPreset} />
              ),
            },
            {
              title: control === 'permit' ? 'Endpoint and Role' : 'Endpoint',
              problem: !props.policy.operations.length
                ? 'This policy has no endpoints.'
                : control === 'permit' && roleNote(role)
                  ? `${role} is ${roleNote(role)} on ${operation}. Choose another role or endpoint.`
                  : control === 'rate' && !(Number.isInteger(Number(count)) && Number(count) >= minRuleCount)
                    ? `Enter a whole number of requests, at least ${minRuleCount}.`
                    : undefined,
              body: (
                <RuleTarget
                  id={id}
                  policy={props.policy}
                  errors={errors}
                  control={control}
                  base={base}
                  roleNote={roleNote}
                  operation={operation}
                  role={role}
                  count={count}
                  edit={edit}
                  setOperation={setOperation}
                  setRole={setRole}
                  setCount={setCount}
                />
              ),
            },
            {
              title: 'How Long',
              problem:
                Number.isInteger(lifetime) && lifetime >= minRuleSeconds && lifetime <= maxRuleSeconds
                  ? undefined
                  : `Enter a whole number of seconds from ${minRuleSeconds} to ${maxRuleSeconds}.`,
              body: (
                <RuleLifetime id={id} errors={errors} lifetime={lifetime} seconds={seconds} edit={edit} setSeconds={setSeconds} />
              ),
            },
            {
              title: 'Review',
              body: (
                <>
                  <p className="review-summary">
                    <strong>{sentence}</strong>, for {lifetimeText}.
                  </p>
                  <dl className="facts review-facts">
                    {review.map(([term, value]) => (
                      <div className="fact" key={term}>
                        <dt>{term}</dt>
                        <dd>{value}</dd>
                      </div>
                    ))}
                  </dl>
                  <div className="actions">
                    <button type="button" className="btn" onClick={validate} disabled={checking || mutation.pending}>
                      {checking ? 'Checking…' : 'Check with the Gateway'}
                    </button>
                    <button type="button" className="link-button" onClick={() => setStep(0)}>
                      Change Choices
                    </button>
                  </div>
                  <div aria-live="polite">{checkResult}</div>
                </>
              ),
            },
          ]}
        />
      ) : null}
    </>
  )
}
