// The Access Checker page: the gateway's answer to who may call an endpoint.

import { useEffect, useEffectEvent, useId, useState, type FormEvent } from 'react'
import type { Candidate, Operation, Reply, Revision } from '../shared/api'
import { decodeCandidate, decodeRevision } from '../shared/decode'
import { useRereadWhen, useResource } from '../shared/hooks'
import { useGatewayState } from '../shared/context'
import { useQuestion } from '../shared/question'
import { Badge, describedBy, Field } from '../shared/ui'
import { uncheckedWords } from '../shared/checks'
import { PageHeader } from '../app/header'
import { Problem } from '../shared/replies'
import type { ViewProps } from '../app/views'
import { parseCandidateChoice, useValidatedCandidates } from '../policy/candidates'
import { decodeAccessAnswer, type AccessAnswer } from './decode'

const checkWords: Record<string, string> = {
  route: 'No endpoint matches this method and path.',
  access: 'The endpoint is switched off for everyone (access deny).',
  blocked: 'The account is on the blocked list.',
  role: 'None of these roles has permission for the endpoint.',
  forward: "The API's forward rule makes this path invalid, so it is never forwarded.",
}

// samplePath is the path a prefix endpoint is checked with until the
// administrator types one: the prefix with "example" after it.
function samplePath(target: string): string {
  return target.endsWith('/*') ? target.slice(0, -1) + 'example' : ''
}

// conditionsOf is a request that meets an endpoint's host and header
// conditions: its first host (a sample name under a wildcard) and its header
// values. The gateway still decides which endpoint the request selects.
function conditionsOf(operation: Operation): { host: string; headers: Record<string, string> } | null {
  const when = operation.when
  if (!when) return null
  const host = when.hosts?.[0]?.replace(/^\*\./, 'example.') ?? ''
  return { host, headers: Object.fromEntries((when.headers ?? []).map((h) => [h.name, h.value])) }
}


export function AccessCheckView({ admin }: ViewProps) {
  const id = useId()
  const state = useGatewayState()
  // The draft list is read again when the gateway status changes and when the
  // Policy field is entered, since a draft saved elsewhere changes no status.
  const drafts = useValidatedCandidates(admin)
  useRereadWhen(state.version, drafts.refresh)
  const open = drafts.items
  const [form, setFields] = useState<{ role: string; subject: string; endpoint: string; path: string; candidate: number | null }>({
    role: '',
    subject: '',
    endpoint: '',
    path: '',
    candidate: null,
  })
  // An answer is shown only while it answers the form as it stands: a changed
  // form drops the verdict on screen and aborts any question still on its way.
  const question = useQuestion()
  const setForm = (next: typeof form) => {
    question.reset()
    setFields(next)
    setGone(null)
    setReply(null)
    setPending(false)
    setStale(false)
  }
  // The endpoints and roles offered are those of the policy being checked. The
  // policy in force is the version the gateway serves: during a trial the
  // version on trial, not the kept version that /admin/policy answers.
  const served = state.facts?.revision
  const policy = useResource<Revision | Candidate>(
    (signal) =>
      form.candidate !== null
        ? admin.get(`/admin/candidates/${form.candidate}`, decodeCandidate, signal)
        : served !== undefined
          ? admin.get(`/admin/revisions/${served}`, decodeRevision, signal)
          : admin.get('/admin/policy', decodeRevision, signal),
    [form.candidate, served],
  )
  const [reply, setReply] = useState<Reply<AccessAnswer> | null>(null)
  const [sent, setSent] = useState<ReturnType<typeof conditionsOf>>(null)
  const [pending, setPending] = useState(false)
  // stale says the gateway answered with a newer policy than the one shown; it
  // stays through the reread it causes, until the next check or form change.
  const [stale, setStale] = useState(false)
  const policyBody = policy.reply?.kind === 'ok' ? policy.reply.body : undefined
  // A failed status read is part of the key: without the status the page cannot
  // tell when an answer stops being true, so the one on screen is dropped.
  const policyKey = policyBody ? `${form.candidate ?? 'live'}:${policyBody.id}:${state.version}:${state.failed}` : ''
  const [seenPolicy, setSeenPolicy] = useState(policyKey)
  if (seenPolicy !== policyKey) {
    setSeenPolicy(policyKey)
    setReply(null)
    setSent(null)
    setPending(false)
  }
  // A draft withdrawn or established elsewhere leaves the list: the page then
  // checks the policy in force, as the Policy field shows, and says why.
  const [gone, setGone] = useState<number | null>(null)
  if (form.candidate !== null && drafts.read && !open.some((c) => c.id === form.candidate)) {
    setGone(form.candidate)
    setFields({ ...form, candidate: null })
    setReply(null)
    setSent(null)
    setPending(false)
  }
  const abortQuestion = useEffectEvent(() => question.reset())
  useEffect(() => {
    abortQuestion()
  }, [policyKey])
  const document = policyBody?.document
  const operations = document?.operations ?? []
  // The role asked about is one the chosen policy defines: a role kept from
  // another policy is neither shown nor sent.
  const role = document?.roles.some((r) => r.id === form.role) ? form.role : ''
  const chosen = operations.find((op) => op.id === form.endpoint)
  const pathError =
    reply?.kind === 'refused' && reply.field === 'path'
      ? reply.reached
        ? `This path reaches endpoint ${reply.reached} first. Type a path that only the chosen endpoint matches.`
        : reply.reached === null
          ? 'This path reaches no endpoint. Type a path under the prefix.'
          : 'The gateway does not accept this path. Type a path that starts with / and has no query.'
      : undefined

  async function check(event: FormEvent) {
    event.preventDefault()
    const operation = operations.find((op) => op.id === form.endpoint)
    if (!operation) return
    const conditions = conditionsOf(operation)
    setStale(false)
    setPending(true)
    const answer = await question.ask((signal) =>
      admin.ask(
        {
          path: '/admin/access-check',
          body: {
            method: operation.method,
            // A prefix endpoint is checked with the path typed for it. The
            // gateway refuses a path that reaches another endpoint.
            path: operation.target.endsWith('/*') ? form.path : operation.target,
            operation: operation.id,
            roles: role ? [role] : [],
            subject: form.subject.trim() || null,
            candidate: form.candidate,
            ...conditions,
          },
        },
        decodeAccessAnswer,
        signal,
      ),
    )
    if (!answer) return
    setPending(false)
    // An answer from another generation than the status names checked a policy
    // this page does not show yet: it is dropped and the status read again.
    const generation = state.facts?.generation
    if (answer.kind === 'ok' && form.candidate === null && generation !== undefined && answer.body.generation !== generation) {
      setStale(true)
      state.refresh()
      return
    }
    setSent(conditions)
    setReply(answer)
  }

  return (
    <>
      <PageHeader title="Access Checker" lede="Ask the gateway whether a role may call an endpoint, and which check decides." />
      <form className="section card card-pad log-form" onSubmit={check} aria-label="Check Access">
        <Field
          id={`${id}-candidate`}
          label="Policy"
          hint={drafts.failed ? 'The draft change list could not be read again. It shows the drafts from the last successful read.' : undefined}
        >
          <select
            id={`${id}-candidate`}
            className="input"
            value={form.candidate ?? ''}
            onFocus={drafts.refresh}
            onChange={(e) => setForm({ ...form, candidate: parseCandidateChoice(e.target.value, open) })}
          >
            <option value="">The policy in force</option>
            {open.map((c) => (
              <option key={c.id} value={c.id}>
                Draft change {c.id}
              </option>
            ))}
          </select>
        </Field>
        <Field id={`${id}-role`} label="Role">
          <select id={`${id}-role`} className="input" value={role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
            <option value="">No role</option>
            {document?.roles.map((role) => (
              <option key={role.id} value={role.id}>
                {role.id}
              </option>
            ))}
          </select>
        </Field>
        <Field id={`${id}-endpoint`} label="Endpoint" wide>
          <select
            id={`${id}-endpoint`}
            className="input"
            value={form.endpoint}
            onChange={(e) => setForm({ ...form, endpoint: e.target.value, path: samplePath(operations.find((op) => op.id === e.target.value)?.target ?? '') })}
            required
          >
            <option value="">Choose an endpoint</option>
            {operations.map((op) => (
              <option key={op.id} value={op.id}>
                {op.method} {op.target} ({op.id})
              </option>
            ))}
          </select>
        </Field>
        {chosen?.target.endsWith('/*') ? (
          <Field id={`${id}-path`} label="Path" hint={`A path under ${chosen.target.slice(0, -1)}. The gateway answers only for a path that reaches this endpoint.`} error={pathError}>
            <input id={`${id}-path`} className="input mono" value={form.path} onChange={(e) => setForm({ ...form, path: e.target.value })} aria-invalid={pathError ? true : undefined} aria-describedby={describedBy(`${id}-path`, 'hint', pathError)} spellCheck={false} autoComplete="off" />
          </Field>
        ) : null}
        <Field id={`${id}-subject`} label="Account (optional)">
          <input id={`${id}-subject`} className="input mono" value={form.subject} onChange={(e) => setForm({ ...form, subject: e.target.value })} spellCheck={false} autoComplete="off" />
        </Field>
        <div className="log-form-actions">
          <button type="submit" className="btn btn-primary" disabled={pending || policy.loading || !operations.some((op) => op.id === form.endpoint)}>
            {pending ? 'Checking…' : 'Check Access'}
          </button>
        </div>
        <p className="hint log-form-hint">The role stands for a role in a verified sign-in token. Give an account to also check the blocked list, which a public endpoint does not use.</p>
      </form>
      {policy.reply && policy.reply.kind !== 'ok' ? <Problem reply={policy.reply} /> : null}
      {state.failed ? (
        <p role="status" className="notice tone-pending">
          The gateway's status could not be read, so this page cannot tell when an answer goes out of date. Check again before you rely on one.
        </p>
      ) : null}
      {gone !== null ? <p className="notice tone-pending">Draft change {gone} is no longer open, so the page checks the policy in force.</p> : null}
      {stale ? <p className="notice tone-pending">The policy in force changed since this page read it. The page reads it again: check again.</p> : null}
      {reply && reply.kind !== 'ok' ? <Problem reply={reply} /> : null}
      {reply?.kind === 'ok' ? <AccessResult answer={reply.body} sent={sent} /> : null}
    </>
  )
}

function AccessResult({ answer, sent }: { answer: AccessAnswer; sent: ReturnType<typeof conditionsOf> }) {
  const sentParts = [
    ...(sent?.host ? [['host', sent.host]] : []),
    ...Object.entries(sent?.headers ?? {}).map(([name, value]) => ['header', `${name}: ${value}`]),
  ]
  const allowed = answer.decision === 'allowed'
  return (
    <section className="section card card-pad" aria-labelledby="access-result" aria-live="polite">
      <h2 id="access-result" className="access-verdict">
        <Badge tone={allowed ? 'ok' : 'refused'}>{allowed ? 'Allowed' : 'Refused'}</Badge>{' '}
        {allowed ? (answer.public ? 'A public endpoint: anyone may call it.' : 'These checks pass.') : checkWords[answer.check ?? ''] ?? answer.code}
      </h2>
      <p className="hint">
        {answer.candidate ? `Checked against draft change ${answer.candidate}, with the temporary rules in force.` : 'Checked against the policy in force, including temporary rules.'}{' '}
        {answer.ignored_roles.length ? `Roles the policy does not define are ignored: ${answer.ignored_roles.join(', ')}.` : ''}
      </p>
      {sentParts.length ? (
        <p className="hint">
          Checked as a request with{' '}
          {sentParts.map(([kind, value], i) => (
            <span key={value}>
              {i ? ' and ' : ''}
              {kind} <code>{value}</code>
            </span>
          ))}
          , the endpoint's conditions.{' '}
          {answer.operation ? (
            <>
              The gateway selected <code>{answer.operation}</code>.
            </>
          ) : null}
        </p>
      ) : null}
      {answer.forwarded_path ? (
        <p className="hint">
          Forwarded As: the service receives <code>{answer.forwarded_path}</code>.
        </p>
      ) : null}
      {answer.not_checked.length ? (
        <p className="hint">
          A real request must also pass {answer.not_checked.length === 1 ? 'one check' : `${answer.not_checked.length} checks`} not made here:{' '}
          {answer.not_checked.map((step) => uncheckedWords[step] ?? step).join('; ')}. These were not checked.
        </p>
      ) : null}
    </section>
  )
}
