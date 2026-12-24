// An endpoint in the box editor: its fields, with the JSON editors for its schemas, and its checks in order.

import type { ReactNode } from 'react'
import type { Operation, Policy } from '../../shared/api'
import { isRecord } from '../../shared/decode'
import { closedBodySchema, openHeaderSchema, startBody, startRate, type BoxKey } from './model'
import { stages, type Check } from '../../shared/checks'
import { methods, rateKeys, type RateKey, type Stage } from '../../shared/contract'
import { usualKey } from '../../shared/rate'
import { RequestRules } from '../request-rules'
import { SchemaEditor } from './schema'

// The form helpers ObjectForm lends to the endpoint fields.
type Input = (name: string, label: string, value: string | number, update: (value: string) => void, hint?: string, type?: string) => ReactNode
type Select = (name: string, label: string, value: string, values: string[], update: (value: string) => void) => ReactNode

// keyLabels names each key a limit may count by, as a choice.
const keyLabels: Record<RateKey, string> = { subject: 'Per Account', client_address: 'Per Client Address' }

// OperationFields edits an endpoint: its route, API, access, token, rate limit,
// and body and header rules.
export function OperationFields(props: {
  operation: Operation
  policy: Policy
  editable: boolean
  id: string
  selection: BoxKey
  fieldId: (name: string) => string
  input: Input
  select: Select
  patch: (update: Partial<Operation>) => void
  onChange: (policy: Policy) => void
  onBufferIssue: (key: string, issue: string | null) => void
  // askPublic opens the Make Public confirmation for the endpoint as it is now.
  askPublic: () => void
}) {
  const { operation, policy, editable, id, selection, fieldId, input, select, patch, onChange, onBufferIssue, askPublic } = props
  const rate = operation.rate
  const body = operation.body
  return (
    <>
      {select('method', 'Method', operation.method, [...methods], (method) => patch({ method }))}
      {input(
        'target',
        'Target',
        operation.target,
        (target) => patch({ target }),
        'Exact path, or prefix ending /*. Starts with /; no empty, . or .. segments, encoded characters or backslashes.',
      )}
      {select(
        'api',
        'API',
        operation.api,
        policy.apis.map((api) => api.id),
        (api) => patch({ api }),
      )}
      <fieldset id={fieldId('access')} className="designer-choice">
        <legend>Endpoint Access</legend>
        {(['allow', 'deny'] as const).map((access) => (
          <label key={access}>
            <input
              type="radio"
              name={fieldId('access')}
              value={access}
              checked={operation.access === access}
              disabled={!editable}
              onChange={() => patch({ access })}
            />{' '}
            {access}
          </label>
        ))}
      </fieldset>
      <fieldset id={fieldId('token')} className="designer-choice">
        <legend>Token</legend>
        {(
          [
            { value: 'required', label: 'Required' },
            { value: 'none', label: 'Public (No Token)' },
          ] as const
        ).map((auth) => (
          <label key={auth.value}>
            <input
              type="radio"
              name={fieldId('auth')}
              checked={operation.auth === auth.value}
              disabled={!editable}
              onChange={() => {
                const rateChanges = operation.rate && operation.rate.key !== usualKey(auth.value)
                if (auth.value === 'none' && (rateChanges || policy.permits.some((permit) => permit.operation === id)))
                  askPublic()
                else patch({ auth: auth.value })
              }}
            />{' '}
            {auth.label}
          </label>
        ))}
      </fieldset>
      <div className="field field-wide" id={fieldId('rate')}>
        <label className="designer-option">
          <input
            type="checkbox"
            checked={!!operation.rate}
            disabled={!editable}
            onChange={(event) => {
              const next = structuredClone(policy)
              const target = next.operations.find((entry) => entry.id === id)
              if (!target) return
              if (event.target.checked) target.rate = { algorithm: 'sliding-window', key: usualKey(operation.auth), ...startRate }
              else delete target.rate
              onChange(next)
            }}
          />{' '}
          Rate limit
        </label>
        <p className="hint">Sliding window, per endpoint. Counters survive policy changes.</p>
      </div>
      {rate ? (
        <>
          <fieldset id={fieldId('rate-key')} className="designer-choice">
            <legend>Count Requests</legend>
            {rateKeys.map((key) => (
              <label key={key}>
                <input
                  type="radio"
                  name={fieldId('rate-key')}
                  checked={rate.key === key}
                  disabled={!editable || (key === 'subject' && operation.auth === 'none')}
                  onChange={() => patch({ rate: { ...rate, key } })}
                />{' '}
                {keyLabels[key]}
                {key === 'subject' && operation.auth === 'none' ? <span className="hint"> (needs a token)</span> : null}
              </label>
            ))}
          </fieldset>
          {input(
            'rate-count',
            'Request count',
            rate.count,
            (value) => patch({ rate: { ...rate, count: Number(value) } }),
            undefined,
            'number',
          )}
          {input(
            'rate-window',
            'Window (seconds)',
            rate.window_seconds,
            (value) => patch({ rate: { ...rate, window_seconds: Number(value) } }),
            undefined,
            'number',
          )}
        </>
      ) : null}
      <div className="field field-wide" id={fieldId('validation')}>
        <label className="designer-option">
          <input
            type="checkbox"
            checked={!!body}
            disabled={!editable}
            onChange={(event) => {
              const next = structuredClone(policy)
              const target = next.operations.find((entry) => entry.id === id)
              if (!target) return
              // Starts closed: an empty object, so nothing is accepted until members are declared.
              if (event.target.checked) target.body = { max_bytes: startBody, schema: structuredClone(closedBodySchema) }
              else delete target.body
              onChange(next)
            }}
          />{' '}
          Body rule
        </label>
        {body && admits(body.schema) === 'none' ? (
          <p className="hint">This schema accepts only an empty JSON object. Declare the members to accept under properties.</p>
        ) : null}
      </div>
      {body ? (
        <>
          {input(
            'body-max',
            'Maximum body bytes',
            body.max_bytes,
            (value) => patch({ body: { ...body, max_bytes: Number(value) } }),
            undefined,
            'number',
          )}
          <SchemaEditor
            // One editor per endpoint: its unmount clears the issue it raised, never another endpoint's.
            key={`${selection}.body`}
            label="Body Schema (JSON)"
            value={body.schema}
            editable={editable}
            onChange={(schema) => patch({ body: { ...body, schema } })}
            onIssue={(issue) => onBufferIssue(`${selection}.body`, issue)}
          />
        </>
      ) : null}
      <div className="field field-wide">
        <label className="designer-option">
          <input
            type="checkbox"
            checked={operation.headers !== undefined}
            disabled={!editable}
            onChange={(event) => {
              const next = structuredClone(policy)
              const target = next.operations.find((entry) => entry.id === id)
              if (!target) return
              // Starts open: a closed header schema would refuse every browser's request; declared headers are then checked.
              if (event.target.checked) target.headers = structuredClone(openHeaderSchema)
              else delete target.headers
              onChange(next)
            }}
          />{' '}
          Header rule
        </label>
        {admits(operation.headers) === 'any' ? (
          <p className="hint">This schema accepts any headers. Declare the headers to check under properties.</p>
        ) : null}
      </div>
      {operation.headers !== undefined ? (
        <SchemaEditor
          key={`${selection}.headers`}
          label="Header Schema (JSON)"
          value={operation.headers}
          editable={editable}
          onChange={(headers) => patch({ headers })}
          onIssue={(issue) => onBufferIssue(`${selection}.headers`, issue)}
        />
      ) : null}
      {operation.body || operation.headers ? (
        <details className="api-rules">
          <summary>These Rules in Words</summary>
          <RequestRules operation={operation} />
        </details>
      ) : null}
    </>
  )
}

// admits says what a schema that declares no members lets through: any
// member, or none. A rule switched on starts as one of these, which the form
// and the canvas say in words, because "Body rule" alone reads as "bodies
// accepted" and "Header rule" as "headers restricted".
function admits(schema: unknown): 'any' | 'none' | 'declared' {
  if (!isRecord(schema)) return 'declared'
  const { type: _type, properties, additionalProperties, ...rest } = schema
  if (Object.keys(rest).length || (isRecord(properties) && Object.keys(properties).length)) return 'declared'
  return additionalProperties === false ? 'none' : 'any'
}

// requestWords is the canvas line for an endpoint's body and header rules.
function requestWords(operation: Operation): string {
  const headers = operation.headers === undefined ? '' : admits(operation.headers) === 'any' ? 'any headers' : 'headers'
  if (!operation.body) return headers || 'none'
  const body = `≤ ${operation.body.max_bytes} B${admits(operation.body.schema) === 'none' ? ', empty object only' : ''}`
  return headers ? `${body} + ${headers}` : body
}

// CheckLine is one check as the endpoint's list shows it; code marks a value that is a route or IDs.
interface CheckLine {
  value: string
  tone: 'neutral' | 'refused' | 'pending' | null
  code?: boolean
}

// checks lists what the gateway checks on an endpoint, in its fixed order. The
// blocked list is left out: it is kept apart from the policy.
export function checks(policy: Policy, operation: Operation): (Pick<Check, 'id' | 'name'> & CheckLine)[] {
  const api = policy.apis.find((item) => item.id === operation.api)
  const lines: Record<Exclude<Stage, 'blocked'>, CheckLine> = {
    route: { value: `${operation.method} ${operation.target}`, tone: 'neutral', code: true },
    access: { value: operation.access, tone: operation.access === 'deny' ? 'refused' : 'neutral' },
    token: { value: operation.auth === 'none' ? 'public' : 'required', tone: operation.auth === 'none' ? 'pending' : 'neutral' },
    permit: {
      value: operation.auth === 'none' ? 'n/a' : String(policy.permits.filter((permit) => permit.operation === operation.id).length),
      tone: 'neutral',
    },
    rate: {
      value: operation.rate ? `${operation.rate.count}/${operation.rate.window_seconds}s` : 'none',
      tone: operation.rate ? 'neutral' : null,
    },
    validation: { value: requestWords(operation), tone: operation.body || operation.headers ? 'neutral' : null },
    record: { value: 'always', tone: 'neutral' },
    forward: { value: `${operation.api} → ${api?.upstream ?? 'missing service address'}`, tone: 'neutral', code: api?.upstream !== undefined },
  }
  return stages.flatMap(({ id, name }) => (id === 'blocked' ? [] : [{ id, name, ...lines[id] }]))
}
