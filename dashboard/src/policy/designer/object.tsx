// The editor for one box of the draft: its ID, its fields, its permissions and its deletion.

import { useEffect, useEffectEvent, useId, useState } from 'react'
import { upstreamAddress, type Policy, type Upstream } from '../../shared/api'
import { deleteReason, findBox, kindNames, patchApi, patchOperation, rename, sections, splitKey, type BoxKey } from './model'
import type { Stage } from '../../shared/checks'
import { capital } from '../../shared/rules'
import { Field, describedBy } from '../../shared/ui'
import { checks, OperationFields } from './fields'
import { ApiFields } from './api-fields'
import { withAddress } from './edits'
import { secure, TransportFields } from './transport'
import { PublicDialog } from './prompts'

export interface FormProps {
  policy: Policy
  editable: boolean
  onChange: (policy: Policy) => void
  onRename: (before: BoxKey, after: BoxKey, policy: Policy) => void
  onDelete: (key: BoxKey) => void
  onBufferIssue: (key: string, issue: string | null) => void
}

// In the side panel the object is the panel's top heading (h2); in the Form
// view it sits under its section's h2.
export function ObjectForm({ selection, inPanel = false, ...props }: FormProps & { selection: BoxKey; inPanel?: boolean }) {
  const Title = inPanel ? 'h2' : 'h3'
  const Subtitle = inPanel ? 'h3' : 'h4'
  const { policy, editable, onChange, onRename, onDelete, onBufferIssue } = props
  const [kind, id] = splitKey(selection)
  const box = findBox(policy, kind, id)
  const prefix = useId()
  // asked is the endpoint and its permissions as Make Public showed them. A newer version that changes either closes
  // the confirmation, so it never removes permissions the administrator did not review.
  const [asked, setAsked] = useState<string | null>(null)
  // section is the check last chosen in the endpoint's check list; its
  // control takes the focus.
  const [section, setSection] = useState<Stage>()
  // The typed ID is applied only while it names no other object of its kind:
  // renaming onto an existing ID would merge the two objects' references.
  const [idText, setIdText] = useState(id)
  // kept holds the last TLS settings of the service address while its text is no https URL, which the draft stores
  // without them, so retyping the address keeps them. Discard and Apply JSON remount this form.
  const [kept, setKept] = useState<Pick<Upstream, 'tls' | 'host'>>({})
  const [shown, setShown] = useState(selection)
  if (shown !== selection) {
    setShown(selection)
    setKept({})
    setIdText(id)
    setSection(undefined)
  }
  // Leaving a box drops the typed-ID problem it had raised.
  const clearIssue = useEffectEvent((key: string) => onBufferIssue(key, null))
  useEffect(() => {
    const key = `${selection}.id`
    return () => clearIssue(key)
  }, [selection])
  useEffect(() => {
    if (!section) return
    const field = section === 'route' ? 'target' : section === 'forward' ? 'api' : section
    const target = document.getElementById(`${prefix}-${field}`)
    const control = target?.matches('input,select,textarea,button')
      ? target
      : target?.querySelector<HTMLElement>('input,select,textarea,button')
    control?.focus()
  }, [selection, section, prefix])
  if (!box) return <p className="hint">Select a box to see and change it.</p>
  const operation = box.kind === 'operation' ? box.item : null
  const definition = operation ? JSON.stringify([operation, policy.permits.filter((permit) => permit.operation === id)]) : null
  // Endpoints a role can be granted: public ones take no role permission.
  const signedIn = policy.operations.filter((entry) => entry.auth !== 'none')
  const blockedDelete = deleteReason(policy, selection)
  function idProblem(value: string): string | null {
    // Only what the page alone knows; the gateway's compiler checks an ID's length and form on save.
    if (!value) return 'Enter an ID.'
    if (value !== id && policy[sections[kind]].some((entry) => entry.id === value)) return `Another ${kindNames[kind].one} already uses the ID ${value}.`
    return null
  }

  function togglePermit(role: string, operationId: string, checked: boolean) {
    const next = structuredClone(policy)
    next.permits = next.permits.filter((permit) => permit.role !== role || permit.operation !== operationId)
    if (checked) next.permits.push({ role, operation: operationId })
    onChange(next)
  }
  const fieldId = (name: string) => `${prefix}-${name}`
  function input(name: string, label: string, value: string | number, update: (value: string) => void, hint?: string, type = 'text') {
    const controlId = fieldId(name)
    return (
      <Field key={name} id={controlId} label={label} hint={hint}>
        <input
          id={controlId}
          className="input"
          type={type}
          value={value}
          readOnly={!editable}
          spellCheck={false}
          aria-describedby={describedBy(controlId, hint)}
          onChange={(event) => update(event.target.value)}
        />
      </Field>
    )
  }
  function select(name: string, label: string, value: string, values: string[], update: (value: string) => void) {
    const controlId = fieldId(name)
    return (
      <Field key={name} id={controlId} label={label}>
        <select id={controlId} className="input" value={value} disabled={!editable} onChange={(event) => update(event.target.value)}>
          {!values.includes(value) ? <option value={value}>{value || 'Choose one'}</option> : null}
          {values.map((choice) => (
            <option key={choice} value={choice}>
              {choice}
            </option>
          ))}
        </select>
      </Field>
    )
  }

  return (
    <section className="designer-object" data-box={selection} aria-label={`${capital(kindNames[kind].one)} ${id}`}>
      <Title className="designer-object-title">
        {capital(kindNames[kind].one)} <code>{id || '(empty ID)'}</code>
      </Title>
      {operation ? (
        <ol className="designer-checks" aria-label={`Checks for ${operation.id}, in the gateway's order`}>
          {checks(policy, operation).map((check, index) => (
            <li key={check.id}>
              <button
                type="button"
                className={`designer-check${check.tone ? ` tone-${check.tone}` : ' is-none'}`}
                aria-pressed={section === check.id}
                onClick={() => setSection(check.id)}
              >
                <span className="designer-check-step" aria-hidden="true">
                  {index + 1}
                </span>
                <span className="designer-check-name">{check.name}</span>{' '}
                <span className="designer-check-value">{check.code ? <code>{check.value}</code> : check.value}</span>
              </button>
            </li>
          ))}
        </ol>
      ) : null}
      <div className="form-grid">
        {input(
          'id',
          `${capital(kindNames[kind].one)} ID`,
          idText,
          (value) => {
            setIdText(value)
            const problem = idProblem(value)
            onBufferIssue(`${selection}.id`, problem)
            if (problem) return
            const next = rename(policy, selection, value)
            onChange(next)
            onRename(selection, `${kind}:${value}`, next)
          },
          idText !== id && idProblem(idText)
            ? `${idProblem(idText)} The draft keeps the ID ${id || '(empty)'} until this is changed.`
            : kind === 'role'
              ? 'Renaming moves its permissions. Tokens carrying the old name lose them.'
              : 'Changing an ID also changes its references in this draft.',
        )}
        {box.kind === 'upstream' ? (
          <>
            {input(
              'dial',
              'Address',
              upstreamAddress(box.item),
              (address) => {
                const { tls, host } = secure(upstreamAddress(box.item)) ? box.item : kept
                setKept({ tls, host })
                onChange(withAddress(policy, id, address, { tls, host }))
              },
              'A service address on this computer (127.0.0.1:9504) or a URL such as https://orders.internal:8443.',
            )}
            {secure(upstreamAddress(box.item)) ? (
              <TransportFields
                id={fieldId('transport')}
                upstream={box.item}
                editable={editable}
                onChange={(transport) => onChange(withAddress(policy, id, upstreamAddress(box.item), transport))}
              />
            ) : null}
          </>
        ) : null}
        {box.kind === 'api' ? (
          <>
            {select(
              'upstream',
              'Service address',
              box.item.upstream,
              policy.upstreams.map((upstream) => upstream.id),
              (upstream) => onChange(patchApi(policy, id, { upstream })),
            )}
            <ApiFields api={box.item} policy={policy} editable={editable} onChange={onChange} />
          </>
        ) : null}
        {operation ? (
          <OperationFields
            operation={operation}
            policy={policy}
            editable={editable}
            id={id}
            selection={selection}
            fieldId={fieldId}
            input={input}
            select={select}
            patch={(update) => onChange(patchOperation(policy, id, update))}
            onChange={onChange}
            onBufferIssue={onBufferIssue}
            askPublic={() => setAsked(definition)}
          />
        ) : null}
      </div>
      {kind === 'role' ? (
        <fieldset className="designer-permit-list" id={fieldId('permit')}>
          <legend>
            Permissions{' '}
            <span className="muted">
              {policy.permits.filter((permit) => permit.role === id).length} of {signedIn.length}
            </span>
          </legend>
          <p className="hint">Granted to every account whose sign-in token carries this role.</p>
          {[...new Set(signedIn.map((entry) => entry.api))].map((api) => (
            <div className="designer-permit-group" key={api}>
              <Subtitle className="designer-permit-api">{api}</Subtitle>
              <div className="designer-permit-grid">
                {signedIn
                  .filter((entry) => entry.api === api)
                  .map((entry) => (
                    <label key={entry.id} title={entry.id}>
                      <input
                        type="checkbox"
                        checked={policy.permits.some((permit) => permit.role === id && permit.operation === entry.id)}
                        disabled={!editable}
                        aria-label={`${entry.method} ${entry.target} (${entry.id})`}
                        onChange={(event) => togglePermit(id, entry.id, event.target.checked)}
                      />
                      <code>
                        <span className="method">{entry.method}</span> {entry.target}
                      </code>
                    </label>
                  ))}
              </div>
            </div>
          ))}
        </fieldset>
      ) : null}
      {operation ? (
        <fieldset className="designer-permit-list" id={fieldId('permit')}>
          <legend>Permissions</legend>
          {operation.auth === 'none' ? (
            <p className="hint">Public endpoints do not use role permissions.</p>
          ) : (
            <div className="designer-permit-grid">
              {policy.roles.map((role) => (
                <label key={role.id}>
                  <input
                    type="checkbox"
                    checked={policy.permits.some((permit) => permit.role === role.id && permit.operation === id)}
                    disabled={!editable}
                    onChange={(event) => togglePermit(role.id, id, event.target.checked)}
                  />
                  <span>{role.id}</span>
                </label>
              ))}
            </div>
          )}
        </fieldset>
      ) : null}
      {editable ? (
        <div className="designer-delete">
          <button type="button" className="btn btn-danger-quiet" disabled={!!blockedDelete} onClick={() => onDelete(selection)}>
            Delete {kindNames[kind].one}
          </button>
          {blockedDelete ? <p className="hint">{blockedDelete}</p> : null}
        </div>
      ) : null}
      {operation ? <PublicDialog policy={policy} id={id} asked={asked} current={definition} setAsked={setAsked} onChange={onChange} /> : null}
    </section>
  )
}
