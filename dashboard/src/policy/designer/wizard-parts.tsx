// Shared form primitives and review step for the Designer's guided wizards.

import type { ReactNode } from 'react'
import type { Policy } from '../../shared/api'
import { differences } from '../../shared/diff'
import { ChangeSet } from '../../shared/review'
import { describedBy, Field } from '../../shared/ui'

// api, when given, is the API whose group the wizard was opened from: a new
// endpoint starts there, and a rate limit is chosen among its endpoints.
export type WizardProps = { policy: Policy; api?: string; apply: (document: Policy, summary: string) => void; close: () => void }

export function Review(props: { before: Policy; after: Policy; children?: ReactNode }) {
  const changes = differences(props.before, props.after)
  return (
    <>
      {changes.length > 0 ? <ChangeSet changes={changes} /> : <p>This makes no difference to the draft.</p>}
      {props.children}
      <p className="hint">
        Applying changes only this draft. Nothing is saved until you choose Save Changes; the gateway then checks it, and it goes live only through
        a trial you keep.
      </p>
    </>
  )
}

export function Choice(props: { id: string; label: string; value: string; options: [string, string][]; onChange: (value: string) => void }) {
  return (
    <div className="field">
      <label htmlFor={props.id}>{props.label}</label>
      <select id={props.id} className="input" value={props.value} onChange={(event) => props.onChange(event.target.value)}>
        {props.options.map(([value, label]) => (
          <option key={value} value={value}>
            {label}
          </option>
        ))}
      </select>
    </div>
  )
}

export function Whole(props: { id: string; label: string; value: string; onChange: (value: string) => void; hint?: string; error?: string }) {
  return (
    <Field id={props.id} label={props.label} hint={props.hint} error={props.error}>
      <input
        id={props.id}
        className="input input-number"
        type="number"
        inputMode="numeric"
        min={1}
        step={1}
        value={props.value}
        aria-invalid={props.error ? true : undefined}
        aria-describedby={describedBy(props.id, props.hint, props.error)}
        onChange={(event) => props.onChange(event.target.value)}
      />
    </Field>
  )
}
