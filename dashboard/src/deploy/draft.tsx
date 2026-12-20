// Parts of a draft change: its status, its steps to a trial, its facts and the
// title of an action's receipt.

import type { CandidateStatus } from '../shared/contract'
import type { Candidate, Outcome } from '../shared/api'
import { type Change } from '../shared/diff'
import { Badge, CodeBlock, MoreDetails } from '../shared/ui'
import { ChangeList } from '../shared/review'
import { Time } from '../shared/time'

const stepNames = ['Review changes', 'Preview impact', 'Start trial']

// Stepper shows where a change is in its path to a trial. A finished step
// can be opened again; the next one opens with Next.
export function Stepper({ step, onStep }: { step: number; onStep: (step: number) => void }) {
  return (
    <ol className="stepper" aria-label="Steps">
      {stepNames.map((name, n) => (
        <li key={name} className={n === step ? 'is-current' : n < step ? 'is-done' : undefined}>
          <button type="button" aria-current={n === step ? 'step' : undefined} disabled={n > step} onClick={() => onStep(n)}>
            <span className="stepper-number" aria-hidden="true">
              {n + 1}
            </span>
            {name}
          </button>
        </li>
      ))}
    </ol>
  )
}

export const statusWords: Record<string, string> = {
  validated: 'Checked',
  established: 'Activated',
  quarantined: 'Set Aside After a Restore',
  withdrawn: 'Withdrawn',
} satisfies Record<CandidateStatus, string>

export function CandidateStatus({ status }: { status: string }) {
  const words = statusWords[status] ?? status
  if (status === 'validated')
    return (
      <Badge tone="neutral" glyph="ok">
        {words}
      </Badge>
    )
  return <Badge tone={status === 'established' ? 'ok' : status === 'quarantined' ? 'refused' : 'neutral'}>{words}</Badge>
}
// CandidateFacts is the review step: what the draft change is based on, how it
// differs from the active version, and its full document.
// inexact is a number in the change or the active version that the browser
// rounded: a comparison or document shown from rounded numbers could mislead.
export function CandidateFacts({ candidate, changes, inexact }: { candidate: Candidate; changes: Change[] | null; inexact?: string }) {
  return (
    <>
      <dl className="facts facts-inline">
        <div className="fact">
          <dt>Based on</dt>
          <dd>{candidate.parent ? `version ${candidate.parent}` : 'no active version'}</dd>
        </div>
        <div className="fact">
          <dt>Denies Everything</dt>
          <dd>{candidate.deny_all ? 'yes' : 'no'}</dd>
        </div>
        <div className="fact">
          <dt>Saved</dt>
          <dd>
            <Time value={candidate.created_at} /> by {candidate.actor}
          </dd>
        </div>
        <div className="fact">
          <dt>Exact Form</dt>
          <dd>
            <MoreDetails facts={[['Checksum (SHA-256)', candidate.checksum]]} />
          </dd>
        </div>
      </dl>

      <h3>Differences from the Active Version</h3>
      {inexact !== undefined ? (
        <p className="notice tone-refused">
          The number {inexact} cannot be shown exactly in this browser, so the differences and the full document are not shown. Review the stored
          document with GET /admin/candidates/{candidate.id} before you put it on trial.
        </p>
      ) : changes ? (
        changes.length === 0 ? (
          <p className="hint">No differences.</p>
        ) : (
          <ChangeList changes={changes} />
        )
      ) : (
        <p className="hint">No version is active to compare with.</p>
      )}

      {inexact === undefined ? (
        <details className="document">
          <summary>Full Document</summary>
          <CodeBlock label={`Change ${candidate.id} document`}>{JSON.stringify(candidate.document, null, 2)}</CodeBlock>
        </details>
      ) : null}
    </>
  )
}

// OutcomeTitle says what an action on change id did. A trial's state is
// told only from a status read after the answer (current) and the status's
// versions on trial and active: an undone trial returns to an older version,
// while a newer active version leaves how the trial ended unknown. A status
// that names no active version (stored policy unreadable) tells nothing.
export function OutcomeTitle(props: { outcome: Outcome; current: boolean; trial?: number; active?: number; withdrawn: boolean; id: number }) {
  const { outcome: o, active } = props
  if (o.provisional && (!props.current || props.trial === o.provisional)) {
    return (
      <p className="notice-title">
        Version {o.provisional} is on trial and active. Keep it before <Time value={o.deadline} />, at the top of this page, or it is undone.
      </p>
    )
  }
  if (o.provisional && active === undefined) {
    return <p className="notice-title">Version {o.provisional} was put on trial. Its state now is unknown: the gateway status did not name the active version.</p>
  }
  if (o.provisional && active === o.provisional) return <p className="notice-title">Version {o.provisional} was put on trial and kept: it is the active policy.</p>
  if (o.provisional && active !== undefined && active < o.provisional) {
    return <p className="notice-title">Version {o.provisional} was put on trial. That trial has ended and the change was undone.</p>
  }
  if (o.provisional) {
    return <p className="notice-title">Version {o.provisional} was put on trial. That trial has ended, and version {active} has been made active since.</p>
  }
  if (o.revision) return <p className="notice-title">Established: version {o.revision} is the active policy.</p>
  if (props.withdrawn) return <p className="notice-title">Withdrawn: change {props.id} can no longer be put on trial.</p>
  return <p className="notice-title">Done.</p>
}
