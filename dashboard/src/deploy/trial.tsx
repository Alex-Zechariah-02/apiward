import type { ProvisionalView, Status } from '../shared/api'
import type { Admin } from '../shared/http'
import { useResource } from '../shared/hooks'
import { reasonOf } from '../monitor/requests'
import type { Traffic } from '../monitor/summary'
import { age, staleAfterMs, Time } from '../shared/time'
import { Confirm } from '../shared/dialogs'
import { controls } from './activation'

// The evidence for keeping a trial: its traffic since the start, and the fresh check in the keep dialog.

// gatewayNow is the gateway's clock now, in milliseconds: the time it stamped
// on a read, plus the time since that read arrived. The trial's start is the
// gateway's time, so its age is never measured with the browser's clock,
// which may be minutes off. Without a stamped read it is the browser's clock.
export function gatewayNow(read: { at: Date; date?: number } | null | undefined): number {
  return read?.date === undefined ? Date.now() : read.date + (Date.now() - read.at.getTime())
}

// trafficWindow is the smallest traffic window, in seconds, that reaches back
// from now (the gateway's clock) to the start of the trial; a trial older
// than an hour is counted over the last hour only. The three windows are the
// ones the gateway's traffic read offers.
export function trafficWindow(activatedAt: string, now: number): number {
  const elapsed = (now - new Date(activatedAt).getTime()) / 1000
  return elapsed <= 60 ? 60 : elapsed <= 300 ? 300 : 3600
}

// sinceStart adds up the requests the gateway decided from the second the
// trial started, from the per-second counts of a traffic reading.
export function sinceStart(traffic: Traffic, activatedAt: string) {
  const from = Math.floor(new Date(activatedAt).getTime() / 1000) * 1000
  let allowed = 0
  let refused = 0
  for (const second of traffic.per_second) {
    if (new Date(second.at).getTime() < from) continue
    allowed += second.allowed
    refused += second.refused
  }
  return { allowed, refused, total: allowed + refused }
}

// listed is how many changes the keep dialog names: 8 fit it without
// scrolling on a small screen; the rest are counted and are on the trial card.
const listed = 8

// The dialog open on the trial, if any.
export type Asking = 'confirm' | 'rollback' | null

export type Check =
  | { phase: 'reading' }
  | { phase: 'blocked'; why: string }
  | { phase: 'ready'; at: Date; view: ProvisionalView; etag: string | null; traffic?: Traffic; reasons: string[] }

// TrialTraffic shows how requests have been decided since the trial
// started, so a confirmation rests on what the gateway did, with when that
// was read. These are all requests the gateway decided in that time, from
// its memory of the latest 10,000; they are not a comparison with the
// confirmed policy.
export function TrialTraffic(props: { traffic: ReturnType<typeof useResource<Traffic>>; activatedAt: string }) {
  const { traffic, activatedAt } = props
  const last = traffic.last
  return (
    <section className="trial-traffic" aria-labelledby="trial-traffic-title">
      <h3 id="trial-traffic-title">Requests Since the Trial Started</h3>
      {last ? <TrafficFigures traffic={last.body} activatedAt={activatedAt} now={gatewayNow(last)} /> : <p className="hint">{traffic.failed ? 'Not read.' : 'Reading…'}</p>}
      <p className={traffic.failed ? 'hint read-stamp-failed' : 'hint'}>
        {last ? (
          <>
            Updated <Time value={last.at.toISOString()} />
          </>
        ) : (
          ''
        )}
        {last && Date.now() - last.at.getTime() > staleAfterMs ? ` · ${age(last.at)}` : ''}
        {traffic.failed ? `${last ? ' · ' : ''}latest read failed` : ''}
      </p>
    </section>
  )
}

function TrafficFigures({ traffic, activatedAt, now }: { traffic: Traffic; activatedAt: string; now: number }) {
  const counts = sinceStart(traffic, activatedAt)
  const windowWords = traffic.window_seconds === 3600 ? 'last hour' : `last ${traffic.window_seconds / 60 >= 1 ? `${traffic.window_seconds / 60} min` : `${traffic.window_seconds} s`}`
  if (counts.total === 0) {
    return <p className="hint">No request has been decided since the trial started, so nothing shows yet how the change behaves.</p>
  }
  return (
    <>
      <p className="trial-counts">
        <strong>{counts.total.toLocaleString()}</strong> decided · {counts.allowed.toLocaleString()} allowed · {counts.refused.toLocaleString()} refused
        {traffic.window_seconds === 3600 && now - new Date(activatedAt).getTime() > 3_600_000 ? ' (last hour only)' : ''}
      </p>
      {traffic.refusal_reasons.length > 0 ? (
        <p className="hint">
          Refused in the {windowWords}: {traffic.refusal_reasons.map((r) => `${reasonOf(r.code)} ${r.count}`).join(' · ')}
        </p>
      ) : null}
    </>
  )
}

// CheckedFacts lists what the confirmation's fresh reads found.
function CheckedFacts({ check }: { check: Extract<Check, { phase: 'ready' }> }) {
  const counts = check.traffic ? sinceStart(check.traffic, check.view.activation.activated_at) : null
  return (
    <dl className="facts facts-compact">
      <div className="fact">
        <dt>Deadline</dt>
        <dd>
          <Time value={check.view.activation.deadline} />
        </dd>
      </div>
      <div className="fact">
        <dt>Requests Since It Started</dt>
        <dd>{counts ? `${counts.total} decided: ${counts.allowed} allowed, ${counts.refused} refused` : 'not read'}</dd>
      </div>
    </dl>
  )
}

// KeepDialog asks to keep the change on trial, with what the fresh reads found
// and anything the administrator must review before it can be sent.
export function KeepDialog(props: {
  asked: ProvisionalView
  asking: Asking
  check: Check
  ready: Extract<Check, { phase: 'ready' }> | null
  reviewed: boolean
  setReviewed: (value: boolean) => void
  cancel: () => void
  confirm: () => void
}) {
  const { asked, asking, check, ready, reviewed, setReviewed, cancel, confirm } = props
  return (
    <Confirm
      open={asking === 'confirm'}
      title={`Keep version ${asked.activation.revision}?`}
      confirmLabel="Keep Change"
      disabled={!ready || (ready.reasons.length > 0 && !reviewed)}
      onCancel={cancel}
      onConfirm={confirm}
    >
      <p>
        Version {asked.activation.revision} stays active and is no longer undone at the deadline. Version {asked.activation.rollback_target} is then no
        longer restored by an undo.
      </p>
      <p className="hint">The Admin API calls this “confirm”.</p>
      {asked.changes.length > 0 ? (
        <div className="change-set">
          <h3>What Stays Active ({asked.changes.length} {asked.changes.length === 1 ? 'change' : 'changes'})</h3>
          <ul>
            {asked.changes.slice(0, listed).map((c) => (
              <li key={`${c.control}:${c.target}`}>
                {controls[c.control] ?? c.control} <code>{c.target}</code>
              </li>
            ))}
          </ul>
          {asked.changes.length > listed ? <p className="hint">And {asked.changes.length - listed} more, listed on the trial card.</p> : null}
        </div>
      ) : null}
        <p className="hint" role="status">
          {check.phase === 'reading' ? "Reading the gateway's current state…" : ready ? (
            <>
              Read again at <Time value={ready.at.toISOString()} />.
            </>
          ) : (
            ''
          )}
        </p>
        {ready ? <CheckedFacts check={ready} /> : null}
        {check.phase === 'blocked' ? <p className="notice tone-refused">{check.why}</p> : null}
        {ready && ready.reasons.length > 0 ? (
          <div className="notice tone-pending">
            <p className="notice-title">Before keeping it, note:</p>
            <ul className="check-reasons">
              {ready.reasons.map((reason) => (
                <li key={reason}>{reason}</li>
              ))}
            </ul>
            <label className="check">
              <input type="checkbox" checked={reviewed} onChange={(e) => setReviewed(e.target.checked)} />
              <span>I have reviewed the current facts above</span>
            </label>
          </div>
        ) : null}
    </Confirm>
  )
}

// What the administrator was looking at when they chose Confirm.
export interface Seen {
  revision: number
  activatedAt: string
  deadline: string
  generation?: string
  overrides: string
  trafficAt: Date | null
  failed: string[]
}

// readCheck reads the trial, the status and the trial's traffic again and
// compares them with what the administrator was looking at. It never sends
// anything: the administrator decides with the result in front of them.
// refresh says the status must be reread, as the trial ended or changed.
export async function readCheck(admin: Admin, before: Seen, whileOpen: boolean, last: { at: Date; date?: number } | null): Promise<{ check: Check; refresh: boolean }> {
  const [trial, status, figures] = await Promise.all([
    admin.get<ProvisionalView>('/admin/provisional'),
    admin.get<Status>('/admin/status'),
    admin.get<Traffic>(`/admin/traffic?window=${trafficWindow(before.activatedAt, gatewayNow(last))}`),
  ])
  if (trial.kind === 'refused' && trial.error === 'no_provisional') {
    return { check: { phase: 'blocked', why: 'No change is on trial any more: it was kept or undone elsewhere, or its deadline passed. Nothing was sent.' }, refresh: true }
  }
  if (trial.kind !== 'ok') {
    const why = trial.kind === 'unknown' ? trial.message : trial.kind === 'refused' ? `HTTP ${trial.status} ${trial.error}` : 'cancelled'
    return {
      check: {
        phase: 'blocked',
        why: `The trial could not be read again (${why}), so it cannot be kept from here. Undoing it stays possible, and the gateway undoes it by itself at the deadline.`,
      },
      refresh: false,
    }
  }
  if (trial.body.activation.revision !== before.revision) {
    return { check: { phase: 'blocked', why: `A different change is on trial now, version ${trial.body.activation.revision}. Nothing was sent.` }, refresh: true }
  }
  const reasons: string[] = []
  if (whileOpen) reasons.push("The gateway's status changed while this dialog was open.")
  if (trial.body.activation.deadline !== before.deadline) reasons.push('Its deadline is different from the one you were looking at.')
  if (trial.body.generation !== before.generation) reasons.push('The policy that requests use changed (a new generation is active).')
  if (status.kind === 'ok' && JSON.stringify(status.body.overrides ?? []) !== before.overrides) reasons.push('The active temporary rules changed.')
  if (before.failed.length > 0) reasons.push(`An earlier read of ${before.failed.join(' and ')} had failed, so what you saw may not have been current.`)
  if (status.kind !== 'ok') reasons.push("The gateway's status could not be read again.")
  if (figures.kind !== 'ok') reasons.push("The trial's traffic could not be read again.")
  if (before.trafficAt === null) reasons.push('No traffic figures for the trial were shown when you chose Keep change.')
  else if (Date.now() - before.trafficAt.getTime() > staleAfterMs) reasons.push(`The traffic figures you were looking at were read ${age(before.trafficAt)}.`)
  if (figures.kind === 'ok' && sinceStart(figures.body, before.activatedAt).total === 0) {
    reasons.push('No request has been decided since the trial started, so nothing shows yet how the change behaves.')
  }
  return { check: { phase: 'ready', at: new Date(), view: trial.body, etag: trial.etag, traffic: figures.kind === 'ok' ? figures.body : undefined, reasons }, refresh: false }
}
