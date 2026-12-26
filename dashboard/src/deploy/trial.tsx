// The evidence for keeping a trial: its traffic since the start, and the fresh check in the keep dialog.

import type { ProvisionalView } from '../shared/api'
import { decodeProvisional, decodeStatus } from '../shared/decode'
import type { Admin } from '../shared/http'
import { useResource } from '../shared/hooks'
import { maxTrafficWindow, trafficWindows, type TrafficWindow } from '../monitor/summary'
import { age, gatewayNow, staleAfterMs, Time, useNow } from '../shared/time'
import { Confirm } from '../shared/dialogs'
import { countedReason, controlWords } from '../shared/checks'
import { decodeTraffic, type Traffic } from '../shared/wire'

// marginSeconds makes a window reach further back than the page's clock asks
// for: the gateway's stamps carry whole seconds, and it cuts the window only
// when it answers.
const marginSeconds = 3

// trafficWindow is the smallest traffic window, in seconds, that reaches back
// from now (the gateway's clock) to the start of the trial; a trial older
// than the widest window is counted over that window only.
export function trafficWindow(activatedAt: string, now: number): TrafficWindow {
  const elapsed = (now - new Date(activatedAt).getTime()) / 1000
  return trafficWindows.find((w) => elapsed + marginSeconds <= w.seconds)?.seconds ?? maxTrafficWindow
}

// sinceStart adds up the requests the gateway decided under the trial, from the
// per-second counts of a traffic reading. The second the trial started in also
// holds requests decided before it, so the count begins with the next one.
// whole says the reading holds every request from then on: a trial can be
// older than the widest window, and the gateway drops the oldest requests.
function sinceStart(traffic: Traffic, activatedAt: string) {
  const from = (Math.floor(new Date(activatedAt).getTime() / 1000) + 1) * 1000
  let allowed = 0
  let refused = 0
  for (const second of traffic.per_second) {
    if (new Date(second.at).getTime() < from) continue
    allowed += second.allowed
    refused += second.refused
  }
  return { allowed, refused, total: allowed + refused, whole: Date.parse(traffic.covers_from ?? '') <= from }
}

const untested = 'No request is known to have been decided since the trial started, so nothing shows yet how the change behaves.'

// listed is how many changes the keep dialog names: 8 fit it without
// scrolling on a small screen; the rest are counted and are on the trial card.
const listed = 8

export type Asking = 'confirm' | 'rollback' | null

export type Check =
  | { phase: 'reading' }
  | { phase: 'blocked'; why: string }
  | { phase: 'ready'; at: Date; view: ProvisionalView; etag: string | null; traffic?: Traffic; reasons: string[] }

// TrialTraffic shows how requests have been decided since the trial
// started, so a confirmation rests on what the gateway did, with when that
// was read. These are all requests the gateway decided in that time, from
// its memory of recent requests (the recent_requests limit); they are not a comparison with the
// confirmed policy.
export function TrialTraffic(props: { traffic: ReturnType<typeof useResource<Traffic>>; activatedAt: string }) {
  const { traffic, activatedAt } = props
  const last = traffic.last
  const now = useNow()
  return (
    <section className="trial-traffic" aria-labelledby="trial-traffic-title">
      <h3 id="trial-traffic-title">Requests Since the Trial Started</h3>
      {last ? (
        <>
          <TrafficFigures traffic={last.body} activatedAt={activatedAt} />
          <p className="hint">Requests from before a restart of the gateway are not in these figures.</p>
        </>
      ) : (
        <p className="hint">{traffic.failed ? 'Not read.' : 'Reading…'}</p>
      )}
      <p className={traffic.failed ? 'hint read-stamp-failed' : 'hint'}>
        {last ? (
          <>
            Updated <Time value={last.at.toISOString()} />
          </>
        ) : (
          ''
        )}
        {last && now - last.at.getTime() > staleAfterMs ? ` · ${age(last.at, now)}` : ''}
        {traffic.failed ? `${last ? ' · ' : ''}latest read failed` : ''}
      </p>
    </section>
  )
}

function TrafficFigures({ traffic, activatedAt }: { traffic: Traffic; activatedAt: string }) {
  const counts = sinceStart(traffic, activatedAt)
  const windowWords = traffic.window_seconds === maxTrafficWindow ? 'last hour' : `last ${traffic.window_seconds / 60 >= 1 ? `${traffic.window_seconds / 60} min` : `${traffic.window_seconds} s`}`
  const gap = counts.whole ? null : (
    <p className="hint">
      Counted from <Time value={traffic.covers_from} /> only: these figures no longer hold the trial's earlier requests. Look for those in the Security Log.
    </p>
  )
  if (counts.total === 0) {
    return (
      <>
        <p className="hint">{untested}</p>
        {gap}
      </>
    )
  }
  return (
    <>
      <p className="trial-counts">
        <strong>{counts.total.toLocaleString()}</strong> decided · {counts.allowed.toLocaleString()} allowed · {counts.refused.toLocaleString()} refused
      </p>
      {gap}
      {traffic.refusal_reasons.length > 0 ? (
        <p className="hint">
          Refused in the {windowWords}: {traffic.refusal_reasons.map((r) => `${countedReason(r.code, r.module)} ${r.count}`).join(' · ')}
        </p>
      ) : null}
    </>
  )
}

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
        <dd>
          {counts ? `${counts.total} decided: ${counts.allowed} allowed, ${counts.refused} refused` : 'not read'}
          {counts && !counts.whole ? (
            <>
              , counted from <Time value={check.traffic?.covers_from} /> only
            </>
          ) : null}
        </dd>
      </div>
    </dl>
  )
}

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
                {controlWords[c.control] ?? c.control} <code>{c.target}</code>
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
export async function readCheck(
  admin: Admin,
  before: Seen,
  whileOpen: boolean,
  last: { at: Date; mono?: number; date?: number } | null,
  signal: AbortSignal,
): Promise<{ check: Check; refresh: boolean }> {
  const [trial, status, figures] = await Promise.all([
    admin.get('/admin/provisional', decodeProvisional, signal),
    admin.get('/admin/status', decodeStatus, signal),
    admin.get(`/admin/traffic?window=${trafficWindow(before.activatedAt, gatewayNow(last))}`, decodeTraffic, signal),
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
  if (figures.kind === 'ok') {
    const counts = sinceStart(figures.body, before.activatedAt)
    if (counts.total === 0) reasons.push(untested)
    if (!counts.whole) reasons.push("The traffic figures do not cover the whole trial. Look for its earlier requests in the Security Log.")
  }
  return { check: { phase: 'ready', at: new Date(), view: trial.body, etag: trial.etag, traffic: figures.kind === 'ok' ? figures.body : undefined, reasons }, refresh: false }
}
