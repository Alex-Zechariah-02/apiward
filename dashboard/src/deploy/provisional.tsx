// The change on trial: keep it or undo it, in full on Changes or as a tile on the Overview.

import { useEffect, useEffectEvent, useRef, useState } from 'react'
import { newKey, type Admin } from '../shared/http'
import type { Outcome, ProvisionalView } from '../shared/api'
import { decodeOutcome, decodeProvisional } from '../shared/decode'
import { useMutation, useRereadWhen, useResource } from '../shared/hooks'
import { useLive, useLivePoll } from '../shared/live'
import { useGatewayState } from '../shared/context'
import { useQuestion } from '../shared/question'
import { MutationResult, Problem, Receipt } from '../shared/replies'
import { gatewayNow, Remaining, Time } from '../shared/time'
import { Confirm } from '../shared/dialogs'
import { type Asking, type Check, KeepDialog, readCheck, type Seen, trafficWindow, TrialTraffic } from './trial'
import { DeadlineBar, TrialSide, TrialTile } from './activation'
import { decodeTraffic } from '../shared/wire'

// TrialDecision shows the change on trial (the provisional policy) with the
// server's deadline and its changed controls, and offers confirmation and
// rollback. Only an explicit confirmation makes it permanent; traffic, page
// loads and the countdown never do. The Overview shows it as a tile with
// rollback; Changes shows it in full, with the trial's traffic, and is where
// it is confirmed.
export function TrialDecision(props: { admin: Admin; manage: boolean; variant: 'tile' | 'full' }) {
  const { admin, manage, variant } = props
  const state = useGatewayState()
  const current = useResource((signal) => admin.get('/admin/provisional', decodeProvisional, signal), [])
  useRereadWhen(state.version, current.refresh)
  // Rereading the status rereads this trial and everything else that
  // depends on it.
  const refresh = state.refresh
  const mutation = useMutation(admin, decodeOutcome, refresh)
  const [asking, setAsking] = useState<Asking>(null)
  const [check, setCheck] = useState<Check>({ phase: 'reading' })
  const [reviewed, setReviewed] = useState(false)
  const seen = useRef<Seen | null>(null)
  // The trial the open confirmation is about. The dialog stays open on it
  // when the trial ends meanwhile, to say why it can no longer be confirmed.
  const [asked, setAsked] = useState<ProvisionalView | null>(null)
  // The trial the open undo is about, with the ETag read with it: the undo is
  // sent for this trial, and the gateway refuses it once another is on trial.
  // Like the confirmation, the dialog stays open and says so when its trial ends.
  const [undoing, setUndoing] = useState<{ view: ProvisionalView; etag: string | null } | null>(null)
  // The keep dialog's check: a later check, Cancel or leaving the page aborts its reads.
  const question = useQuestion()
  // The latest status version, so a check can tell that the status changed
  // while its reads were in flight.
  const latest = useRef(state.version)

  const none = current.reply?.kind === 'refused' && current.reply.error === 'no_provisional'
  // After a failed reread the last reading stays shown, marked as such.
  const view = none ? undefined : current.last?.body
  // The ETag names the confirmed revision a rollback is based on; the
  // server refuses it if that has changed.
  const etag = current.reply && current.reply.kind !== 'unknown' && current.reply.kind !== 'aborted' ? current.reply.etag : null

  // The trial's traffic, reread every second while it is shown in full.
  const activatedAt = view?.activation.activated_at
  const watched = activatedAt !== undefined && variant === 'full'
  const traffic = useLive(admin, () => (watched ? `/admin/traffic?window=${trafficWindow(activatedAt, gatewayNow(current.last))}` : null), decodeTraffic, [activatedAt, variant])
  useLivePoll([traffic], true, watched)

  async function runCheck(whileOpen: boolean) {
    const before = seen.current
    if (!before) return
    const version = latest.current
    setCheck({ phase: 'reading' })
    setReviewed(false)
    const result = await question.ask((signal) => readCheck(admin, before, whileOpen, current.last, signal))
    if (!result) return
    if (result.check.phase === 'ready' && latest.current !== version) {
      void runCheck(true)
      return
    }
    if (result.refresh) state.refresh()
    setCheck(result.check)
  }

  function askConfirm() {
    if (!view) return
    setAsked(view)
    seen.current = {
      revision: view.activation.revision,
      activatedAt: view.activation.activated_at,
      deadline: view.activation.deadline,
      generation: view.generation,
      overrides: JSON.stringify(state.facts?.overrides ?? []),
      trafficAt: traffic.last?.at ?? null,
      failed: [current.failed ? 'the trial' : '', state.failed ? "the gateway's status" : '', traffic.failed ? "the trial's traffic" : ''].filter(Boolean),
    }
    setAsking('confirm')
    void runCheck(false)
  }

  // A status change while the confirmation is open is checked again, and
  // the administrator reviews the result before anything can be sent; one
  // during a check's reads is caught when the reads return (runCheck).
  const recheck = useEffectEvent(() => {
    if (asking === 'confirm' && check.phase === 'ready') void runCheck(true)
  })
  useEffect(() => {
    latest.current = state.version
    recheck()
  }, [state.version])

  function cancel() {
    question.reset()
    seen.current = null
    setAsking(null)
  }

  function confirm() {
    if (check.phase !== 'ready' || (check.reasons.length > 0 && !reviewed)) return
    cancel()
    mutation.run({
      method: 'POST',
      path: '/admin/provisional/confirm',
      body: { revision: check.view.activation.revision },
      ifMatch: check.etag ?? undefined,
      key: newKey(),
    })
  }

  function askRollback() {
    if (!view) return
    setUndoing({ view, etag })
    setAsking('rollback')
  }

  function rollback() {
    setAsking(null)
    setUndoing(null)
    if (!undoing) return
    mutation.run({
      method: 'POST',
      path: '/admin/provisional/rollback',
      body: { revision: undoing.view.activation.revision },
      ifMatch: undoing.etag ?? undefined,
      key: newKey(),
    })
  }

  const result = (
    <MutationResult<Outcome>
      mutation={mutation}
      onRefresh={refresh}
      success={(o) => (
        <>
          <p className="notice-title">
            {o.disposition === 'confirmed' ? `Kept: version ${o.revision} is now the active policy.` : `Undone: version ${o.revision} is active again.`}
          </p>
          {variant === 'full' ? <Receipt outcome={o} /> : null}
        </>
      )}
    />
  )

  const ready = check.phase === 'ready' ? check : null
  const confirmDialog =
    variant === 'full' && asked ? (
      <KeepDialog
        asked={asked}
        asking={asking}
        check={check}
        ready={ready}
        reviewed={reviewed}
        setReviewed={setReviewed}
        cancel={cancel}
        confirm={confirm}
      />
    ) : null
  const dialogs = (
    <>
      {confirmDialog}
      {undoing ? (
        <Confirm
          open={asking === 'rollback'}
          title={`Undo the change and return to version ${undoing.view.activation.rollback_target}?`}
          confirmLabel="Undo Change"
          danger
          onCancel={() => {
            setAsking(null)
            setUndoing(null)
          }}
          onConfirm={rollback}
        >
          <p>
            Version {undoing.view.activation.rollback_target} is active again from the next request, and the trial of version{' '}
            {undoing.view.activation.revision} ends.
          </p>
          <p className="hint">The Admin API calls this “roll back”.</p>
          {view?.activation.revision !== undoing.view.activation.revision ? (
            <p className="notice tone-pending" role="status">
              The trial of version {undoing.view.activation.revision} has ended, so there is nothing left to undo.
            </p>
          ) : null}
        </Confirm>
      ) : null}
    </>
  )

  const stale = current.failed && !none && view ? (
    <p className="notice tone-pending">
      Not current: this trial was read at {current.last ? <Time value={current.last.at.toISOString()} /> : null} and the latest read
      failed.
    </p>
  ) : null

  if (variant === 'tile') {
    return (
      <TrialTile
        view={view}
        current={current}
        none={none}
        manage={manage}
        mutation={mutation}
        refresh={refresh}
        askRollback={askRollback}
        stale={stale}
        result={result}
        dialogs={dialogs}
      />
    )
  }

  // With no trial nothing is shown, except an open dialog saying why it can
  // no longer go ahead.
  if (none && mutation.phase.state === 'idle' && asking === null) return null
  return (
    <>
      {current.reply && current.reply.kind !== 'ok' && !none && !view ? <Problem reply={current.reply} /> : null}
      {view ? (
        <section className="section card trial tone-pending" aria-labelledby="trial-title">
          <div className="trial-main">
            <p className="tile-label tile-label-tone">Change on Trial</p>
            <h2 id="trial-title">Version {view.activation.revision} is on trial</h2>
            <div className="trial-clock">
              <p className="tile-countdown">
                <Remaining key={view.activation.deadline} until={view.activation.deadline} onPassed={refresh} format="clock" />
              </p>
              <p className="hint">
                left to keep it, until <Time value={view.activation.deadline} />. Then the gateway undoes it and returns to version{' '}
                {view.activation.rollback_target} by itself.
              </p>
            </div>
            <DeadlineBar from={view.activation.activated_at} until={view.activation.deadline} />
            {stale}
            {manage ? (
              <div className="actions">
                <button type="button" className="btn" onClick={askRollback} disabled={mutation.pending}>
                  Undo Change
                </button>
                <button type="button" className="btn btn-primary" onClick={askConfirm} disabled={mutation.pending}>
                  Keep Change
                </button>
              </div>
            ) : null}
            <TrialTraffic traffic={traffic} activatedAt={view.activation.activated_at} />
          </div>
          <TrialSide view={view} />
        </section>
      ) : null}
      {result}
      {dialogs}
    </>
  )
}
