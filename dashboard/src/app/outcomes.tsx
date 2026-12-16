// Unresolved administrative changes whose answers were lost or arrived after leaving the view.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { committedAnyway, describe, type MutationRequest, type Reply } from '../shared/api'
import { committedMessage, explain, refusedMessage } from '../shared/messages'
import { anyBody, decodeHistoryEntry } from '../shared/decode'
import type { Admin } from '../shared/http'
import { type Checked, type OutcomeRegister, type Phase, type Settled, type Unresolved } from '../shared/register'
import { useGatewayState } from '../shared/context'
import { Glyph } from '../shared/ui'
import { Time } from '../shared/time'
import { permissionWords } from '../shared/checks'
import { historyEntryPath } from '../admin/entry'

// transitionOf names the transition the gateway records a keyed request
// under: the administrator's name and the request key.
function transitionOf(admin: string, request: MutationRequest): string {
  return `admin:${admin}:${request.key}`
}

// unsettledText says what a gateway answer that left the outcome unknown means.
function unsettledText(code: string): string {
  return `The gateway answered ${code}, which does not say whether this change was applied.`
}

// settlement says what a definite answer to a tracked change means.
function settlement(reply: Extract<Reply<unknown>, { kind: 'ok' | 'refused' }>): Settled {
  if (reply.kind === 'ok') return { tone: 'ok', text: 'Applied: the gateway answered with its receipt.' }
  const code = reply.outcome?.reason ?? reply.error
  if (committedAnyway(reply)) {
    const words = committedMessage(code)
    return { tone: 'pending', text: `${words.title}. ${words.action} (${code})` }
  }
  const words = refusedMessage(code)
  return { tone: 'refused', text: `Not applied: the gateway refused it. ${words.title}. ${words.action} (${code})` }
}

// answered is the gateway's answer that left a change's outcome unknown, when one arrived.
function answered(phase: Phase): string | undefined {
  return phase.kind === 'sending' ? undefined : phase.code
}

// useOutcomeRegister keeps the changes whose answer was lost, and the
// refusals that arrived after their view was left, for the signed-in
// administrator, in this page's memory only. A new sign-in by the same
// administrator, after the session ended, still sees them; signing out
// clears them. Clearing also starts a new lifetime: a request sent before
// it, whose answer arrives later, can neither list itself again nor settle
// anything, even when the same administrator has signed in again since.
// The list has no maximum: each entry is a change the administrator made by
// hand, and dropping one would hide a change that may have been applied.
// Every phase change goes through list, check or resolve, and a settled
// phase is final.
export function useOutcomeRegister(admin: string | null): OutcomeRegister & { clear: () => void } {
  const [items, setItems] = useState<Unresolved[]>([])
  const lifetime = useRef(0)
  const current = useCallback(() => lifetime.current, [])
  // list puts request in phase, in place of any earlier entry for the same transition that has no result.
  const list = useCallback(
    (request: MutationRequest, since: number, phase: Phase) => {
      if (!admin || since !== lifetime.current) return
      const id = transitionOf(admin, request)
      setItems((items) => {
        if (items.some((item) => item.id === id && item.phase.kind === 'settled')) return items
        return [...items.filter((item) => item.id !== id), { id, admin, label: describe(request), request, sentAt: new Date(), phase }]
      })
    },
    [admin],
  )
  const track = useCallback((request: MutationRequest, since: number) => list(request, since, { kind: 'sending' }), [list])
  const add = useCallback(
    (request: MutationRequest, since: number, reply: Reply<unknown>) => {
      if (reply.kind === 'refused' || reply.kind === 'ok') list(request, since, { kind: 'settled', result: settlement(reply), answered: true })
      else if (reply.kind === 'unknown' && reply.code !== undefined) {
        list(request, since, { kind: 'open', code: reply.code, checked: { at: new Date(), text: unsettledText(reply.code) } })
      } else list(request, since, { kind: 'open' })
    },
    [list],
  )
  const find = useCallback(
    (match: (request: MutationRequest) => boolean) =>
      items.find((item) => item.admin === admin && item.phase.kind !== 'settled' && match(item.request)),
    [items, admin],
  )
  const check = useCallback((id: string, checked: Checked) => {
    setItems((list) => list.map((item) => (item.id === id && item.phase.kind === 'open' ? { ...item, phase: { ...item.phase, checked } } : item)))
  }, [])
  const resolve = useCallback((id: string, result: Settled) => {
    setItems((list) =>
      list.map((item) =>
        item.id === id && item.phase.kind !== 'settled' ? { ...item, phase: { kind: 'settled', result, answered: false, code: answered(item.phase) } } : item,
      ),
    )
  }, [])
  const forget = useCallback((id: string) => setItems((list) => list.filter((item) => item.id !== id)), [])
  // A definite answer to a resend made in the view settles the change there,
  // where the answer is shown, so it is no longer listed.
  const settle = useCallback(
    (request: MutationRequest, since: number) => {
      if (admin && since === lifetime.current) forget(transitionOf(admin, request))
    },
    [admin, forget],
  )
  const clear = useCallback(() => {
    lifetime.current++
    setItems([])
  }, [])
  return useMemo(
    () => ({ items, lifetime: current, track, add, settle, find, check, resolve, forget, clear }),
    [items, current, track, add, settle, find, check, resolve, forget, clear],
  )
}

// UnresolvedChanges lists, at the top of every page, the administrator's
// changes whose outcome is unknown. It looks each one up in the gateway's
// history by its exact transition, never by a matching current state, and
// never sends anything again by itself: resending is a deliberate choice.
export function UnresolvedChanges(props: { admin: Admin; name: string; register: OutcomeRegister; canReadHistory: boolean }) {
  const { admin, register, canReadHistory } = props
  const state = useGatewayState()
  // A change still waiting for its answer is not listed: its own view shows it.
  const items = register.items.filter((item) => item.admin === props.name && item.phase.kind !== 'sending')
  // busy holds the changes being looked up or sent again, each until its own answer.
  const [busy, setBusy] = useState<ReadonlySet<string>>(new Set())
  const mark = (id: string, on: boolean) =>
    setBusy((current) => {
      const next = new Set(current)
      if (on) next.add(id)
      else next.delete(id)
      return next
    })
  const looked = useRef(new Set<string>())

  const check = useCallback(
    async (item: Unresolved) => {
      if (!canReadHistory) {
        register.check(item.id, {
          at: new Date(),
          text: `Looking it up needs the “${permissionWords.read_history}” permission. Sending the identical request again is safe until the gateway drops its record after many newer changes.`,
        })
        return
      }
      mark(item.id, true)
      const reply = await admin.get(historyEntryPath(item.id), decodeHistoryEntry)
      mark(item.id, false)
      if (reply.kind === 'ok') {
        const entry = reply.body
        const at = <Time value={entry.recorded_at} />
        if (entry.outcome === 'committed') {
          register.resolve(
            item.id,
            entry.audited_at
              ? { tone: 'ok', text: <>Applied: the gateway recorded it at {at}{entry.candidate === undefined ? '' : ` (draft change ${entry.candidate})`}.</> }
              : { tone: 'pending', text: <>Applied at {at}, but the security log has not recorded it yet, so the gateway refuses every request until it is recorded; it retries by itself.</> },
          )
        } else {
          register.resolve(item.id, {
            tone: 'refused',
            text: (
              <>
                Not applied: the gateway refused it at {at} ({entry.reason}). {explain(entry.reason ?? '')}
              </>
            ),
          })
        }
        state.refresh()
      } else if (reply.kind === 'refused' && reply.status === 404) {
        register.check(item.id, {
          at: new Date(),
          text: 'The gateway has no record of it yet. It may still arrive, or it never reached the gateway; neither is proven.',
        })
      } else if (reply.kind !== 'aborted') {
        const why = reply.kind === 'unknown' ? reply.message : `HTTP ${reply.status} ${reply.error}`
        register.check(item.id, { at: new Date(), text: `It could not be looked up (${why}).` })
      }
    },
    [admin, canReadHistory, register, state],
  )

  async function resend(item: Unresolved) {
    mark(item.id, true)
    const reply = await admin.send(item.request, anyBody)
    mark(item.id, false)
    if (reply.kind === 'unknown') {
      const text = reply.code === undefined ? `Sent again, and again no answer came (${reply.message}).` : `Sent again. ${unsettledText(reply.code)}`
      register.check(item.id, { at: new Date(), text })
    } else if (reply.kind !== 'aborted') {
      register.resolve(item.id, settlement(reply))
      state.refresh()
    }
  }

  // Each change is looked up once by itself when it is listed, including
  // after signing in again; further look-ups are the administrator's.
  useEffect(() => {
    for (const item of items) {
      if (item.phase.kind === 'open' && !looked.current.has(item.id)) {
        looked.current.add(item.id)
        void check(item)
      }
    }
  }, [items, check])

  if (items.length === 0) return null
  const open = items.filter((item) => item.phase.kind === 'open').length
  const late = items.every((item) => item.phase.kind === 'settled' && item.phase.answered && item.phase.result.tone === 'refused')
  const title =
    open > 0
      ? `${open === 1 ? 'A change has' : `${open} changes have`} an unknown outcome`
      : late
        ? items.length === 1
          ? 'A change was refused after you left its page'
          : `${items.length} changes were refused after you left their pages`
        : 'Outcome found'
  return (
    <section className="banner tone-unknown unresolved" aria-labelledby="unresolved-title">
      <h2 id="unresolved-title" className="unresolved-title">
        <Glyph name="unknown" />
        {title}
      </h2>
      <ul className="unresolved-list">
        {items.map((item) => (
          <Entry key={item.id} item={item} busy={busy.has(item.id)} canReadHistory={canReadHistory} check={check} resend={resend} forget={register.forget} />
        ))}
      </ul>
    </section>
  )
}

// Entry is one listed change: what was sent, where it stands, and what the administrator can do next.
function Entry(props: {
  item: Unresolved
  busy: boolean
  canReadHistory: boolean
  check: (item: Unresolved) => Promise<void>
  resend: (item: Unresolved) => Promise<void>
  forget: (id: string) => void
}) {
  const { item, busy } = props
  const phase = item.phase
  const code = answered(phase)
  const late = phase.kind === 'settled' && phase.answered
  return (
    <li className="unresolved-item">
      <p>
        <strong>{item.label}</strong> <span className="muted">
          sent <Time value={item.sentAt.toISOString()} />
          {late ? '' : code !== undefined ? `, answered ${code}` : ', no answer arrived'}
        </span>
      </p>
      {phase.kind === 'settled' ? (
        <p className={`unresolved-result tone-${phase.result.tone}`} role="status">
          {phase.result.text}
        </p>
      ) : (
        <p className="hint" role="status">
          {busy ? (
            'Asking the gateway…'
          ) : phase.kind === 'open' && phase.checked ? (
            <>
              {phase.checked.text} Checked <Time value={phase.checked.at.toISOString()} />.
            </>
          ) : (
            ''
          )}
        </p>
      )}
      <div className="actions">
        {phase.kind === 'settled' ? (
          <button type="button" className="btn btn-small" onClick={() => props.forget(item.id)}>
            Dismiss<span className="visually-hidden"> {item.label}</span>
          </button>
        ) : (
          <>
            <button type="button" className="btn btn-small" onClick={() => void props.check(item)} disabled={busy || !props.canReadHistory}>
              Check Its Outcome<span className="visually-hidden"> ({item.label})</span>
            </button>
            <button type="button" className="btn btn-small" onClick={() => void props.resend(item)} disabled={busy}>
              Send the Identical Request Again<span className="visually-hidden"> ({item.label})</span>
            </button>
            <button type="button" className="btn btn-small btn-danger-quiet" onClick={() => props.forget(item.id)} disabled={busy}>
              Stop Tracking<span className="visually-hidden"> {item.label}</span>
            </button>
          </>
        )}
      </div>
      {phase.kind === 'settled' ? null : <p className="hint">Stop tracking leaves its outcome unknown; History shows it if the gateway recorded it.</p>}
    </li>
  )
}
