// Unresolved administrative changes whose answers were lost or arrived after leaving the view.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { committedAnyway, describe, type MutationRequest, type Reply } from '../shared/api'
import { committedMessage, explain } from '../shared/messages'
import { anyBody, decodeHistoryEntry } from '../shared/decode'
import type { Admin } from '../shared/http'
import { type OutcomeRegister, type Unresolved } from '../shared/register'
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
function settlement(reply: Reply<unknown>): Unresolved['settled'] {
  if (reply.kind === 'ok') return { tone: 'ok', text: 'Applied: the gateway answered with its receipt.' }
  if (reply.kind !== 'refused') return undefined
  const code = reply.outcome?.reason ?? reply.error
  if (committedAnyway(reply)) {
    const words = committedMessage(code)
    return { tone: 'pending', text: `${words.title}. ${words.action} (${code})` }
  }
  return { tone: 'refused', text: `Not applied: the gateway refused it. ${explain(code)} (${code})` }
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
export function useOutcomeRegister(admin: string | null): OutcomeRegister & { clear: () => void } {
  const [items, setItems] = useState<Unresolved[]>([])
  const lifetime = useRef(0)
  const current = useCallback(() => lifetime.current, [])
  // list puts one entry for request in place of any earlier entry for the same transition.
  const list = useCallback(
    (request: MutationRequest, since: number, entry: Partial<Unresolved>) => {
      if (!admin || since !== lifetime.current) return
      const id = transitionOf(admin, request)
      setItems((items) => {
        // A definite result is final for its transition: a later inconclusive answer never replaces it.
        if (!entry.settled && items.some((item) => item.id === id && item.settled)) return items
        return [...items.filter((item) => item.id !== id), { id, admin, label: describe(request), request, sentAt: new Date(), ...entry }]
      })
    },
    [admin],
  )
  const track = useCallback((request: MutationRequest, since: number) => list(request, since, { sending: true }), [list])
  const add = useCallback(
    (request: MutationRequest, since: number, reply: Reply<unknown>) => {
      if (reply.kind === 'refused') list(request, since, { answered: true, settled: settlement(reply) })
      else if (reply.kind === 'unknown' && reply.code !== undefined) {
        list(request, since, { code: reply.code, checked: { at: new Date(), text: unsettledText(reply.code) } })
      } else list(request, since, {})
    },
    [list],
  )
  const find = useCallback(
    (match: (request: MutationRequest) => boolean) => items.find((item) => item.admin === admin && !item.settled && match(item.request)),
    [items, admin],
  )
  const update = useCallback((id: string, change: Partial<Unresolved>) => {
    setItems((list) => list.map((item) => (item.id === id ? { ...item, ...change } : item)))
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
    () => ({ items, lifetime: current, track, add, settle, find, update, forget, clear }),
    [items, current, track, add, settle, find, update, forget, clear],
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
  const items = register.items.filter((item) => item.admin === props.name && !item.sending)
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
        register.update(item.id, {
          checked: { at: new Date(), text: `Looking it up needs the “${permissionWords.read_history}” permission. Sending the identical request again is safe.` },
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
          register.update(item.id, {
            settled: entry.audited_at
              ? { tone: 'ok', text: <>Applied: the gateway recorded it at {at}.</> }
              : { tone: 'pending', text: <>Applied at {at}, but the security log has not recorded it yet, so the gateway refuses every request until it is recorded; it retries by itself.</> },
          })
        } else {
          register.update(item.id, {
            settled: {
              tone: 'refused',
              text: (
                <>
                  Not applied: the gateway refused it at {at} ({entry.reason}). {explain(entry.reason ?? '')}
                </>
              ),
            },
          })
        }
        state.refresh()
      } else if (reply.kind === 'refused' && reply.status === 404) {
        register.update(item.id, {
          checked: {
            at: new Date(),
            text: 'The gateway has no record of it yet. It may still arrive, or it never reached the gateway; neither is proven.',
          },
        })
      } else if (reply.kind !== 'aborted') {
        const why = reply.kind === 'unknown' ? reply.message : `HTTP ${reply.status} ${reply.error}`
        register.update(item.id, { checked: { at: new Date(), text: `It could not be looked up (${why}).` } })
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
      register.update(item.id, { checked: { at: new Date(), text } })
    } else if (reply.kind !== 'aborted') {
      register.update(item.id, { settled: settlement(reply) })
      state.refresh()
    }
  }

  // Each change is looked up once by itself when it is listed, including
  // after signing in again; further look-ups are the administrator's.
  useEffect(() => {
    for (const item of items) {
      if (!item.settled && !looked.current.has(item.id)) {
        looked.current.add(item.id)
        void check(item)
      }
    }
  }, [items, check])

  if (items.length === 0) return null
  const open = items.filter((item) => !item.settled).length
  const late = items.every((item) => item.answered)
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
          <li key={item.id} className="unresolved-item">
            <p>
              <strong>{item.label}</strong> <span className="muted">
                sent <Time value={item.sentAt.toISOString()} />
                {item.answered ? '' : item.code !== undefined ? `, answered ${item.code}` : ', no answer arrived'}
              </span>
            </p>
            {item.settled ? (
              <p className={`unresolved-result tone-${item.settled.tone}`} role="status">
                {item.settled.text}
              </p>
            ) : (
              <p className="hint" role="status">
                {busy.has(item.id) ? (
                  'Asking the gateway…'
                ) : item.checked ? (
                  <>
                    {item.checked.text} Checked <Time value={item.checked.at.toISOString()} />.
                  </>
                ) : (
                  ''
                )}
              </p>
            )}
            <div className="actions">
              {item.settled ? (
                <button type="button" className="btn btn-small" onClick={() => register.forget(item.id)}>
                  Dismiss<span className="visually-hidden"> {item.label}</span>
                </button>
              ) : (
                <>
                  <button type="button" className="btn btn-small" onClick={() => void check(item)} disabled={busy.has(item.id) || !canReadHistory}>
                    Check Its Outcome<span className="visually-hidden"> ({item.label})</span>
                  </button>
                  <button type="button" className="btn btn-small" onClick={() => void resend(item)} disabled={busy.has(item.id)}>
                    Send the Identical Request Again<span className="visually-hidden"> ({item.label})</span>
                  </button>
                  <button type="button" className="btn btn-small btn-danger-quiet" onClick={() => register.forget(item.id)} disabled={busy.has(item.id)}>
                    Stop Tracking<span className="visually-hidden"> {item.label}</span>
                  </button>
                </>
              )}
            </div>
            {item.settled ? null : <p className="hint">Stop tracking leaves its outcome unknown; History shows it if the gateway recorded it.</p>}
          </li>
        ))}
      </ul>
    </section>
  )
}
