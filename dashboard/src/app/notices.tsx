import { useEffect, useEffectEvent, useRef, useState, type CSSProperties } from 'react'
import type { Status } from '../shared/api'
import { Glyph } from '../shared/ui'
import { reconcileState } from '../shared/contract'
import { time } from '../shared/time'
import { auditBlocked } from './state'
import type { View } from './views'

// Notifications: changes in the gateway's status since the last read, shown as notices.

type NoticeTone = 'ok' | 'pending' | 'neutral' | 'refused'

interface Notice {
  tone: NoticeTone
  text: string
  // ends names a condition whose notice an opposite change withdraws.
  ends?: 'audit' | 'trial'
}

interface Shown extends Notice {
  id: number
  // view is the page the notice was shown on.
  view: View
}

const noticeMs = 8000

const words: Record<NoticeTone, string> = { ok: 'Done', pending: 'In progress', neutral: 'Ended', refused: 'Problem' }

// statusNotices names what changed between two status reads: a trial that
// started or ended, temporary rules added or ended, signing keys reloaded,
// and a security log that stopped or started working again. It only reports
// what the gateway said; it decides nothing.
function statusNotices(before: Status, after: Status): Notice[] {
  const notices: Notice[] = []
  if (after.provisional !== undefined && after.provisional !== before.provisional) {
    notices.push({ tone: 'pending', text: `Version ${after.provisional} is on trial${after.deadline ? ` until ${time(after.deadline)}` : ''}.`, ends: 'trial' })
  }
  if (before.provisional !== undefined && after.provisional === undefined && after.confirmed !== undefined) {
    notices.push(
      after.confirmed === before.provisional
        ? { tone: 'ok', text: `Version ${before.provisional} was kept: it is the active policy.` }
        : { tone: 'neutral', text: `The trial of version ${before.provisional} ended: version ${after.confirmed} is active again.` },
    )
  }
  const earlier = before.overrides
  const later = after.overrides
  if (earlier && later) {
    for (const id of later) if (!earlier.includes(id)) notices.push({ tone: 'pending', text: `Temporary rule ${id} is active.` })
    for (const id of earlier) if (!later.includes(id)) notices.push({ tone: 'neutral', text: `Temporary rule ${id} ended.` })
  }
  if (before.jwt_key_sha256 && after.jwt_key_sha256 && before.jwt_key_sha256 !== after.jwt_key_sha256) {
    notices.push({ tone: 'neutral', text: 'The signing keys were reloaded.' })
  }
  if (!auditBlocked(before) && auditBlocked(after)) {
    notices.push({ tone: 'refused', text: 'The security log cannot be written, so every protected request is refused.', ends: 'audit' })
  }
  if (auditBlocked(before) && !auditBlocked(after)) {
    notices.push({ tone: 'ok', text: `The security log is written again${after.admission === 'ready' ? '; protected requests are accepted' : ''}.` })
  }
  return notices
}

// silent holds the states that say nothing about a security log that refused a
// record: the gateway has not tried the log again, or stops.
const silent = ['store_unavailable', 'stopping', 'stopped']

// carried is status with the facts that an outage leaves out filled in from the
// read before it: a status without them says that they are unknown, not that
// the rules or the trial ended, or that the security log works again.
function carried(before: Status | undefined, status: Status): Status {
  const refusing = before?.state === reconcileState && silent.includes(status.state)
  const known = { ...status, state: refusing ? reconcileState : status.state, overrides: status.overrides ?? before?.overrides }
  if (status.stored_authority === undefined) return known
  return { ...known, confirmed: before?.confirmed, provisional: before?.provisional, deadline: before?.deadline }
}

// Notifications is the stack of recent events floating over every page,
// announced without moving focus. It reads nothing itself: it compares the
// status reads the Dashboard already makes. A notice leaves by itself after
// noticeMs (the countdown pauses while pointed at or focused) or when
// another page opens; a problem stays on every page until it is dismissed.
export function Notifications(props: { status: Status | undefined; view: View }) {
  const [shown, setShown] = useState<Shown[]>([])
  const next = useRef(0)
  const previous = useRef<Status | undefined>(undefined)

  const announce = useEffectEvent((read: Status | undefined) => {
    const before = previous.current
    const status = read && carried(before, read)
    previous.current = status
    if (!before || !status) return
    const fresh = statusNotices(before, status).map((notice) => ({ ...notice, id: ++next.current, view: props.view }))
    // A security log that works again withdraws the problem it had raised, and
    // a trial that ended or was replaced withdraws the notice that announced it.
    const ended = new Set<Notice['ends']>()
    if (auditBlocked(before) && !auditBlocked(status)) ended.add('audit')
    if (before.provisional !== undefined && status.provisional !== before.provisional) ended.add('trial')
    // The 5 newest stay: a burst of changes cannot stack notices over the whole page.
    if (fresh.length > 0 || ended.size > 0) setShown((list) => [...list.filter((notice) => !ended.has(notice.ends)), ...fresh].slice(-5))
  })
  useEffect(() => {
    announce(props.status)
  }, [props.status])

  // Opening another page forgets the earlier page's notices; the render below
  // already hides them, so the page never moves after it appears.
  const [page, setPage] = useState(props.view)
  if (page !== props.view) {
    setPage(props.view)
    setShown((list) => list.filter((notice) => notice.tone === 'refused' || notice.view === props.view))
  }
  const visible = shown.filter((notice) => notice.tone === 'refused' || notice.view === props.view)

  return (
    <div className="notices" role="status" aria-live="polite">
      {visible.map((notice) => (
        <p key={notice.id} className={`notice notice-bar tone-${notice.tone}`} style={{ '--toast-ms': `${noticeMs}ms` } as CSSProperties}>
          <Glyph name={notice.tone} />
          <span className="visually-hidden">{words[notice.tone]}: </span>
          <span>{notice.text}</span>
          <button type="button" className="btn btn-small" aria-label={`Dismiss: ${notice.text}`} onClick={() => setShown((list) => list.filter((item) => item.id !== notice.id))}>
            Dismiss
          </button>
          {notice.tone === 'refused' ? null : (
            <span className="notice-timer" aria-hidden="true" onAnimationEnd={() => setShown((list) => list.filter((item) => item.id !== notice.id))} />
          )}
        </p>
      ))}
    </div>
  )
}
