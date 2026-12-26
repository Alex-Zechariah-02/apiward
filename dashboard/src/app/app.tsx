// The Dashboard's root: it resumes or starts a session, then shows sign-in or the signed-in shell.

import { useCallback, useEffect, useRef, useState } from 'react'
import { adminClient, request, type Admin } from '../shared/http'
import { decodeSession } from '../shared/decode'
import type { Reply, SessionInfo, Status } from '../shared/api'
import { Outcomes } from '../shared/register'
import { useOutcomeRegister } from './ledger'
import { Problem } from '../shared/replies'
import { time } from '../shared/time'
import { SkipLink } from '../shared/ui'
import { Brand } from './state'
import { SignIn } from './signin'
import { Shell } from './shell'

export function App() {
  // signed is the session this page holds and the Admin API client made for it.
  const [signed, setSigned] = useState<{ session: SessionInfo; admin: Admin } | null>(null)
  const session = signed?.session ?? null
  // entry is the sign-in screen's state: checking for a session, done (the
  // sign-in form), or the check's answer when it did not arrive.
  const [entry, setEntry] = useState<'checking' | 'done' | Extract<Reply<SessionInfo>, { kind: 'unknown' }>>('checking')
  const [notice, setNotice] = useState('')
  // epoch changes on every sign-in and sign-out, which remounts the views and
  // so aborts their pending reads: nothing from an ended session can appear.
  const [epoch, setEpoch] = useState(0)
  // Changes whose answer was lost outlive an ended session, so the same
  // administrator signing in again still sees them; signing out clears them.
  const outcomes = useOutcomeRegister(session?.name ?? null)
  const clearOutcomes = outcomes.clear
  // lastStatus is the gateway's status as the shell last read it, so the
  // sign-in page can say that a trial goes on when a session ends.
  const lastStatus = useRef<Status | undefined>(undefined)
  // live is the session this page is signed in with. A read that learns late
  // that its session ended must not replace the notice of a sign-out that
  // already happened (a password change), nor end a newer session.
  const live = useRef<SessionInfo | null>(null)
  // attempt counts session checks, sign-ins and sign-outs: a check answered
  // after a newer one of them changes nothing.
  const attempt = useRef(0)

  const signedOut = useCallback(
    (message: string, explicit = false) => {
      const facts = lastStatus.current
      const trial =
        !explicit && facts?.provisional !== undefined && facts.deadline
          ? ` Version ${facts.provisional} was on trial when this page last read the gateway: unless someone keeps it, the gateway undoes it and returns to version ${facts.confirmed} at ${time(facts.deadline)} by itself. Sign in again to see its current state.`
          : ''
      if (explicit) clearOutcomes()
      attempt.current++
      setEntry('done')
      lastStatus.current = undefined
      live.current = null
      setSigned(null)
      setNotice(message + trial)
      setEpoch((e) => e + 1)
      window.history.replaceState(null, '', window.location.pathname)
    },
    [clearOutcomes],
  )

  // ended runs on a refusal that says the session ended; a session that is
  // no longer this page's own changes nothing.
  const ended = useCallback(
    (info: SessionInfo) => {
      if (live.current === info) signedOut('Your session has ended. Sign in again.')
    },
    [signedOut],
  )

  const signedIn = useCallback(
    (info: SessionInfo) => {
      setNotice('')
      attempt.current++
      live.current = info
      setSigned({ session: info, admin: adminClient(info.csrf_token, () => ended(info)) })
      setEpoch((e) => e + 1)
    },
    [ended],
  )

  // resume asks the gateway whether this browser still holds a live session;
  // the browser cannot read the HttpOnly cookie itself.
  const resume = useCallback(() => {
    const mine = ++attempt.current
    return request('GET', '/admin/session', decodeSession).then((reply) => {
      if (mine !== attempt.current) return
      setEntry(reply.kind === 'unknown' ? reply : 'done')
      if (reply.kind === 'ok') {
        signedIn(reply.body)
      } else if (reply.kind === 'refused' && live.current) {
        // A page restored from the back-forward cache learns here that its session ended.
        signedOut('Your session has ended. Sign in again.')
      } else {
        setSigned(null)
      }
    })
  }, [signedIn, signedOut])

  useEffect(() => {
    resume()
    // A page restored from the browser's back-forward cache may show a
    // session that has since ended, so it asks the gateway again.
    const onShow = (event: PageTransitionEvent) => {
      if (!event.persisted) return
      setEntry('checking')
      resume()
    }
    window.addEventListener('pageshow', onShow)
    return () => window.removeEventListener('pageshow', onShow)
  }, [resume])

  // The session cookie is shared with this browser's other tabs, so another
  // administrator may have signed in since: on returning to the page it asks
  // whose session it reads with.
  const admin = signed?.admin
  useEffect(() => {
    if (!admin) return
    const onReturn = () => {
      if (document.visibilityState === 'visible') void admin.check()
    }
    document.addEventListener('visibilitychange', onReturn)
    window.addEventListener('focus', onReturn)
    return () => {
      document.removeEventListener('visibilitychange', onReturn)
      window.removeEventListener('focus', onReturn)
    }
  }, [admin])

  if (signed) {
    return (
      <Outcomes.Provider value={outcomes}>
        <Shell key={epoch} admin={signed.admin} session={signed.session} signedOut={signedOut} onStatus={(facts) => (lastStatus.current = facts)} />
      </Outcomes.Provider>
    )
  }

  return (
    <div className="entry">
      <SkipLink />
      <main id="content" className="entry-main" tabIndex={-1}>
        <Brand />
        <p className="entry-intro">
          Policy administration for the gateway. The gateway decides every sign-in and every change; this page holds no authority of its own.
        </p>
        {notice ? (
          <p role="status" className="notice tone-pending entry-notice">
            {notice}
          </p>
        ) : null}
        {entry === 'checking' ? (
          <p role="status" className="hint">
            Checking for a session…
          </p>
        ) : entry !== 'done' ? (
          <section className="entry-card">
            <Problem reply={entry} />
            <button type="button" className="btn" onClick={resume}>
              Try Again
            </button>
          </section>
        ) : (
          <SignIn key={epoch} signedIn={signedIn} />
        )}
      </main>
    </div>
  )
}
