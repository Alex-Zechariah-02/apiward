// The signed-in shell: the open page, its address, the gateway's status and the page banners.

import { lazy, Suspense, useContext, useEffect, useRef, useState } from 'react'
import { type Admin } from '../shared/http'
import type { Permission, Reply, SessionInfo, Status } from '../shared/api'
import { Problem } from '../shared/replies'
import {
  Can,
  GatewayState,
  inactive,
  Navigate,
  Outcomes,
  liveMs,
  usePoll,
  useRereadWhen,
  useResource,
  type Gateway,
} from '../shared/hooks'
import { anyBody, decodeStatus } from '../shared/decode'
import { createMemory, ViewMemory } from '../shared/memory'
import { UnresolvedChanges } from './outcomes'
import { Time } from '../shared/time'
import { TooltipLayer } from '../shared/overlays'
import { usePageScrollbar } from '../shared/ui'
import { admissionWords } from './state'
import { guideHidden, Overview } from '../monitor/overview'
import { Notifications } from './notices'
import { PolicyView } from '../policy/policy'
import { Candidates } from '../deploy/candidates'
import { Overrides } from '../deploy/overrides'
import { History } from '../admin/history'
import { Account } from '../admin/account'
import { BlockingView } from '../access/blocking'
import { ApisView } from '../policy/catalog'
import { LiveTraffic } from '../monitor/traffic'
import { RequestDrawer } from '../monitor/drawer'
import { TeamView } from '../admin/team'
import { AccessCheckView } from '../access/checker'
import { AdviceView } from '../policy/advice'
import { LimitsView } from '../policy/limits'
import { SecurityLogView } from '../monitor/log'
import type { DesignerDraft } from '../policy/designer/model'
import type { Handoff, View } from './views'
import { readSidebar, Sidebar } from './sidebar'

const Designer = lazy(() => import('../policy/designer/designer').then((module) => ({ default: module.Designer })))

const titles: Record<View, string> = {
  overview: 'Overview',
  'live-traffic': 'Live Traffic',
  'security-log': 'Security Log',
  'access-checker': 'Access Checker',
  limits: 'Limits',
  advice: 'Advice',
  apis: 'APIs',
  policy: 'Policy',
  versions: 'Versions',
  changes: 'Changes',
  'temporary-rules': 'Temporary Rules',
  blocking: 'Blocking',
  history: 'History',
  team: 'Team',
  'my-account': 'My Account',
}

// Former pages now part of another one, so an old bookmark still opens it.
const moved: Record<string, View> = { provisional: 'changes', roles: 'versions', code: 'policy' }

// The open view is kept in the address fragment, so a reload or the
// browser's back button returns to it. The fragment is never sent to the
// server; a view may keep its search there, and ?ref= opens a request's
// drawer over it (#/live-traffic?ref=...).
function viewFromHash(): View {
  const id = window.location.hash.replace(/^#\/?/, '').split('?')[0]
  if (Object.hasOwn(moved, id)) return moved[id]
  // Only the views' own names: "constructor" and the like are inherited, not views.
  return Object.hasOwn(titles, id) ? (id as View) : 'overview'
}

export function Shell(props: {
  admin: Admin
  session: SessionInfo
  signedOut: (message: string, explicit?: boolean) => void
  onStatus: (facts: Status | undefined) => void
}) {
  const { admin, session, signedOut, onStatus } = props
  const [view, setView] = useState<View>(viewFromHash)
  // handoff is what the latest open() handed to its view: a new object each
  // time, so opening the same draft change twice selects it twice.
  const [handoff, setHandoff] = useState<Handoff | undefined>(undefined)
  const [designerDraft, setDesignerDraft] = useState<DesignerDraft | null>(null)
  const [menuOpen, setMenuOpen] = useState(false)
  // exit is the gateway's refusal of the latest sign-out, shown until the next attempt.
  const [exit, setExit] = useState<Reply<unknown> | null>(null)
  const [wide, setWide] = useState(readSidebar)
  // toggled lets the sidebar's labels fade in after a widening, never on load.
  const [toggled, setToggled] = useState(false)
  // pendingDraft carries a draft from open() to the view change it causes;
  // any other change of view, such as the back button, opens no draft.
  const pendingDraft = useRef<Handoff | undefined>(undefined)
  const firstView = useRef(true)
  usePageScrollbar()

  const status = useResource((signal) => admin.get('/admin/status', decodeStatus, signal), [])
  const can = (permission: Permission) => session.permissions.includes(permission)
  // Each change of view rereads the status.
  useRereadWhen(view, status.refresh)

  // The status is reread every second while the page is visible, so a change
  // made elsewhere or a deadline the gateway enforces shows at once; while a
  // trial or temporary rule is active it goes on after the inactivity pause.
  const facts = status.last?.body
  const critical = facts !== undefined && (facts.provisional !== undefined || (facts.overrides?.length ?? 0) > 0)
  usePoll(status.refresh, liveMs, critical)
  const factsKey = facts ? JSON.stringify(facts) : ''
  const [version, setVersion] = useState(0)
  useEffect(() => {
    setVersion((v) => v + 1)
    onStatus(facts)
  }, [factsKey])
  const gateway: Gateway = {
    ...status,
    facts,
    critical,
    version,
    refresh: () => {
      status.refresh()
      setVersion((v) => v + 1)
    },
  }
  const memory = useRef(createMemory()).current
  const paused = usePaused(critical)
  const outcomes = useContext(Outcomes)

  useEffect(() => {
    const onHash = () => {
      setHandoff(pendingDraft.current)
      pendingDraft.current = undefined
      setView(viewFromHash())
      setMenuOpen(false)
    }
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  // After a change of view, focus moves to its heading, so keyboard and
  // screen reader users start at the top of the new view.
  useEffect(() => {
    document.title = `${titles[view]} – Fetch Gateway`
    if (firstView.current) {
      firstView.current = false
      return
    }
    document.getElementById('page-title')?.focus()
  }, [view])

  function open(next: View, handoff?: Handoff) {
    // A copy, so each open is a new handoff even when a caller reuses its object.
    const given = handoff && { ...handoff }
    pendingDraft.current = next === view ? undefined : given
    if (next === view) setHandoff(given)
    window.location.hash = `#/${next}`
  }

  async function signOut() {
    setExit(null)
    const reply = await admin.send({ method: 'DELETE', path: '/admin/session' }, anyBody)
    if (reply.kind === 'ok') {
      signedOut('Signed out.', true)
    } else if (reply.kind === 'unknown') {
      signedOut('Signed out of this page, but the gateway did not confirm it; the session ends at its idle timeout.', true)
    } else if (reply.kind === 'refused') {
      // Still signed in: the refusal is shown at the top of the page.
      setExit(reply)
      document.getElementById('content')?.focus()
    }
  }

  const current = view
  const viewProps = { admin, can, open }
  const sessionEnds = new Date(session.expires_at).getTime()
  const trialOutlivesSession = facts?.provisional !== undefined && facts.deadline !== undefined && sessionEnds < new Date(facts.deadline).getTime()

  return (
    <GatewayState.Provider value={gateway}>
    <ViewMemory.Provider value={memory}>
    <Navigate.Provider value={open}>
    <Can.Provider value={can}>
      <a className="visually-hidden" href="#content">
        Skip to Content
      </a>
      <div className={`shell${wide ? '' : ' is-rail'}${toggled ? ' is-toggled' : ''}`}>
        <TooltipLayer />
        {/* On a narrow screen the views and the account move behind the menu
            button. */}
        <Sidebar
          session={session}
          can={can}
          current={current}
          facts={facts}
          menuOpen={menuOpen}
          setMenuOpen={setMenuOpen}
          wide={wide}
          setWide={(next) => {
            setToggled(true)
            setWide(next)
          }}
          signOut={signOut}
        />
        <main id="content" className="page" tabIndex={-1}>
          <Notifications status={facts} view={view} />
          {exit ? (
            <section className="section" aria-label="Sign-out refused">
              <p className="hint">You are still signed in: the gateway refused the sign-out.</p>
              <Problem reply={exit} />
            </section>
          ) : null}
          {/* The Overview shows the gateway's state in full; every other page
              says so at the top when the gateway refuses everything. */}
          {facts && view !== 'overview' && (facts.admission !== 'ready' || facts.audit_failed) ? (
            <p className="banner tone-refused" role="status">
              <strong>The gateway is not accepting requests.</strong> {admissionWords(facts)}{' '}
              <a href="#/overview">Open the Overview</a>
            </p>
          ) : null}
          {facts?.stored_authority === 'unreadable' ? (
            <p className="banner tone-unknown" role="status">
              <strong>The gateway could not read its stored policy.</strong> Which version is active or on trial is not known from its latest
              answer; nothing here means there is none.
            </p>
          ) : null}
          {trialOutlivesSession ? (
            <p className="banner tone-pending">
              <strong>Your session ends at <Time value={session.expires_at} />, before version {facts?.provisional}'s trial deadline.</strong>{' '}
              Sign in again before then to keep or undo it; otherwise the gateway undoes it by itself at the deadline.
            </p>
          ) : null}
          {paused && (view === 'overview' || view === 'live-traffic' || view === 'apis') ? (
            <p className="banner tone-neutral">
              Auto-refresh paused after 10 minutes of inactivity, so an unattended page does not keep the session open. It resumes when you use
              the page.
            </p>
          ) : null}
          {outcomes ? <UnresolvedChanges admin={admin} name={session.name} register={outcomes} canReadHistory={can('read_history')} /> : null}
          {view === 'overview' ? <Overview {...viewProps} /> : null}
          {view === 'live-traffic' ? <LiveTraffic {...viewProps} /> : null}
          {view === 'apis' ? <ApisView {...viewProps} /> : null}
          {view === 'policy' ? (
            <Suspense fallback={<p role="status" className="hint">Loading the Policy Page…</p>}>
              <Designer {...viewProps} draft={designerDraft} setDraft={setDesignerDraft} />
            </Suspense>
          ) : null}
          {view === 'versions' ? <PolicyView {...viewProps} /> : null}
          {view === 'changes' ? <Candidates {...viewProps} handoff={handoff} /> : null}
          {view === 'temporary-rules' ? <Overrides {...viewProps} /> : null}
          {view === 'blocking' ? <BlockingView {...viewProps} /> : null}
          {view === 'history' ? <History {...viewProps} /> : null}
          {view === 'team' ? <TeamView {...viewProps} /> : null}
          {view === 'security-log' ? <SecurityLogView {...viewProps} /> : null}
          {view === 'access-checker' ? <AccessCheckView {...viewProps} /> : null}
          {view === 'limits' ? <LimitsView {...viewProps} /> : null}
          {view === 'advice' ? <AdviceView {...viewProps} /> : null}
          {view === 'my-account' ? <Account
              admin={admin}
              session={session}
              signedOut={signedOut}
              showGuide={() => {
                memory.set(guideHidden, false)
                open('overview')
              }}
            /> : null}
        </main>
        <RequestDrawer admin={admin} />
      </div>
    </Can.Provider>
    </Navigate.Provider>
    </ViewMemory.Provider>
    </GatewayState.Provider>
  )
}

// usePaused says, rechecked every 5 s, that the page's background reads are
// paused because nobody has used it for a while and no trial or temporary
// rule is active.
function usePaused(critical: boolean): boolean {
  const [paused, setPaused] = useState(false)
  useEffect(() => {
    const check = () => setPaused(!critical && inactive())
    check()
    const timer = setInterval(check, 5_000)
    return () => clearInterval(timer)
  }, [critical])
  return paused
}
