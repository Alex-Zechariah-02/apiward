// The Live Traffic page: the request stream and a summary of a chosen window.

import { useEffect, useMemo, useRef, useState } from 'react'
import { decodePage } from '../shared/decode'
import { useResource } from '../shared/hooks'
import { useLive, useLivePoll } from '../shared/live'
import { useGatewayState } from '../shared/context'
import { PageHeader } from '../app/header'
import { Problem } from '../shared/replies'
import type { ViewProps } from '../app/views'
import { decodeDropped, decodeStreamData } from './decode'
import { EventRows } from './requests'
import { liveTrafficWindow, TrafficCards, type TrafficWindow } from './summary'
import type { RequestEvent } from '../shared/wire'
import { decodeRequestEvent, decodeTraffic } from '../shared/wire'
import { refusedDecision } from '../shared/checks'

// LiveTraffic streams request events as they happen and summarises a
// chosen window. Pause keeps the list still for inspection; events that
// arrive meanwhile are counted, not lost from the gateway's record.
// The page keeps more requests than it draws, so a filter can still find
// writes made minutes ago between the boards' frequent reads.
const keptEvents = 1000
// Drawing 200 rows keeps each update of a busy stream quick; filters search all kept requests.
const shownEvents = 200
const reads = new Set(['GET', 'HEAD', 'OPTIONS'])

export function LiveTraffic({ admin }: ViewProps) {
  const state = useGatewayState()
  // Opens on the last minute, the gateway's default window and the closest to live.
  const [span, setSpan] = useState<TrafficWindow>(liveTrafficWindow)
  const traffic = useLive(admin, () => `/admin/traffic?window=${span}`, decodeTraffic, [span])
  useLivePoll([traffic], state.critical)
  const [events, setEvents] = useState<RequestEvent[]>([])
  const [paused, setPaused] = useState(false)
  const [held, setHeld] = useState(0)
  const [dropped, setDropped] = useState(0)
  const [badFrames, setBadFrames] = useState(0)
  const [reconnected, setReconnected] = useState(false)
  const [stream, setStream] = useState<'connecting' | 'live' | 'closed'>('connecting')
  const [only, setOnly] = useState<'all' | 'changes' | 'refused'>('all')
  // The stream's listener reads pause through this ref; the Pause button sets
  // both together, so no request lands between them.
  const pausedRef = useRef(paused)
  // Requests that arrive while paused wait here, newest first, and join the
  // list on Resume.
  const waiting = useRef<RequestEvent[]>([])

  // The list starts with the latest recorded requests; the stream adds newer
  // ones on top. A request in both appears once. 50 fill the first screen in one short read.
  // They are read again when the stream first opens: a request decided between
  // the first read and the subscription is in neither otherwise.
  const recent = useResource((signal) => admin.get('/admin/events?limit=50', decodePage(decodeRequestEvent), signal), [])
  const reread = recent.refresh

  useEffect(() => {
    const source = new EventSource('/admin/events/stream')
    let opened = false
    source.onopen = () => {
      if (opened) setReconnected(true)
      else reread()
      opened = true
      setStream('live')
    }
    source.onerror = () => setStream(source.readyState === EventSource.CLOSED ? 'closed' : 'connecting')
    source.addEventListener('request', (message) => {
      if (!(message instanceof MessageEvent)) return
      const decoded = decodeStreamData(message.data, decodeRequestEvent)
      if (!decoded.ok) {
        setBadFrames((n) => n + 1)
        return
      }
      const event = decoded.value
      if (pausedRef.current) {
        waiting.current = [event, ...waiting.current].slice(0, keptEvents)
        setHeld((n) => n + 1)
      } else setEvents((list) => [event, ...list].slice(0, keptEvents))
    })
    source.addEventListener('dropped', (message) => {
      if (!(message instanceof MessageEvent)) return
      const decoded = decodeStreamData(message.data, decodeDropped)
      if (!decoded.ok) {
        setBadFrames((n) => n + 1)
        return
      }
      setDropped((n) => n + decoded.value.count)
    })
    return () => source.close()
  }, [reread])

  const recentItems = recent.reply?.kind === 'ok' ? recent.reply.body.items : undefined
  const all = useMemo(() => {
    const live = new Set(events.map((e) => e.request_id))
    return [...events, ...(recentItems ?? []).filter((e) => !live.has(e.request_id))]
  }, [events, recentItems])
  const matching = useMemo(
    () => (only === 'refused' ? all.filter((e) => e.decision === refusedDecision) : only === 'changes' ? all.filter((e) => !reads.has(e.method)) : all),
    [all, only],
  )
  const shown = matching.slice(0, shownEvents)
  return (
    <>
      <PageHeader title="Live Traffic" lede="Every request the gateway decides, in real time, with the check that decided it." />
      {traffic.reply && traffic.reply.kind !== 'ok' ? <Problem reply={traffic.reply} /> : null}
      {recent.reply && recent.reply.kind !== 'ok' ? <Problem reply={recent.reply} /> : null}
      <TrafficCards
        resource={traffic}
        span={span}
        onSpan={setSpan}
        stickySide
        main={
          <section className="card" aria-labelledby="stream-title">
            <div className="card-head card-head-pad">
              <h2 id="stream-title">
                Request Stream{' '}
                <span className={`live-state live-${stream}`} role="status">
                  {stream === 'live' ? (paused ? 'Paused' : 'Live') : stream === 'closed' ? 'Stream Closed' : 'Connecting…'}
                </span>
              </h2>
              <div className="card-tools">
                <div className="segmented" role="group" aria-label="Show">
                  <button type="button" aria-pressed={only === 'all'} onClick={() => setOnly('all')}>
                    All
                  </button>
                  <button type="button" aria-pressed={only === 'changes'} onClick={() => setOnly('changes')} title="Write requests only; reads are hidden">
                    Changes Only
                  </button>
                  <button type="button" aria-pressed={only === 'refused'} onClick={() => setOnly('refused')}>
                    Refused Only
                  </button>
                </div>
                <button
                  type="button"
                  className="btn btn-small"
                  aria-pressed={paused}
                  onClick={() => {
                    if (paused) {
                      const arrived = waiting.current
                      waiting.current = []
                      setEvents((list) => [...arrived, ...list].slice(0, keptEvents))
                    }
                    pausedRef.current = !paused
                    setPaused(!paused)
                    setHeld(0)
                  }}
                >
                  {paused ? `Resume${held ? ` (${held} new)` : ''}` : 'Pause'}
                </button>
              </div>
            </div>
            {reconnected ? (
              <p className="notice tone-pending card-notice">Stream reconnected. Events may have been missed; the Security Log has every request.</p>
            ) : null}
            {dropped > 0 ? (
              <p className="notice tone-pending card-notice">This view fell behind and skipped {dropped} events. The security log has every request.</p>
            ) : null}
            {badFrames > 0 ? (
              <p className="notice tone-pending card-notice">
                This view ignored {badFrames} unreadable stream {badFrames === 1 ? 'event' : 'events'}. The security log has every request.
              </p>
            ) : null}
            <div className="card-body">
              {shown.length ? (
                <>
                  <EventRows events={shown} label="Request Stream" />
                  {matching.length > shown.length ? (
                    <p className="hint card-empty">
                      Showing the newest {shown.length} of {matching.length.toLocaleString()}. The search box finds any request by its Ref.
                    </p>
                  ) : null}
                </>
              ) : (
                <p className="hint card-empty">
                  {stream === 'closed'
                    ? 'Stream closed. Reload the page to reconnect.'
                    : all.length
                      ? 'No matching requests yet.'
                      : 'Waiting for requests.'}
                </p>
              )}
            </div>
          </section>
        }
      />
    </>
  )
}
