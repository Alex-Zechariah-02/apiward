import { AccountLink, XRef } from '../shared/links'
import { RequestLine, TableScroll, type Tone } from '../shared/ui'
import { Time, Zone } from '../shared/time'
import { checkResultState, decisionWords, requestChecks, stages, stepWords, type StepState } from '../shared/checks'
import { Explain } from '../shared/explain'
import { refAddress } from '../app/views'
import type { RequestEvent } from '../shared/wire'

// Request events as the gateway records them: their rows, details and decision path.

// outcomeOf is a request's short outcome with its HTTP status, such as "Refused · 401".
export function outcomeOf(event: Pick<RequestEvent, 'decision' | 'status'>): string {
  return event.status > 0 ? `${decisionWords[event.decision]} · ${event.status}` : decisionWords[event.decision]
}

export const decisionTone: Record<RequestEvent['decision'], Tone> = {
  allowed: 'ok',
  refused: 'refused',
  failed: 'unknown',
  upstream_failed: 'unknown',
  unknown: 'unknown',
}

// beforeRouting says the gateway decided a request before matching it to an
// operation: it was refused on its form, or no policy could be captured.
function beforeRouting(event: Pick<RequestEvent, 'stage' | 'decision' | 'operation'>): boolean {
  return event.decision !== 'allowed' && event.operation === null && event.stage !== 'route'
}

// checkStates reads each check's recorded result from event.checks; records
// written without check results show unrecorded for every check and never
// infer results from the decision.
function checkStates(event: Pick<RequestEvent, 'checks' | 'decision'>): StepState[] {
  const { checks } = event
  if (checks === null) return requestChecks.map(() => 'unrecorded')
  return requestChecks.map((check) => {
    if (check.id !== 'forward') return checkResultState[checks[check.id]]
    if (checks.record !== 'PASS') return 'unreached'
    if (event.decision === 'allowed') return 'passed'
    return event.decision === 'refused' ? 'refused' : 'unknown'
  })
}

// stoppingModule returns the ID of an extension module that refused or failed
// the request, if any.
function stoppingModule(modules?: RequestEvent['modules']): string | undefined {
  if (!modules) return undefined
  return Object.entries(modules).find(([, result]) => result === 'REJECT' || result === 'FAIL')?.[0]
}

// DecisionPath shows the checks a request cleared, the one that decided it
// and those it never reached.
function DecisionPath({ event }: { event: Pick<RequestEvent, 'checks' | 'stage' | 'decision' | 'operation' | 'code' | 'modules'> }) {
  const states = checkStates(event)
  const allowed = event.decision === 'allowed'
  const early = beforeRouting(event)
  const mod = stoppingModule(event.modules)
  const answeredLocally = allowed && states.some((s) => s === 'unreached')
  const name = stages.find((s) => s.id === event.stage)?.name ?? event.stage
  const cleared = states.filter((s) => s === 'passed').length
  const summary = event.checks === null
    ? 'Checks not recorded'
    : mod
      ? `Stopped by module ${mod}`
      : answeredLocally
        ? (event.code === 'cors_preflight' ? 'Preflight answered at Route' : `Answered at ${name}`)
        : allowed
          ? (states.some((s) => s === 'inapplicable') ? 'Cleared applicable checks' : 'Cleared every check')
          : early
            ? `Decided before routing, at ${name}`
            : `Cleared ${cleared} checks, decided at ${name}`
  const label = event.checks === null
    ? 'Not Recorded'
    : mod
      ? `Module ${mod}`
      : answeredLocally
        ? (event.code === 'cors_preflight' ? 'Preflight Answered' : `Answered at ${name}`)
        : allowed
          ? 'All Passed'
          : early
            ? 'Before Routing'
            : name
  const labelClass = event.checks === null ? 'dp-label' : `dp-label dp-label-${event.decision}`
  return (
    <span className="decision-path">
      <span className="dp-steps" role="img" aria-label={summary}>
        {requestChecks.map((s, n) => (
          <span key={s.id} className={`dp-step dp-${states[n] === 'skipped' ? 'unreached' : states[n]}`} title={`${s.name}: ${stepWords[states[n]]}`} />
        ))}
      </span>
      <span className={labelClass}>{label}</span>
    </span>
  )
}

// EventRows lists requests, newest first; each Ref, first so it is always in
// view, opens the request's drawer over the page.
export function EventRows({ events, label }: { events: RequestEvent[]; label: string }) {
  return (
    <TableScroll label={label}>
      <table className="events">
        <thead>
          <tr>
            <th scope="col">Ref</th>
            <th scope="col">
              Time (<Zone />)
            </th>
            <th scope="col">Request</th>
            <th scope="col">Account</th>
            <th scope="col">Result</th>
            <th scope="col">Checks</th>
          </tr>
        </thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.request_id}>
              <td className="nowrap">
                <a className="xref" href={refAddress(e.request_id)}>
                  <span className="visually-hidden">Open request </span>
                  {/* 8 characters tell rows apart at a glance; the link and the drawer carry the full Ref. */}
                  <code>{e.request_id.slice(0, 8)}</code>
                </a>
              </td>
              <td className="num nowrap muted">
                <Time value={e.time} compact />
              </td>
              <td className="nowrap">
                {e.operation ? (
                  <XRef view="policy" focus={{ select: `operation:${e.operation}` }}>
                    <RequestLine event={e} />
                  </XRef>
                ) : (
                  <RequestLine event={e} />
                )}
              </td>
              <td className="nowrap">
                {e.subject ? (
                  <AccountLink account={e.subject}>
                    <code className="soft">{e.subject}</code>
                  </AccountLink>
                ) : (
                  <code className="soft">{e.client_address}</code>
                )}
              </td>
              <td className="result nowrap">
                <span className={`outcome outcome-${e.decision}`}>{outcomeOf(e)}</span>
              </td>
              <td>
                <DecisionPath event={e} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableScroll>
  )
}

// CheckList shows each of the gateway's checks for one request, in order,
// with what happened at it.
export function CheckList({ event }: { event: RequestEvent }) {
  const mod = stoppingModule(event.modules)
  return (
    <>
      <ol className="path-steps" aria-label="The gateway's checks, in order">
        {checkStates(event).map((state, n) => (
          <li key={requestChecks[n].id} className={`path-step dp-${state === 'skipped' ? 'unreached' : state}`}>
            <span className="path-bar" aria-hidden="true" />
            <span className="path-name">
              <Explain term={requestChecks[n].name} plain={requestChecks[n].plain} technical={requestChecks[n].technical} />
            </span>
            <span className="path-word">{stepWords[state]}</span>
          </li>
        ))}
      </ol>
      {event.checks === null ? <p className="hint">This record was written before check results were recorded.</p> : null}
      {event.checks !== null && beforeRouting(event) ? <p className="hint">Decided before endpoint matching; earlier checks did not run.</p> : null}
      {mod ? <p className="hint">Stopped by extension module <code>{mod}</code>.</p> : null}
    </>
  )
}
