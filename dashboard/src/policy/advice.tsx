// Advice page and Overview alerts: fixed policy warnings, unused permissions and active alerts.

import { severities, type Alert } from '../shared/contract'
import { useContext, useId, useState } from 'react'
import { bad, decodeArray, isRecord, nullableStr, num, ok, str, type Decoder } from '../shared/decode'
import { loggedMs, usePoll, useResource } from '../shared/hooks'
import { Can } from '../shared/context'
import { ViewMemory } from '../shared/memory'
import { searchLog } from '../shared/links'
import { Badge, Field, TableScroll } from '../shared/ui'
import { PageHeader } from '../app/header'
import { Problem, ReplyView } from '../shared/replies'
import { ReadStamp, Time } from '../shared/time'
import type { ViewProps } from '../app/views'
import { parseCandidateChoice, useValidatedCandidates } from './candidates'

interface Finding {
  id: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  object: string
  message: string
}

const severityList: readonly Finding['severity'][] = severities

const decodeFinding: Decoder<Finding> = (raw) => {
  if (!isRecord(raw)) return bad
  const id = str(raw.id), object = str(raw.object), message = str(raw.message)
  const severity = severityList.find((s) => s === raw.severity)
  return id !== undefined && severity && object !== undefined && message !== undefined ? ok({ id, severity, object, message }) : bad
}

const decodeAlerts: Decoder<{ alerts: Finding[] }> = (raw) => {
  if (!isRecord(raw)) return bad
  const alerts = decodeArray(raw.alerts, decodeFinding)
  return alerts.ok ? ok({ alerts: alerts.value }) : bad
}

const severityTone = { critical: 'refused', high: 'refused', medium: 'unknown', low: 'neutral', info: 'neutral' } as const
const severityWord = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Information' }

function FindingRows({ items, label }: { items: Finding[]; label: string }) {
  return (
    <TableScroll label={label}>
      <table>
        <thead>
          <tr>
            <th scope="col">Severity</th>
            <th scope="col">Finding</th>
            <th scope="col">Applies To</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={`${item.id}:${item.object}`}>
              <td className="nowrap">
                <Badge tone={severityTone[item.severity]}>{severityWord[item.severity]}</Badge>
              </td>
              <td>{item.message}</td>
              <td>
                <code>{item.object}</code> <span className="muted">({item.id})</span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableScroll>
  )
}

interface AdviceAnswer {
  rules: string
  candidate: number | null
  warnings: Finding[]
  unused_permits: {
    requests: number
    since: string | null
    window_days: number
    withheld: string | null
    items: Finding[]
    min_minutes: number
    min_requests: number
  }
}

const decodeAdvice: Decoder<AdviceAnswer> = (raw) => {
  if (!isRecord(raw) || !isRecord(raw.unused_permits)) return bad
  const rules = str(raw.rules), warnings = decodeArray(raw.warnings, decodeFinding)
  const candidate = raw.candidate === null ? null : num(raw.candidate)
  const u = raw.unused_permits
  const requests = num(u.requests), since = nullableStr(u.since), window_days = num(u.window_days)
  const withheld = nullableStr(u.withheld), items = decodeArray(u.items, decodeFinding)
  const min_minutes = num(u.min_minutes), min_requests = num(u.min_requests)
  if (
    rules === undefined || !warnings.ok || candidate === undefined ||
    requests === undefined || !since.ok || window_days === undefined || !withheld.ok ||
    !items.ok || min_minutes === undefined || min_requests === undefined
  ) return bad
  return ok({
    rules, candidate, warnings: warnings.value,
    unused_permits: { requests, since: since.value, window_days, withheld: withheld.value, items: items.value, min_minutes, min_requests },
  })
}

export function AdviceView({ admin }: ViewProps) {
  const id = useId()
  const [candidate, setCandidate] = useState<number | null>(null)
  const drafts = useValidatedCandidates(admin)
  const open = drafts.items
  // A draft withdrawn since the list was read is neither offered nor asked about.
  const chosen = open.some((c) => c.id === candidate) ? candidate : null
  const advice = useResource((signal) => admin.get(`/admin/advice${chosen !== null ? `?candidate=${chosen}` : ''}`, decodeAdvice, signal), [chosen])
  return (
    <>
      <PageHeader title="Advice" lede="Settings worth a second look and permissions no request has used. Advice only.">
        <ReadStamp
          okAt={advice.last?.at ?? null}
          failed={advice.failed}
          loading={advice.loading}
          onRefresh={() => {
            advice.refresh()
            drafts.refresh()
          }}
        />
      </PageHeader>
      <div className="section card card-pad log-form">
        <Field id={`${id}-policy`} label="Policy">
          <select id={`${id}-policy`} className="input" value={chosen ?? ''} onChange={(e) => setCandidate(parseCandidateChoice(e.target.value, open))}>
            <option value="">The policy in force</option>
            {open.map((c) => (
              <option key={c.id} value={c.id}>
                Draft change {c.id}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <ReplyView reply={advice.reply}>
        {(body) => (
          <>
            <section className="section card" aria-labelledby="warnings-title">
              <div className="card-head card-head-pad">
                <h2 id="warnings-title">Settings to Review</h2>
                <span className="muted">{body.warnings.length ? `${body.warnings.length} found` : 'None found'}</span>
              </div>
              <div className="card-body">
                {body.warnings.length ? <FindingRows items={body.warnings} label="Settings to Review" /> : <p className="hint card-empty">No setting matches a check.</p>}
              </div>
            </section>
            <section className="section card" aria-labelledby="unused-title">
              <div className="card-head card-head-pad">
                <h2 id="unused-title">Unused Permissions</h2>
                {body.unused_permits.since ? (
                  <span className="muted">
                    Based on {body.unused_permits.requests.toLocaleString()} admitted requests since <Time value={body.unused_permits.since} /> (last {body.unused_permits.window_days} days).
                  </span>
                ) : (
                  <span className="muted">No admitted requests recorded yet.</span>
                )}
              </div>
              <div className="card-body">
                {body.unused_permits.withheld ? (
                  <p className="hint card-empty">
                    {body.unused_permits.withheld} Shown once tracking covers {body.unused_permits.min_minutes} minutes and at least {body.unused_permits.min_requests.toLocaleString()} requests.
                  </p>
                ) : body.unused_permits.items.length ? (
                  <FindingRows items={body.unused_permits.items} label="Unused Permissions" />
                ) : (
                  <p className="hint card-empty">Every permission was used.</p>
                )}
              </div>
            </section>
            <p className="hint section">Checked with rule set {body.rules}{body.candidate ? `, against draft change ${body.candidate}` : ''}.</p>
          </>
        )}
      </ReplyView>
    </>
  )
}

// Alerts shows the gateway's active alerts above the Overview, and nothing
// when there are none. A read that fails is shown as such, never as "no
// alerts". It reads every 5 seconds: each read is recorded in the security
// log, so it is not read every second.
export function Alerts({ admin, open }: { admin: ViewProps['admin']; open: ViewProps['open'] }) {
  const alerts = useResource((signal) => admin.get('/admin/alerts', decodeAlerts, signal), [])
  const memory = useContext(ViewMemory)
  const can = useContext(Can)
  // Refusals open in the Security Log for an administrator who may read it, else in Live Traffic.
  const seeRefusals = () => (can('read_history') ? searchLog(memory, { decision: 'refused' }) : open('live-traffic'))
  usePoll([alerts], loggedMs, false)
  if (alerts.reply && alerts.reply.kind !== 'ok') {
    return (
      <section className="section" aria-label="Alerts">
        <p className="hint">The gateway's alerts could not be read, so none are shown; that does not mean there are none.</p>
        <Problem reply={alerts.reply} />
      </section>
    )
  }
  const items = alerts.reply?.body.alerts ?? []
  // Every alert names its button here or says that it has none.
  const actions: Record<string, { text: string; act: () => void } | null> = {
    A1: { text: 'See Refusals', act: seeRefusals },
    A2: null,
    A3: { text: 'See Limits', act: () => open('limits') },
    A4: null,
    A5: null,
  } satisfies Record<Alert, { text: string; act: () => void } | null>
  if (!items.length) return null
  return (
    <section className="section notice tone-refused" aria-label="Alerts" role="status">
      <p className="notice-title">{items.length === 1 ? '1 alert' : `${items.length} alerts`}</p>
      <ul className="alert-list">
        {items.map((item) => {
          const action = Object.hasOwn(actions, item.id) ? actions[item.id] : null
          return (
            <li key={`${item.id}|${item.object}|${item.message}`}>
              <Badge tone={severityTone[item.severity]}>{severityWord[item.severity]}</Badge> {item.message}{' '}
              {action ? (
                <button type="button" className="link-button" onClick={action.act}>
                  {action.text}
                </button>
              ) : null}
            </li>
          )
        })}
      </ul>
    </section>
  )
}
