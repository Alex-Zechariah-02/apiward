// The History page: recorded administrative transitions, filtered and paged by the gateway.

import { Fragment, useId, useState } from 'react'
import { historyPageSize } from '../shared/api'
import { maxIDChars } from '../shared/contract'
import { explain } from '../shared/messages'
import { bad, decodeHistoryEntry, decodeList, isRecord, ok, str } from '../shared/decode'
import { usePaged, useResource } from '../shared/hooks'
import { memoryKey, useRemembered } from '../shared/memory'
import { actorName, Problem, ShowMore } from '../shared/replies'
import { Badge, Empty, TableScroll } from '../shared/ui'
import { PageHeader } from '../app/header'
import { ReadStamp, Time } from '../shared/time'
import type { ViewProps } from '../app/views'
import { Entry } from './entry'
import { kindLabel, kinds, TargetLink, targetWords, type Area } from './transitions'


const areas: readonly { id: Area | 'all'; label: string }[] = [
  { id: 'all', label: 'All Areas' },
  { id: 'policy', label: 'Policy Lifecycle' },
  { id: 'overrides', label: 'Temporary Rules' },
  { id: 'accounts', label: 'Blocked Accounts and Addresses' },
  { id: 'keys', label: 'Signing Keys' },
  { id: 'administrators', label: 'Administrators' },
  { id: 'operator', label: 'Operator' },
]

type OutcomeFilter = 'all' | 'committed' | 'rejected'
const outcomes: readonly { id: OutcomeFilter; label: string }[] = [
  { id: 'all', label: 'All Outcomes' },
  { id: 'committed', label: 'Applied' },
  { id: 'rejected', label: 'Refused' },
]

// The most pages "Load all" reads at once: 2000 entries at 100 a page, so
// one click cannot read an unbounded history into the browser. A page of 100
// keeps each read, and each wait for it, small.
const allPages = 20

// historyPath asks the gateway for one page of the history in the chosen
// order, with the filters applied by the gateway, so a count of matches
// covers the whole history rather than the entries read so far.
function historyPath(filters: HistoryFilters): string {
  const query = new URLSearchParams({ limit: String(historyPageSize), order: filters.newestFirst ? 'desc' : 'asc' })
  if (filters.area !== 'all') {
    query.set(
      'kind',
      Object.entries(kinds)
        .filter(([, k]) => k.area === filters.area)
        .map(([kind]) => kind)
        .join(','),
    )
  }
  if (filters.outcome !== 'all') query.set('outcome', filters.outcome)
  if (filters.actor !== null) query.set('actor', filters.actor)
  return `/admin/history?${query}`
}

interface HistoryFilters {
  area: Area | 'all'
  outcome: OutcomeFilter
  actor: string | null
  newestFirst: boolean
}

const historyFiltersKey = memoryKey<HistoryFilters>('history')
const decodeActorName = (raw: unknown) => {
  if (!isRecord(raw)) return bad
  const name = str(raw.name)
  return name !== undefined ? ok({ name }) : bad
}

// History lists every recorded administrative transition as the controller
// stored it: who asked for what, against which revision, and the outcome.
// Request bodies, passwords and tokens are never recorded. It lists the
// newest first unless asked otherwise, and the gateway applies the filters.
export function History({ admin }: ViewProps) {
  const id = useId()
  const [filters, setFilters] = useRemembered(historyFiltersKey, { area: 'all', outcome: 'all', actor: null, newestFirst: true })
  const path = historyPath(filters)
  const history = usePaged(admin, path, decodeHistoryEntry, [path])
  // answered: the history was read once, so the filters exist to be used, also while another page is read or fails.
  const [answered, setAnswered] = useState(false)
  if (!answered && history.reply?.kind === 'ok') setAnswered(true)
  const team = useResource((signal) => admin.get('/admin/administrators', decodeList(decodeActorName), signal), [])
  const [selected, setSelected] = useState<string | null>(null)
  const { area, outcome, actor, newestFirst } = filters
  const choose = (change: Partial<HistoryFilters>) => setFilters({ ...filters, ...change })

  // The administrators, anyone else seen in the entries read (the operator
  // and the gateway itself) and the current choice. The gateway refuses a
  // longer name as a filter; an operator's system account can have one.
  const seen = history.items.map((h) => h.actor).filter((name) => [...name].length <= maxIDChars)
  const actors = [...new Set([...(team.last?.body.items.map((a) => a.name) ?? []), ...seen, ...(actor === null ? [] : [actor])])].sort()
  const shown = history.items
  const filtered = area !== 'all' || outcome !== 'all' || actor !== null

  return (
    <>
      <PageHeader
        title="History"
        lede="Every administrative action, who made it and whether the gateway applied it."
      >
        <ReadStamp okAt={history.last?.at ?? null} failed={history.failed} loading={history.loading} onRefresh={history.refresh} />
      </PageHeader>
      <section className="section">
        {history.reply && history.reply.kind !== 'ok' ? <Problem reply={history.reply} /> : null}
        {history.current && history.items.length === 0 && !filtered ? <Empty title="No transition has been recorded yet." /> : null}
        {/* The filters stay while another filter's or order's first page is
            read or refused, so the control just used keeps the focus and can
            be changed back; only a history known to be empty has none. */}
        {answered && !(history.current && history.items.length === 0 && !filtered) ? (
          <>
            <div className="filters" role="group" aria-label="Filter the history">
              <div className="field">
                <label htmlFor={`${id}-area`}>Area</label>
                <select id={`${id}-area`} className="input" value={area} onChange={(e) => {
                  const found = areas.find((a) => a.id === e.target.value)
                  if (found) choose({ area: found.id })
                }}>
                  {areas.map((a) => <option key={a.id} value={a.id}>{a.label}</option>)}
                </select>
              </div>
              <div className="field">
                <label htmlFor={`${id}-outcome`}>Outcome</label>
                <select id={`${id}-outcome`} className="input" value={outcome} onChange={(e) => {
                  const found = outcomes.find((o) => o.id === e.target.value)
                  if (found) choose({ outcome: found.id })
                }}>
                  {outcomes.map((o) => <option key={o.id} value={o.id}>{o.label}</option>)}
                </select>
              </div>
              <div className="field">
                <label htmlFor={`${id}-actor`}>By</label>
                <select id={`${id}-actor`} className="input" value={actor ?? ''} onChange={(e) => choose({ actor: e.target.value || null })}>
                  <option value="">Anyone</option>
                  {actors.map((a) => <option key={a} value={a}>{a}</option>)}
                </select>
              </div>
              <label className="check">
                <input type="checkbox" checked={newestFirst} onChange={(e) => choose({ newestFirst: e.target.checked })} />
                <span>Newest First</span>
              </label>
            </div>
            <p className="hint list-count" role="status">
              {!history.current
                ? 'Reading the history…'
                : `Showing ${shown.length} ${filtered ? 'matching ' : ''}${shown.length === 1 ? 'entry' : 'entries'}${
                    history.next
                      ? `, ${newestFirst ? 'newest' : 'oldest'} first. More ${filtered ? 'matches' : 'entries'} exist.`
                      : filtered
                        ? ': every match in the history.'
                        : ', the whole history.'
                  }`}
            </p>
          </>
        ) : null}
        {history.current && shown.length === 0 && filtered ? <Empty title="No recorded transition matches these filters." /> : null}
        {shown.length > 0 ? (
          <TableScroll label="Administrative History">
            <table>
              <thead>
                <tr>
                  <th scope="col">#</th>
                  <th scope="col">What</th>
                  <th scope="col">By</th>
                  <th scope="col">Target</th>
                  <th scope="col">Outcome</th>
                  <th scope="col">Version</th>
                  <th scope="col">Recorded</th>
                  <th scope="col">
                    <span className="visually-hidden">Details</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {shown.map((h) => (
                  <Fragment key={h.seq}>
                    <tr aria-current={selected === h.transition_id ? 'true' : undefined}>
                      <td className="num">{h.seq}</td>
                      <td>
                        <span className="cell-main">{kindLabel(h.kind)}</span>
                        <code className="cell-sub">{h.kind}</code>
                      </td>
                      <td>{actorName(h.actor)}</td>
                      <td>
                        <span className="cell-main">
                          <TargetLink target={h.target} />
                        </span>
                        {targetWords(h.target) !== h.target ? <code className="cell-sub">{h.target}</code> : null}
                      </td>
                      <td>
                        {h.outcome === 'committed' ? <Badge tone="ok">Applied</Badge> : <Badge tone="refused">{h.outcome === 'rejected' ? 'Refused' : h.outcome}</Badge>}
                        {h.reason ? (
                          <>
                            {' '}
                            <code title={explain(h.reason) || undefined}>{h.reason}</code>
                          </>
                        ) : null}
                      </td>
                      <td className="num">{h.revision ?? ''}</td>
                      <td>
                        <Time value={h.recorded_at} />
                      </td>
                      <td className="row-actions">
                        <button
                          type="button"
                          className="btn btn-small"
                          onClick={() => setSelected(selected === h.transition_id ? null : h.transition_id)}
                          aria-expanded={selected === h.transition_id}
                        >
                          Details<span className="visually-hidden"> of entry {h.seq}</span>
                        </button>
                      </td>
                    </tr>
                    {/* The record opens under its own row, not below the
                        whole list. */}
                    {selected === h.transition_id ? (
                      <tr className="row-detail">
                        <td colSpan={8}>
                          <Entry admin={admin} id={h.transition_id} />
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </TableScroll>
        ) : null}
        <div className="actions">
          <ShowMore list={history} />
          {history.next ? (
            <button type="button" className="btn" onClick={() => history.rest(allPages)} disabled={history.paging}>
              Load All
            </button>
          ) : null}
        </div>
      </section>
    </>
  )
}
