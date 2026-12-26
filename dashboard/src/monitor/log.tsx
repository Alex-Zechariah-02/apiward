// The Security Log page: a search over the gateway's recorded request outcomes.

import { useContext, useEffect, useEffectEvent, useId, useState, type FormEvent } from 'react'
import type { Reply } from '../shared/api'
import { decodeLogPage, type LogPage } from './decode'
import { EventRows } from './requests'
import { memoryKey, useRemembered, ViewMemory } from '../shared/memory'
import { logSearch, useFocus } from '../shared/links'
import { Empty, Field } from '../shared/ui'
import { instant, wall, zoneLabel } from '../shared/time'
import { useZone } from '../shared/zone'
import { PageHeader } from '../app/header'
import { Problem } from '../shared/replies'
import type { ViewProps } from '../app/views'

const blankLogForm = { ref: '', subject: '', operation: '', decision: '', from: '', to: '' }
const securityLogKey = memoryKey<{ form: typeof blankLogForm; query: string }>('security-log')

// logQuery turns the form into the search's query string; times entered in
// the chosen zone are sent as instants.
function logQuery(form: typeof blankLogForm, zone: string): URLSearchParams {
  const query = new URLSearchParams()
  for (const name of ['ref', 'subject', 'operation', 'decision'] as const) {
    if (form[name].trim()) query.set(name, form[name].trim())
  }
  for (const name of ['from', 'to'] as const) {
    if (form[name]) query.set(name, instant(form[name], zone))
  }
  return query
}

// restored is a remembered search's form. Its times are the instants that were
// searched, in the zone chosen now, so the form and its results still agree
// after the zone changes.
function restored(saved: { form: typeof blankLogForm; query: string }, zone: string): typeof blankLogForm {
  const query = new URLSearchParams(saved.query)
  return { ...saved.form, from: wall(query.get('from') ?? '', zone), to: wall(query.get('to') ?? '', zone) }
}

// LogRead is a read to run: a new search, or with more its next page.
type LogRead = { params: URLSearchParams; more: boolean }

// SecurityLogView keeps its last search in the page's memory while the
// administrator moves between views; another page hands it a search the
// same way, so an account never enters the address.
export function SecurityLogView({ admin }: ViewProps) {
  const id = useId()
  const zone = useZone()
  const memory = useContext(ViewMemory)
  const [saved, remember] = useRemembered(securityLogKey, { form: blankLogForm, query: '' })
  const [form, setForm] = useState(() => restored(saved, zone))
  const [query, setQuery] = useState<URLSearchParams | null>(null)
  const [pages, setPages] = useState<LogPage[]>([])
  const [reply, setReply] = useState<Reply<LogPage> | null>(null)
  const asked = useFocus('search')
  const [request, setRequest] = useState<LogRead | null>(null)
  // answered is the read whose answer arrived; until then the request is loading.
  const [answered, setAnswered] = useState<LogRead | null>(null)
  const loading = request !== null && answered !== request

  // The effect owns the read of request: a newer read or leaving the page
  // aborts it, so an earlier search's answer never lands after a later one's.
  // No page size is sent, so each read is the gateway's default page (50
  // rows) and stays short; pages add up only as far as Show Older is
  // pressed, until the next search.
  useEffect(() => {
    if (!request) return
    const controller = new AbortController()
    void admin.get(`/admin/security-log?${request.params}`, decodeLogPage, controller.signal).then((answer) => {
      if (controller.signal.aborted || answer.kind === 'aborted') return
      setAnswered(request)
      setReply(answer)
      if (answer.kind === 'ok') setPages((earlier) => (request.more ? [...earlier, answer.body] : [answer.body]))
    })
    return () => controller.abort()
  }, [request, admin])

  // begin runs a new search. It empties the list first: after a search that
  // fails, no earlier search's rows or count stay on screen as if they
  // answered it.
  function begin(params: URLSearchParams) {
    setQuery(params)
    setPages([])
    setRequest({ params, more: false })
  }
  function start(next: typeof blankLogForm) {
    const params = logQuery(next, zone)
    setForm(next)
    remember({ form: next, query: params.toString() })
    begin(params)
  }
  function search(event: FormEvent) {
    event.preventDefault()
    start(form)
  }
  // A handed-over search runs at once; otherwise, on returning to the page,
  // the last search runs again. Both start during render, when the page
  // opens or another page hands a search over; taken is the handed-over
  // search, which the effect below saves and removes from the page memory.
  const [seen, setSeen] = useState<{ asked: typeof asked } | null>(null)
  const [taken, setTaken] = useState<{ form: typeof blankLogForm; query: string } | null>(null)
  if (seen === null || seen.asked !== asked) {
    setSeen({ asked })
    const handed = memory?.get(logSearch)
    if (handed) {
      const next = { ...blankLogForm, ...handed }
      const params = logQuery(next, zone)
      setForm(next)
      setTaken({ form: next, query: params.toString() })
      begin(params)
    } else if (seen === null && saved.query) {
      begin(new URLSearchParams(saved.query))
    }
  }
  const keep = useEffectEvent((search: { form: typeof blankLogForm; query: string }) => {
    memory?.delete(logSearch)
    remember(search)
  })
  useEffect(() => {
    if (taken) keep(taken)
  }, [taken])
  const items = pages.flatMap((page) => page.items)
  const last = pages.at(-1)
  // Each page names only the files it read, the gaps between them and the damaged lines in them.
  const searched = [...new Set(pages.flatMap((page) => page.files_searched))]
  const missing = [...new Set(pages.flatMap((page) => page.files_missing))]
  const damaged = pages.reduce((sum, page) => sum + page.unreadable_lines, 0)
  // edited says the form asks for something else than the search on screen: an
  // export or an older page would then follow filters nobody sees.
  const edited = query !== null && logQuery(form, zone).toString() !== query.toString()
  // An export uses the search's filters; the gateway caps it (10,000 rows), as the hint beside the buttons says.
  const exportQuery = (format: string) => `/admin/security-log?${new URLSearchParams([...(query ?? new URLSearchParams()), ['format', format]])}`
  const set = (name: keyof typeof blankLogForm) => (e: { target: { value: string } }) => setForm({ ...form, [name]: e.target.value })

  return (
    <>
      <PageHeader title="Security Log" lede="Search every request the gateway recorded, in the current and earlier log files, and export the results." />
      <form className="section card card-pad log-form" onSubmit={search} role="search" aria-label="Search the Security Log">
        <Field id={`${id}-ref`} label="Reference (Ref)">
          <input id={`${id}-ref`} className="input mono" value={form.ref} onChange={set('ref')} spellCheck={false} autoComplete="off" />
        </Field>
        <Field id={`${id}-subject`} label="Account">
          <input id={`${id}-subject`} className="input mono" value={form.subject} onChange={set('subject')} spellCheck={false} autoComplete="off" />
        </Field>
        <Field id={`${id}-op`} label="Endpoint">
          <input id={`${id}-op`} className="input mono" value={form.operation} onChange={set('operation')} spellCheck={false} autoComplete="off" />
        </Field>
        <Field id={`${id}-decision`} label="Decision">
          <select id={`${id}-decision`} className="input" value={form.decision} onChange={set('decision')}>
            <option value="">Any</option>
            <option value="allowed">Allowed</option>
            <option value="refused">Refused</option>
            <option value="failed">Gateway Error</option>
            <option value="upstream_failed">Outcome Unknown</option>
            <option value="unknown">Unknown (Unclean Stop)</option>
          </select>
        </Field>
        <Field id={`${id}-from`} label="From" hint={`Times are in ${zoneLabel(zone)}, the zone set on My Account.`}>
          <input id={`${id}-from`} type="datetime-local" className="input" aria-describedby={`${id}-from-hint`} value={form.from} onChange={set('from')} />
        </Field>
        <Field id={`${id}-to`} label="Until">
          <input id={`${id}-to`} type="datetime-local" className="input" aria-describedby={`${id}-from-hint`} value={form.to} onChange={set('to')} />
        </Field>
        <div className="log-form-actions">
          <button type="submit" className="btn btn-primary" disabled={loading}>
            {loading && !pages.length ? 'Searching…' : 'Search'}
          </button>
          {query ? (
            <>
              <Export label="Export CSV" href={edited ? null : exportQuery('csv')} />
              <Export label="Export JSON" href={edited ? null : exportQuery('json')} />
            </>
          ) : null}
        </div>
        {edited ? (
          <p role="status" className="hint log-form-hint">
            The filters changed since the last search, and the results still answer that search. Choose Search to apply them; exports then follow them too.
          </p>
        ) : null}
        <p className="hint log-form-hint">Exports hold up to 10,000 requests with the same filters. Searches and exports are recorded in the security log.</p>
      </form>
      {reply && reply.kind !== 'ok' ? <Problem reply={reply} /> : null}
      {last ? (
        <section className="section card" aria-labelledby="log-title">
          <div className="card-head card-head-pad">
            <h2 id="log-title">{items.length === 1 ? '1 request' : `${items.length} requests`}</h2>
            <span className="muted">Newest first. Choose a Ref to see its checks.</span>
          </div>
          <div className="card-body">
            {items.length ? <EventRows events={items} label="Security Log Results" /> : <Empty title="No request matches." />}
          </div>
          <div className="card-pad-x log-coverage">
            <p className="hint">
              Searched {searched.join(', ') || 'no files'}.
              {missing.length ? ` Not searched, moved away from the gateway: ${missing.join(', ')}.` : ''}
              {damaged ? ` ${damaged} damaged ${damaged === 1 ? 'line' : 'lines'} could not be read.` : ''}
              {last.complete ? ' This is everything the gateway still holds.' : last.next ? ' Older records remain.' : ' The search is not complete: part of the log could not be searched.'}
            </p>
            {last.next ? (
              <button
                type="button"
                className="btn btn-small"
                disabled={loading || edited}
                onClick={() => {
                  if (last.next) setRequest({ params: new URLSearchParams([...(query ?? new URLSearchParams()), ['after', last.next]]), more: true })
                }}
              >
                {loading ? 'Searching…' : 'Show Older'}
              </button>
            ) : null}
          </div>
        </section>
      ) : null}
    </>
  )
}

// Export is one export link, a disabled button while href is null.
function Export({ label, href }: { label: string; href: string | null }) {
  return href === null ? (
    <button type="button" className="btn" disabled>
      {label}
    </button>
  ) : (
    <a className="btn" href={href} download>
      {label}
    </a>
  )
}
