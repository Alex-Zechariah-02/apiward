// The page header: title, description, page actions and the global search.

import { idPattern, subjectPattern } from '../shared/contract'
import { MagnifyingGlass } from '@phosphor-icons/react'
import { useContext, useState, type ReactNode } from 'react'
import { Can, Navigate } from '../shared/context'
import { ViewMemory } from '../shared/memory'
import { searchLog, type LogFilter } from '../shared/links'
import { parseFullRef, refAddress, to } from './views'

// subjectForm is the gateway's account ID grammar (policy.IsSubjectID) and
// idForm its endpoint ID grammar (policy.CheckID). Every endpoint ID is also
// an account ID, so a value that fits idForm needs the administrator's choice.
const subjectForm = new RegExp(subjectPattern)
const idForm = new RegExp(idPattern)
const denied = 'Searching by account or endpoint needs the View History permission.'

// PageHeader is the bar at the top of every view: its one short title (h1)
// with a one-line description of what the page is for beneath it, the
// view's actions, and the search.
export function PageHeader(props: { title: string; lede?: ReactNode; search?: boolean; children?: ReactNode }) {
  return (
    <header className="page-head">
      <div className="page-title">
        <h1 id="page-title" tabIndex={-1}>
          {props.title}
        </h1>
        {props.lede ? <p className="page-lede">{props.lede}</p> : null}
      </div>
      {props.children ? <div className="page-actions">{props.children}</div> : null}
      {props.search === false ? null : <GlobalSearch />}
    </header>
  )
}

// GlobalSearch finds what an administrator is given: a request's full Ref,
// an account ID, an endpoint ID, a draft change ("change 12"), a temporary
// rule ("rule 3") or a version ("version 4"). A Ref opens its drawer over the
// current page; an account or endpoint opens the Security Log through the
// page's memory, so it never enters the address or the browser history. An ID
// that can be either asks which field to search. It only opens pages; each
// page reads the gateway.
function GlobalSearch() {
  const [text, setText] = useState('')
  const [hint, setHint] = useState('')
  const [choice, setChoice] = useState('')
  const memory = useContext(ViewMemory)
  const navigate = useContext(Navigate)
  const can = useContext(Can)
  const log = (filter: LogFilter) => {
    if (!can('read_history')) return denied
    searchLog(memory, filter)
    return ''
  }
  const pick = (filter: LogFilter) => {
    setChoice('')
    setHint(log(filter))
  }
  const find = (value: string) => {
    let match: RegExpExecArray | null
    const full = parseFullRef(value)
    if (full) window.location.hash = refAddress(full)
    else if (/^[0-9a-f]{4}-[0-9a-f]{4}$/i.test(value))
      return 'That is a short Ref. Ask for the full reference: the copy button beside a Ref copies all 32 characters.'
    else if ((match = /^(?:draft\s+)?change\s*#?(\d+)$/i.exec(value))) {
      const candidate = Number(match[1])
      if (!Number.isSafeInteger(candidate)) return 'No draft change has a number that large.'
      navigate?.('changes', { candidate })
    }
    else if ((match = /^(?:temporary\s+)?rule\s*#?(\d+)$/i.exec(value))) {
      const rule = Number(match[1])
      if (!Number.isSafeInteger(rule)) return 'No temporary rule has a number that large.'
      window.location.hash = to('temporary-rules', { rule })
    }
    else if ((match = /^version\s*#?(\d+)$/i.exec(value))) {
      const version = Number(match[1])
      if (!Number.isSafeInteger(version)) return 'No version has a number that large.'
      window.location.hash = to('versions', { version })
    }
    else if (idForm.test(value)) {
      if (!can('read_history')) return denied
      setChoice(value)
    }
    else if (subjectForm.test(value)) return log({ subject: value })
    else return 'Search finds a full Ref, an account ID, an endpoint ID, “change 12”, “rule 3” or “version 4”.'
    return ''
  }
  return (
    <form
      className="ref-search"
      role="search"
      aria-label="Search the gateway"
      onSubmit={(event) => {
        event.preventDefault()
        const value = text.trim()
        if (!value) return
        setChoice('')
        setHint(find(value))
      }}
    >
      <MagnifyingGlass size={16} aria-hidden="true" />
      <input
        type="search"
        aria-label="Search"
        aria-describedby={hint || choice ? 'search-hint' : undefined}
        placeholder="Search by Ref, account or endpoint"
        value={text}
        onChange={(event) => {
          setText(event.target.value)
          setHint('')
          setChoice('')
        }}
        // The longest form find() accepts is a 128-character account ID.
        maxLength={128}
        spellCheck={false}
        autoComplete="off"
      />
      {hint ? (
        <p id="search-hint" role="status" className="search-hint">
          {hint}
        </p>
      ) : null}
      {choice ? (
        <div id="search-hint" className="search-hint search-choice">
          <p role="status">“{choice}” can be an account or an endpoint.</p>
          <div role="group" aria-label="Search the Security Log By">
            <button type="button" className="btn btn-small" onClick={() => pick({ subject: choice })}>
              Search as Account
            </button>
            <button type="button" className="btn btn-small" onClick={() => pick({ operation: choice })}>
              Search as Endpoint
            </button>
          </div>
        </div>
      ) : null}
    </form>
  )
}
