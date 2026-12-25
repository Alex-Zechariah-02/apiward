// Whether the document in the Changes page's editor is saved already, and the notice that says so.

import { useContext, useMemo } from 'react'
import type { Admin } from '../shared/http'
import { Outcomes, type Settled } from '../shared/register'
import { committedPolicy, useStanding } from '../policy/candidates'

// useSaved is the result that stored this document on this base as a draft change that still stands, from either
// editor: a new save would only store a duplicate.
export function useSaved(admin: Admin, text: string, base: string | undefined): Settled | undefined {
  const outcomes = useContext(Outcomes)
  const stored = useMemo(() => committedPolicy(outcomes, text, base).at(0), [outcomes, text, base])
  // The register drops a change that this finds gone, and stored with it.
  useStanding(admin, stored?.candidate)
  return stored
}

// SavedNotice names the draft change that holds the document. candidate is missing when a lost answer's later result
// named none; review is missing while the save's own answer offers it.
export function SavedNotice({ candidate, review }: { candidate?: number; review?: (id: number) => void }) {
  return (
    <div className="hint">
      <p role="status">
        This document is already saved as {candidate === undefined ? 'a draft change' : `draft change ${candidate}`}. Edit it to save another draft change.
      </p>
      {candidate !== undefined && review ? (
        <div className="actions">
          <button type="button" className="btn" onClick={() => review(candidate)}>
            Review Change {candidate}
          </button>
        </div>
      ) : null}
    </div>
  )
}
