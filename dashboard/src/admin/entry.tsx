// One opened history record, shown field by field.

import { useEffect, useRef } from 'react'
import type { HistoryEntry } from '../shared/api'
import { explain } from '../shared/messages'
import { decodeHistoryEntry } from '../shared/decode'
import { useResource } from '../shared/hooks'
import { ReplyView } from '../shared/replies'
import { CodeBlock } from '../shared/ui'
import { Time } from '../shared/time'
import type { ViewProps } from '../app/views'
import { kindLabel } from './transitions'

export function historyEntryPath(id: string): string {
  return `/admin/history/${encodeURIComponent(id)}`
}

const entryFields: readonly { key: keyof HistoryEntry; label: string; time?: true }[] = [
  { key: 'seq', label: 'Sequence' },
  { key: 'transition_id', label: 'Transition' },
  { key: 'kind', label: 'Kind' },
  { key: 'actor', label: 'By' },
  { key: 'target', label: 'Target' },
  { key: 'expected_revision', label: 'Based on version' },
  { key: 'outcome', label: 'Outcome' },
  { key: 'reason', label: 'Reason' },
  { key: 'revision', label: 'Resulting Version' },
  { key: 'candidate', label: 'Draft Change' },
  { key: 'recorded_at', label: 'Recorded', time: true },
  { key: 'published_at', label: 'Published', time: true },
  { key: 'published_by', label: 'Published by' },
  { key: 'audited_at', label: 'Recorded in the security log', time: true },
]

export function Entry({ admin, id }: { admin: ViewProps['admin']; id: string }) {
  const heading = useRef<HTMLHeadingElement>(null)
  const entry = useResource((signal) => admin.get(historyEntryPath(id), decodeHistoryEntry, signal), [id])
  useEffect(() => {
    heading.current?.focus()
  }, [])
  return (
    <section className="entry-detail" aria-labelledby="entry-title">
      <h2 id="entry-title" ref={heading} tabIndex={-1}>
        Transition <code>{id}</code>
      </h2>
      <ReplyView reply={entry.reply}>
        {(h) => (
          <>
            <p className="entry-what">{kindLabel(h.kind)}</p>
            {h.reason && explain(h.reason) ? <p className="hint">{explain(h.reason)}</p> : null}
            <dl className="facts">
              {entryFields
                .filter(({ key }) => h[key] !== undefined && h[key] !== '')
                .map(({ key, label, time }) => (
                  <div key={key} className="fact">
                    <dt>{label}</dt>
                    <dd>{time ? <Time value={String(h[key])} /> : <code>{String(h[key])}</code>}</dd>
                  </div>
                ))}
            </dl>
            <details className="document">
              <summary>Record as Stored</summary>
              <CodeBlock label={`Entry ${h.seq} as stored`}>{JSON.stringify(h, null, 2)}</CodeBlock>
            </details>
          </>
        )}
      </ReplyView>
    </section>
  )
}
