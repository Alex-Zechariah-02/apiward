// The Changes page's form that saves a draft change: a link to the Policy
// page, or the whole document pasted, loaded from a file or started from the
// active version, then sent to the gateway to check and save.

import { useContext, useEffect, useId, useRef, useState, type FormEvent } from 'react'
import type { MutationRequest, Revision, Staged } from '../shared/api'
import { decodeStaged } from '../shared/decode'
import { useMutation } from '../shared/hooks'
import { Outcomes } from '../shared/register'
import { readPolicy, sizeProblem, usePolicyLimit } from '../shared/limits'
import { describedBy, Field } from '../shared/ui'
import { Confirm } from '../shared/dialogs'
import { MutationResult, Receipt } from '../shared/replies'
import type { ViewProps } from '../app/views'
import { candidateBody, candidateSaveRequest, outstandingSave } from '../policy/candidates'
import { SavedNotice, useSaved } from './saved'

export function StageForm(props: {
  admin: ViewProps['admin']
  ifMatch?: string
  // handoff is the latest draft another page handed over: a new object for
  // each handover, so handing the same text over twice still shows it.
  handoff?: { draft?: string; base?: string }
  confirmed?: Revision
  // inexact is a number in the active version that the browser rounded.
  inexact?: string
  changed: () => void
  review: (id: number) => void
}) {
  const id = useId()
  const [text, setText] = useState(props.handoff?.draft ?? '')
  // base is the active version's ETag when the editor's text arrived: the
  // version the text was written against. Saving sends it, so text written
  // against an older version is refused instead of undoing a newer one.
  const [base, setBase] = useState<string | undefined>(props.handoff?.base)
  // replacing is the document waiting to replace typed text: the active
  // version, or a draft handed over while the editor held other text.
  const [replacing, setReplacing] = useState<{ from: 'confirmed'; id: number } | { from: 'handoff'; draft: string; base?: string } | null>(null)
  // outdated says the version a waiting replacement named is no longer the
  // active one, or holds a number the browser rounds: it must not be used.
  const outdated = replacing?.from === 'confirmed' && (props.confirmed?.id !== replacing.id || props.inexact !== undefined)
  // advanced shows the document editor; a draft handed over from another page opens it.
  const [advanced, setAdvanced] = useState(props.handoff?.draft !== undefined)
  // reads counts file choices and edits: a file read applies only while it
  // is the latest choice and the text has not changed since. Each edit counts
  // in its own handler, so a read finishing before React commits it still loses.
  const reads = useRef(0)
  const edit = (next: string) => {
    reads.current++
    setText(next)
  }
  // taken is the handover this form has acted on; shown is the latest one put in the editor.
  const [taken, setTaken] = useState(props.handoff)
  const [shown, setShown] = useState<typeof props.handoff>(undefined)
  if (taken !== props.handoff) {
    setTaken(props.handoff)
    const draft = props.handoff?.draft
    if (draft !== undefined && draft !== text) {
      if (text.trim() === '') {
        setText(draft)
        setBase(props.handoff?.base ?? props.ifMatch)
        setAdvanced(true)
        setShown(props.handoff)
      } else setReplacing({ from: 'handoff', draft, base: props.handoff?.base })
    }
  }
  const empty = text.trim() === ''
  const confirmed = props.confirmed
  if (empty && base !== undefined) setBase(undefined)
  if (!empty && base === undefined && props.ifMatch !== undefined) setBase(props.ifMatch)
  const stale = base !== undefined && props.ifMatch !== undefined && base !== props.ifMatch
  const started = base?.match(/^"r(\d+)"$/)?.[1]
  // A draft put in the editor outdates a file read still in flight and takes the focus.
  useEffect(() => {
    if (!shown) return
    reads.current++
    editor.current?.focus()
  }, [shown])
  const editor = useRef<HTMLTextAreaElement>(null)
  const mutation = useMutation(props.admin, decodeStaged, props.changed)
  // unresolved is a save of this same text on this same base version with no
  // definite answer, from this visit or one before it (the register outlives
  // the page): a new save would carry a new request key and could store a
  // second draft change. A save on another base is a different change.
  const phase = mutation.phase
  const body = candidateBody(text)
  const same = (request: MutationRequest) => request.rawBody === body && request.ifMatch === base
  // A refusal found for it frees the document: a new save carries a new request key.
  const shownUnknown = phase.state === 'replied' && phase.reply.kind === 'unknown' && same(phase.request) && mutation.found?.tone !== 'refused'
  // An unknown answer about a document no longer in the editor leaves the form: its result and its
  // resend would read as this document's. The list at the top of the page keeps it.
  if (phase.state === 'replied' && phase.reply.kind === 'unknown' && !same(phase.request)) mutation.clear()
  const earlier = outstandingSave(useContext(Outcomes), text, base)
  const unresolved = shownUnknown || earlier !== undefined
  const saved = useSaved(props.admin, text, base)
  // The answer below already offers the review of the change it names.
  const answered = phase.state === 'replied' && phase.reply.kind === 'ok' && phase.reply.body.saved === saved?.candidate
  // moved says the answer shown is about a document the editor no longer holds.
  const moved = phase.state === 'replied' && phase.reply.kind !== 'unknown' && !same(phase.request)
  // limit is the gateway's own policy size limit; until it is read, only the gateway checks the size.
  const limit = usePolicyLimit(props.admin)
  const [fileProblem, setFileProblem] = useState('')
  const bytes = new TextEncoder().encode(text).length
  let localError: string | undefined
  if (text.trim() !== '') {
    try {
      JSON.parse(text)
    } catch {
      localError = 'This is not valid JSON.'
    }
  }
  localError = sizeProblem('document', bytes, limit) ?? localError

  async function load(file: File | undefined) {
    if (!file) return
    const turn = ++reads.current
    const read = await readPolicy(file, limit)
    if (turn !== reads.current) return
    setFileProblem('problem' in read ? read.problem : '')
    if (!('text' in read)) return
    setText(read.text)
    setBase(props.ifMatch)
  }

  function show(document: string, base: string | undefined) {
    edit(document)
    setBase(base)
    setAdvanced(true)
    requestAnimationFrame(() => editor.current?.focus())
  }

  // replace puts the waiting document in the editor: the confirmed one is
  // changed and staged as a whole, as a change is always a complete policy.
  function replace(source: NonNullable<typeof replacing>) {
    setReplacing(null)
    if (source.from === 'handoff') show(source.draft, source.base ?? props.ifMatch)
    else if (props.confirmed?.document && !outdated) show(JSON.stringify(props.confirmed.document, null, 2), props.ifMatch)
  }

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (localError || empty || saved) return
    // The document is sent as written, so the gateway's strict decoder sees
    // exactly what the administrator reviewed (repeated members included).
    await mutation.run(candidateSaveRequest(text, base))
  }

  return (
    <section className="section card card-pad" aria-labelledby="stage-title">
      <h2 id="stage-title">Save a Draft Change</h2>
      <p className="hint form-intro">
        Draft the change on the Policy page, where every view checks it as you edit. To change the document itself, start from the active version.
      </p>
      <div className="actions">
        <a className="btn btn-primary" href="#/policy">
          Open the Policy Page
        </a>
        {confirmed?.document ? (
          <button
            type="button"
            className="btn"
            disabled={props.inexact !== undefined}
            onClick={() => {
              const source = { from: 'confirmed' as const, id: confirmed.id }
              if (text.trim() === '') replace(source)
              else setReplacing(source)
            }}
          >
            Start from Version {confirmed.id}
          </button>
        ) : null}
      </div>
      {props.inexact !== undefined ? (
        <p className="hint">
          Version {props.confirmed?.id} holds the number {props.inexact}, which this browser cannot keep exactly. Paste the complete document from your own copy
          instead.
        </p>
      ) : null}
      <details className="advanced" open={advanced} onToggle={(event) => setAdvanced(event.currentTarget.open)}>
        <summary>Advanced: Paste or Load a Policy Document</summary>
        <form className="advanced-body" onSubmit={submit}>
          <Field id={`${id}-file`} label="Load a Policy Document from a File (Optional)" error={fileProblem || undefined}>
            <input
              id={`${id}-file`}
              className="file"
              type="file"
              accept="application/json,.json"
              aria-invalid={fileProblem ? true : undefined}
              aria-describedby={describedBy(`${id}-file`, undefined, fileProblem)}
              onChange={(e) => void load(e.target.files?.[0])}
            />
          </Field>
          <Field
            id={`${id}-text`}
            label="Complete Policy Document (JSON)"
            hint={`Checked by the gateway with the same compiler that builds the enforced policy. ${bytes.toLocaleString()}${limit === undefined ? '' : ` of ${limit.toLocaleString()}`} bytes.`}
            error={localError}
          >
            <textarea
              ref={editor}
              id={`${id}-text`}
              className="input code-input"
              rows={8}
              spellCheck={false}
              autoComplete="off"
              value={text}
              aria-invalid={localError ? true : undefined}
              aria-describedby={describedBy(`${id}-text`, 'hint', localError)}
              onChange={(e) => edit(e.target.value)}
            />
          </Field>
          {stale ? (
            <div className="notice tone-pending" role="status">
              <p>
                This document was started {started === '0' ? 'before any version was active' : `on version ${started}`}. Version {props.confirmed?.id} is
                now active, so the gateway refuses to save it as written. Start from version {props.confirmed?.id}, or base this document on it to
                replace that version's changes.
              </p>
              <div className="actions">
                <button type="button" className="btn btn-small" onClick={() => setBase(props.ifMatch)}>
                  Keep My Document and Base It on Version {props.confirmed?.id}
                </button>
              </div>
            </div>
          ) : null}
          <div className="actions">
            <button type="submit" className="btn btn-primary" disabled={mutation.pending || base === undefined || empty || unresolved || saved !== undefined}>
              {mutation.pending ? 'Saving…' : 'Save Draft and Check'}
            </button>
          </div>
          {earlier?.phase.kind === 'sending' && !mutation.pending ? (
            <p className="hint" role="status">
              A save of this document sent earlier is still waiting for the gateway's answer.
            </p>
          ) : unresolved && !mutation.pending && mutation.found === undefined ? (
            <div className="hint">
              <p>The last save of this document has an unknown outcome. Send the identical request again, or change the document to save it as a new draft.</p>
              {earlier && !shownUnknown ? (
                <div className="actions">
                  <button type="button" className="btn" onClick={() => void mutation.run(earlier.request)}>
                    Send the Identical Request Again
                  </button>
                </div>
              ) : null}
            </div>
          ) : null}
          {saved && !unresolved && !mutation.pending ? <SavedNotice candidate={saved.candidate} review={answered ? undefined : props.review} /> : null}
          </form>
      </details>
      <Confirm
        open={replacing !== null}
        title="Replace the document being edited?"
        confirmLabel="Replace It"
        disabled={outdated}
        onCancel={() => setReplacing(null)}
        onConfirm={() => replacing && replace(replacing)}
      >
        <p>
          {replacing?.from === 'handoff'
            ? 'The text in the editor is replaced by the handed-over draft.'
            : `The text in the editor is replaced by version ${replacing?.id}, the active version.`}{' '}
          Nothing is sent to the gateway.
        </p>
        {outdated ? <p className="hint">Version {replacing?.id} is no longer the active version, or cannot be kept exactly here. Cancel, then start again.</p> : null}
      </Confirm>
      {moved ? (
        <p className="hint" role="status">
          This answer is about the document you sent earlier, not the one in the editor now.
        </p>
      ) : null}
      <MutationResult<Staged>
        mutation={mutation}
        onRefresh={props.changed}
        success={(body) => (
          <>
            <p className="notice-title">
              The gateway checked {moved ? 'the earlier document' : 'it'}: saved as draft change {body.saved}. Nothing is active yet.
            </p>
            <div className="actions">
              <button type="button" className="btn" onClick={() => props.review(body.saved)}>
                Review Change {body.saved}
              </button>
            </div>
            <Receipt outcome={body.receipt} />
          </>
        )}
      />
    </section>
  )
}
