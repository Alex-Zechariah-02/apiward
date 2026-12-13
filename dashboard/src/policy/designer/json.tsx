// The Policy page's JSON tab: the whole document to copy, download, load, edit and apply.

import { useEffect, useRef, useState } from 'react'
import type { Revision } from '../../shared/api'
import type { DesignerDraft } from './model'
import { CodeBlock, Field } from '../../shared/ui'
import type { Mode } from './panels'
import { readPolicy } from '../../shared/limits'

// JsonTools copies or downloads the document shown, or loads one from a
// file into the editor; loading changes nothing until Apply JSON.
// inexact is a number in the shown version that this browser rounded: a copy or a download would carry the rounded
// number, so both are off.
function JsonTools(props: { text: string; name: string; editable: boolean; limit: number | undefined; inexact?: string; onLoad: (text: string) => void }) {
  // copied is the text last copied: Copied shows only while that text is the one shown.
  const [copied, setCopied] = useState<string | null>(null)
  const [href, setHref] = useState('')
  const [fileProblem, setFileProblem] = useState('')
  const file = useRef<HTMLInputElement>(null)
  // reads counts file choices and changes of the shown text: a file read
  // applies only while it is the latest choice and nothing changed since.
  const reads = useRef(0)
  useEffect(
    () => () => {
      reads.current++
    },
    [props.text, props.editable],
  )
  // The download link is a blob URL of the shown text, released when the
  // text changes or the page closes.
  useEffect(() => {
    const url = URL.createObjectURL(new Blob([props.text], { type: 'application/json' }))
    setHref(url)
    return () => URL.revokeObjectURL(url)
  }, [props.text])
  return (
    <div className="json-tools">
      <button
        type="button"
        className="btn btn-small"
        disabled={props.inexact !== undefined}
        onClick={() =>
          navigator.clipboard.writeText(props.text).then(
            () => setCopied(props.text),
            () => setCopied(null),
          )
        }
      >
        {copied === props.text ? 'Copied' : 'Copy'}
      </button>
      {props.inexact === undefined ? (
        <a className="btn btn-small" href={href || undefined} download={props.name}>
          Download JSON
        </a>
      ) : (
        <button type="button" className="btn btn-small" disabled>
          Download JSON
        </button>
      )}
      {props.editable ? (
        <>
          <button type="button" className="btn btn-small" onClick={() => file.current?.click()}>
            Load from a File
          </button>
          <input
            ref={file}
            type="file"
            accept="application/json,.json"
            hidden
            onChange={(event) => {
              const chosen = event.target.files?.[0]
              event.target.value = ''
              if (!chosen) return
              const turn = ++reads.current
              void readPolicy(chosen, props.limit).then((read) => {
                if (turn !== reads.current) return
                setFileProblem('problem' in read ? read.problem : '')
                if ('text' in read) props.onLoad(read.text)
              })
            }}
          />
        </>
      ) : null}
      {props.inexact !== undefined ? (
        <p className="hint">
          This version holds the number {props.inexact}, which this browser cannot keep exactly, so it is not copied or downloaded here.
          Use your own copy of the document.
        </p>
      ) : null}
      {fileProblem ? (
        <p role="alert" className="field-error">
          {fileProblem}
        </p>
      ) : null}
    </div>
  )
}

// JsonView is the JSON tab: the whole document to copy, download, load, edit and apply.
export function JsonView(props: {
  draft: DesignerDraft
  pendingId: number | undefined
  mode: Mode
  json: string
  setJson: (value: string) => void
  jsonError: string
  setJsonError: (value: string) => void
  current: Revision
  editable: boolean
  // limit is the gateway's policy size limit, if read.
  limit: number | undefined
  inexact?: string
  applyJson: () => boolean
}) {
  const { draft, pendingId, mode, json, setJson, jsonError, setJsonError, current, editable, limit, inexact, applyJson } = props
  return (
    <div className="designer-json">
      <JsonTools
        text={json}
        name={mode === 'draft' ? `gateway-policy-draft-r${draft.baseRevision}.json` : `gateway-policy-r${mode === 'confirmed' ? current.id : pendingId}.json`}
        editable={editable}
        limit={limit}
        inexact={inexact}
        onLoad={(text) => {
          setJson(text)
          setJsonError('')
        }}
      />
      <Field id="designer-json-document" label="Complete Policy Document (JSON)">
        <textarea
          id="designer-json-document"
          className="input code-input"
          value={json}
          readOnly={!editable}
          aria-invalid={!!jsonError}
          aria-describedby={jsonError ? 'designer-json-document-error' : undefined}
          spellCheck={false}
          onChange={(event) => {
            setJson(event.target.value)
            setJsonError('')
          }}
        />
      </Field>
      {jsonError ? (
        <p id="designer-json-document-error" role="alert" className="notice tone-refused">
          {jsonError}
        </p>
      ) : null}
      {editable ? (
        <button className="btn" type="button" onClick={applyJson}>
          Apply JSON
        </button>
      ) : null}
      <details className="api-requests">
        <summary>Save a Draft Change with the Admin API</summary>
        <p>
          Each request needs a signed-in session cookie and its CSRF token; saving a draft change (API: candidate) also needs the base
          version and a new idempotency key. The gateway validates the whole document on save.
        </p>
        <CodeBlock label="Admin API requests" className="code-block code-block-short">{`GET /admin/policy

POST /admin/candidates
Content-Type: application/json
If-Match: "r<active version>"
Idempotency-Key: <a new key: 16 to 64 letters, digits, _ or ->
X-CSRF-Token: <the session's CSRF token>

{"policy": <the complete policy document>}`}</CodeBlock>
      </details>
    </div>
  )
}
