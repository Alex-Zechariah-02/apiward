// The Policy page's confirmations: save the draft, discard it, delete one box, or make an endpoint public.

import { useState, type Dispatch, type SetStateAction } from 'react'
import { canonical } from '../../shared/diff'
import type { MutationRequest, Policy, Revision } from '../../shared/api'
import type { Mutation } from '../../shared/hooks'
import { changes, remove, splitKey, type BoxKey, type DesignerDraft } from './model'
import { Confirm } from '../../shared/dialogs'
import { candidateSaveRequest } from '../candidates'
import type { Staged } from '../../shared/api'
import { usualKey } from '../../shared/rate'
import { controlWords } from '../../shared/checks'

// SaveDialog confirms saving the draft as a draft change, listing what it changes.
export function SaveDialog(props: {
  draft: DesignerDraft
  stageConfirm: boolean
  setStageConfirm: (value: boolean) => void
  onSubmit: (document: Policy, key: string) => void
  // onUnknown receives a save with no definite answer, with the document it sent and the gateway's code if it answered.
  onUnknown: (request: MutationRequest, document: Policy, code?: string) => void
  changed: ReturnType<typeof changes>
  mutation: Mutation<Staged>
  canStage: boolean
  setTemplateNote: (value: string) => void
}) {
  const { draft, stageConfirm, setStageConfirm, onSubmit, onUnknown, changed, mutation, canStage, setTemplateNote } = props
  return (
    <Confirm
      open={stageConfirm}
      title="Save this as a draft change?"
      confirmLabel="Save Draft Change"
      onCancel={() => setStageConfirm(false)}
      onConfirm={() => {
        setStageConfirm(false)
        if (!canStage) return
        const request = candidateSaveRequest(JSON.stringify(draft.document), `"r${draft.baseRevision}"`)
        const document = structuredClone(draft.document)
        onSubmit(document, request.key ?? '')
        // The note said nothing was saved yet; the save's own answer replaces it.
        setTemplateNote('')
        void mutation.run(request).then((reply) => {
          if (reply?.kind === 'unknown') onUnknown(request, document, reply.code)
        })
      }}
    >
      <p>The gateway checks the whole document. Nothing is active until the draft change is put on trial and kept.</p>
      <ul>
        {changed.map((change) => (
          <li key={`${change.control}:${change.target}`}>
            {controlWords[change.control] ?? change.control}: <code>{change.target}</code>
          </li>
        ))}
      </ul>
    </Confirm>
  )
}

// PublicDialog confirms making one endpoint public. asked is the endpoint and its permissions as the dialog showed
// them; when current differs (a newer version changed either), the dialog closes and says so instead of applying.
export function PublicDialog(props: {
  policy: Policy
  id: string
  asked: string | null
  current: string | null
  setAsked: (value: string | null) => void
  onChange: (policy: Policy) => void
}) {
  const { policy, id, asked, current, setAsked, onChange } = props
  const operation = policy.operations.find((entry) => entry.id === id)
  const outdated = asked !== null && asked !== current
  return (
    <>
      {outdated ? (
        <p className="notice tone-pending" role="status">
          This endpoint changed in a newer version while you were confirming, so it was not made public. Review it, then choose
          Public (No Token) again.
        </p>
      ) : null}
      <Confirm
        open={asked !== null && !outdated}
        title="Make this endpoint public?"
        confirmLabel="Make Public"
        onCancel={() => setAsked(null)}
        onConfirm={() => {
          const next = structuredClone(policy)
          const target = next.operations.find((entry) => entry.id === id)
          if (!target) return
          target.auth = 'none'
          // A public operation keeps its limit, counted per client address.
          if (target.rate) target.rate.key = usualKey('none')
          next.permits = next.permits.filter((permit) => permit.operation !== id)
          onChange(next)
          setAsked(null)
        }}
      >
        <p>
          Making it public removes its {policy.permits.filter((permit) => permit.operation === id).length} permissions
          {operation?.rate ? ' and counts its rate limit per client address' : ''}. Continue?
        </p>
      </Confirm>
    </>
  )
}

// DiscardDialog confirms discarding the draft and starting again from the active version.
export function DiscardDialog(props: {
  setDraft: Dispatch<SetStateAction<DesignerDraft | null>>
  setJson: (value: string) => void
  setJsonError: (value: string) => void
  dropBuffers: () => void
  discardConfirm: boolean
  setDiscardConfirm: (value: boolean) => void
  setRefused: Dispatch<SetStateAction<{ box?: BoxKey; edge?: string; code: string } | undefined>>
  setTemplateNote: (value: string) => void
  current: Revision
  confirmed: Policy | undefined
  mutation: Mutation<Staged>
}) {
  const { setDraft, setJson, setJsonError, dropBuffers, discardConfirm, setDiscardConfirm, setRefused, setTemplateNote, current, confirmed, mutation } = props
  return (
    <Confirm
      open={discardConfirm}
      title="Discard your draft?"
      confirmLabel="Discard Draft"
      danger
      onCancel={() => setDiscardConfirm(false)}
      onConfirm={() => {
        setDiscardConfirm(false)
        if (!confirmed) return
        setDraft({ document: structuredClone(confirmed), base: structuredClone(confirmed), baseRevision: current.id, save: { state: 'idle', stored: [] } })
        setJson(JSON.stringify(confirmed, null, 2))
        setJsonError('')
        dropBuffers()
        mutation.clear()
        setRefused(undefined)
        setTemplateNote('')
      }}
    >
      <p>Your changes are lost.</p>
    </Confirm>
  )
}

// DeleteDialog confirms deleting one box from the draft.
export function DeleteDialog(props: {
  selection: BoxKey | null
  setSelection: (value: BoxKey | null) => void
  setBuffers: Dispatch<SetStateAction<Record<string, string>>>
  deleteKey: BoxKey | null
  setDeleteKey: (value: BoxKey | null) => void
  document: Policy
  update: (next: Policy) => void
}) {
  const { selection, setSelection, setBuffers, deleteKey, setDeleteKey, document, update } = props
  // asked is the draft as the confirmation showed it: a newer version arriving while it is open closes it, so a delete
  // never applies to a box or permissions the administrator did not review.
  const [asked, setAsked] = useState<{ key: BoxKey; document: string } | null>(null)
  const shown = canonical(document)
  if (deleteKey !== null && asked?.key !== deleteKey) setAsked({ key: deleteKey, document: shown })
  if (deleteKey === null && asked !== null) setAsked(null)
  const outdated = deleteKey !== null && asked?.key === deleteKey && asked.document !== shown
  return (
    <>
      {outdated ? (
        <div className="notice tone-pending" role="status">
          <p>The policy changed in a newer version while you were confirming, so nothing was deleted. Review the draft, then delete again.</p>
          <button className="btn" type="button" onClick={() => setDeleteKey(null)}>
            Dismiss
          </button>
        </div>
      ) : null}
    <Confirm
      open={deleteKey !== null && !outdated}
      title={`Delete ${deleteKey ? splitKey(deleteKey).join(' ') : 'box'}?`}
      confirmLabel="Delete Box"
      danger
      onCancel={() => setDeleteKey(null)}
      onConfirm={() => {
        if (deleteKey) {
          update(remove(document, deleteKey))
          setBuffers((previous) => Object.fromEntries(Object.entries(previous).filter(([key]) => !key.startsWith(`${deleteKey}.`))))
          if (selection === deleteKey) setSelection(null)
        }
        setDeleteKey(null)
      }}
    >
      <p>
        Removes the box and its permissions from this draft. The gateway is unchanged until the draft is saved and put on trial.
      </p>
    </Confirm>
    </>
  )
}
