// The Policy page's confirmations: save the draft, discard it, or delete one box.

import type { Dispatch, SetStateAction } from 'react'
import type { MutationRequest, Policy, Revision } from '../../shared/api'
import type { Mutation } from '../../shared/hooks'
import { changes, copy, remove, splitKey, type BoxKey, type DesignerDraft } from './model'
import { Confirm } from '../../shared/dialogs'
import { controls } from '../../deploy/activation'
import { candidateSaveRequest } from '../candidates'
import type { Staged } from './panels'

// SaveDialog confirms saving the draft as a draft change, listing what it changes.
export function SaveDialog(props: {
  draft: DesignerDraft
  stageConfirm: boolean
  setStageConfirm: (value: boolean) => void
  onSubmit: (document: Policy, key: string) => void
  // onUnknown receives a save that got no answer, with the document it sent.
  onUnknown: (request: MutationRequest, document: Policy) => void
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
        const document = copy(draft.document)
        onSubmit(document, request.key ?? '')
        // The note said nothing was saved yet; the save's own answer replaces it.
        setTemplateNote('')
        void mutation.run(request).then((reply) => {
          if (reply?.kind === 'unknown') onUnknown(request, document)
        })
      }}
    >
      <p>The gateway checks the whole document. Nothing is active until the draft change is put on trial and kept.</p>
      <ul>
        {changed.map((change) => (
          <li key={`${change.control}:${change.target}`}>
            {controls[change.control] ?? change.control}: <code>{change.target}</code>
          </li>
        ))}
      </ul>
    </Confirm>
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
        setDraft({ document: copy(confirmed), base: copy(confirmed), baseRevision: current.id })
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
  return (
    <Confirm
      open={deleteKey !== null}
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
  )
}
