// The Policy page's Designer: one draft policy shown as a canvas, a form or JSON.

import { useCallback, useContext, useEffect, useMemo, useRef, useState, type Dispatch, type SetStateAction } from 'react'
import { committedAnyway, type MutationRequest, type Policy, type Reply, type Revision, type Staged } from '../../shared/api'
import { decodeCandidate, decodeList, decodeOverrides, decodePage, decodeProvisional, decodeRevision, decodeStaged, decodeServiceProfile } from '../../shared/decode'
import { useMutation, useRereadWhen, useResource } from '../../shared/hooks'
import { useQuestion } from '../../shared/question'
import { useGatewayState } from '../../shared/context'
import { Outcomes } from '../../shared/register'
import { committedPolicy, outstandingPolicy, useStanding } from '../candidates'
import { memoryKey, ViewMemory } from '../../shared/memory'
import { sizeProblem, usePolicyLimit } from '../../shared/limits'
import { jsonProblem } from '../../shared/json'
import { DesignerCanvas } from './canvas'
import type { TracePath } from './graph'
import { FormView, Issues } from './form'
import { canonical } from '../../shared/diff'
import {
  add,
  boxKey,
  changes,
  fieldBox,
  findBox,
  localIssues,
  splitKey,
  type BoxKey,
  type BoxKind,
  type GroupAction,
  type DesignerDraft,
} from './model'
import { shapeIssue } from './shape'
import { Templates } from './templates'
import { GuidedChange, type GuidedTask } from './wizards'
import { trace } from './trace'
import { advance, ready, type Step } from './save'
import { Badge, Empty } from '../../shared/ui'
import { MutationResult, Problem } from '../../shared/replies'
import { PageHeader } from '../../app/header'
import { ReadStamp, Remaining, Time } from '../../shared/time'
import { permissionWords } from '../../shared/checks'
import { useFocus } from '../../shared/links'
import { connectHandoff, type ViewProps } from '../../app/views'
import { DesignerBar, type Mode, SidePanel, StaleNotice, type Tab } from './panels'
import { JsonView } from './json'
import { DeleteDialog, DiscardDialog, SaveDialog } from './prompts'
import { ProfilesContext } from './transport'

// typedJson keeps JSON tab text not yet applied while another page is open,
// with the draft's own text that it was typed over.
const typedJson = memoryKey<{ text: string; over: string }>('policy.json')

export function Designer({
  admin,
  can,
  open,
  draft,
  setDraft,
}: ViewProps & { draft: DesignerDraft | null; setDraft: Dispatch<SetStateAction<DesignerDraft | null>> }) {
  const state = useGatewayState()
  const facts = state.facts
  const policy = useResource((signal) => admin.get('/admin/policy', decodeRevision, signal), [])
  const overrides = useResource((signal) => admin.get('/admin/overrides', decodeOverrides, signal), [])
  const pendingId = facts?.provisional
  // The trial is read again, and the earlier answer dropped, whenever the gateway status names another trial or none.
  const provisional = useResource((signal) => admin.get('/admin/provisional', decodeProvisional, signal), [pendingId])
  // profiles are the gateway's TLS profiles, offered for https service addresses.
  const profiles = useResource((signal) => admin.get('/admin/tls-profiles', decodeList(decodeServiceProfile), signal), [])
  const provisionalDocument = useResource<Revision>(
    (signal) => (pendingId !== undefined ? admin.get(`/admin/revisions/${pendingId}`, decodeRevision, signal) : Promise.resolve({ kind: 'aborted' })),
    [pendingId],
  )
  // A version kept, a trial started or ended, or a temporary rule changed elsewhere changes the gateway's status: all are read again.
  useRereadWhen(state.version, () => {
    policy.refresh()
    overrides.refresh()
    provisional.refresh()
    if (pendingId !== undefined) provisionalDocument.refresh()
  })
  const memory = useContext(ViewMemory)
  const [typed] = useState(() => memory?.get(typedJson))
  // The page opens on the draft, which is what it edits; the active and trial versions are one click away.
  const [mode, setMode] = useState<Mode>('draft')
  const [tab, setTab] = useState<Tab>(typed ? 'json' : 'canvas')
  const [selection, setSelection] = useState<BoxKey | null>(null)
  const [json, setJson] = useState(typed?.text ?? '')
  const [jsonError, setJsonError] = useState('')
  const [buffers, setBuffers] = useState<Record<string, string>>({})
  // edition counts the times all buffered input is dropped; the forms remount
  // with it, so no field keeps text the draft no longer has.
  const [edition, setEdition] = useState(0)
  const [expanded, setExpanded] = useState(false)
  // Temporary rules show by default: they change what requests get now, so hiding them is a deliberate choice.
  const [showLive, setShowLive] = useState(true)
  const [showTrace, setShowTrace] = useState(false)
  const [wizard, setWizard] = useState<{ task: GuidedTask; api?: string } | null>(null)
  const [who, setWho] = useState('none')
  const [what, setWhat] = useState('')
  const [stageConfirm, setStageConfirm] = useState(false)
  const [discardConfirm, setDiscardConfirm] = useState(false)
  const [deleteKey, setDeleteKey] = useState<BoxKey | null>(null)
  const [refused, setRefused] = useState<{ box?: BoxKey; edge?: string; code: string }>()
  const [showChanges, setShowChanges] = useState(false)
  const [checkMessage, setCheckMessage] = useState('')
  const [templateNote, setTemplateNote] = useState('')
  const review = useRef<HTMLButtonElement>(null)
  // Check after a lost save answer: a second Check or leaving the page aborts the read in flight.
  const candidatesCheck = useQuestion()
  const submitted = useRef<Policy | null>(null)

  // A failed reread keeps the last policy read, so the editors and their unfinished text stay; editing waits for a fresh read.
  const fresh = policy.reply?.kind === 'ok'
  const current = policy.reply?.kind === 'ok' ? policy.reply.body : policy.last?.body
  const confirmed = current?.document
  const none = policy.reply?.kind === 'refused' && policy.reply.error === 'no_confirmed_policy'
  const document =
    mode === 'draft'
      ? draft?.document
      : mode === 'confirmed'
        ? confirmed
        : provisionalDocument.reply?.kind === 'ok'
          ? provisionalDocument.reply.body.document
          : undefined
  // A version holding a number this browser rounds cannot be edited here: any
  // save would store the rounded number in its place. A failed reread shows the last read, so its flag stays.
  const inexact = policy.reply?.kind === 'ok' ? policy.reply.inexact : policy.last?.inexact
  const editable = can('manage_policy') && mode === 'draft' && fresh && inexact === undefined
  // The trial version is read on its own, so its rounded numbers are checked on their own too.
  const trialInexact = provisionalDocument.reply?.kind === 'ok' ? provisionalDocument.reply.inexact : provisionalDocument.last?.inexact
  const shownInexact = mode === 'provisional' ? trialInexact : inexact
  // A selection or trace role the document no longer has (deleted, or replaced
  // by JSON, a discard or a refresh) selects nothing.
  const chosen = selection !== null && document && findBox(document, ...splitKey(selection)) ? selection : null
  const actor = who.startsWith('role:') && !document?.roles.some((role) => role.id === who.slice(5)) ? 'none' : who
  // Changed means the canonical forms differ, so member order or spacing alone never counts as a change.
  const dirty = !!draft && canonical(draft.document) !== canonical(draft.base)
  // The saved change is read back from the gateway: a withdrawal there, from any page or tab, or the end of its trial
  // ends the saved state.
  const save = draft?.save
  // stored is the draft change that holds exactly the draft's document, among those its saves stored.
  const stored = draft ? save?.stored.find((item) => canonical(item.document) === canonical(draft.document)) : undefined
  const savedId = stored?.id
  const unresolved = save?.state === 'unknown' ? save : undefined
  // step moves the draft's save; a step for another save leaves the draft as it is.
  const step = useCallback(
    (next: Step) =>
      setDraft((previous) => {
        if (!previous) return previous
        const moved = advance(previous.save, next)
        return moved === previous.save ? previous : { ...previous, save: moved }
      }),
    [setDraft],
  )
  // tracked is a save with no answer that settles the draft: its own save whose answer was lost, or the save of its
  // document it watches. It settles when the register learns its result elsewhere (History, a resend from the list at
  // the top or the Changes page): a commit leaves the sent document saved, a refusal lets the draft be saved again.
  // Later edits stay.
  const outcomes = useContext(Outcomes)
  const tracked = save?.state === 'unknown' || save?.state === 'watching' ? save : undefined
  const outcome = tracked ? outcomes?.result(tracked.request) : undefined
  useEffect(() => {
    const key = tracked?.request.key
    if (!outcome || !tracked || key === undefined) return
    step(outcome.tone === 'refused' ? { kind: 'refuse', key } : { kind: 'store', key, document: tracked.document, id: outcome.candidate })
  }, [outcome, tracked, step])
  const standing = useStanding(admin, savedId)
  const savedGone = standing.gone
  // A change that no longer stands ends the saved state for good.
  useEffect(() => {
    if (savedGone && savedId !== undefined) step({ kind: 'withdraw', id: savedId })
  }, [savedGone, savedId, step])
  // elsewhere is a save of this same draft on its base version with no definite answer that this draft did not send
  // (the Changes page, or an earlier draft): a new save would store a second draft change, so only that request is
  // offered. Only a draft with no save of its own waiting offers it, and watches it so that its result settles the
  // draft: a draft whose own save waits offers that save alone.
  const revision = draft ? `"r${draft.baseRevision}"` : undefined
  const written = draft ? JSON.stringify(draft.document) : ''
  const outstanding = draft ? outstandingPolicy(outcomes, written, revision) : undefined
  const elsewhere = outstanding && save && ready(save) ? outstanding : undefined
  useEffect(() => {
    if (!elsewhere || !draft) return
    step({ kind: 'watch', request: elsewhere.request, document: structuredClone(draft.document) })
  }, [elsewhere, draft, step])
  // learned is a draft change that a save of this same draft on its base stored, which this draft did not send or watch:
  // a save answered on the Changes page or for an earlier draft, or a lost one found while the Policy page was closed,
  // its outcome perhaps dismissed since. The draft counts as saved. The register no longer returns a change read as
  // withdrawn.
  const learned =
    draft && save && stored === undefined
      ? committedPolicy(outcomes, written, revision).find((result) => !save.stored.some((item) => item.id !== undefined && item.id === result.candidate))
      : undefined
  useEffect(() => {
    if (!learned || !draft) return
    step({ kind: 'learn', document: structuredClone(draft.document), id: learned.candidate })
  }, [learned, draft, step])
  // saved: the draft differs from the active version but is exactly what a draft change that stands holds.
  const saved = dirty && stored !== undefined && !savedGone
  const limit = usePolicyLimit(admin)
  const changed = useMemo(() => (draft ? changes(draft.base, draft.document) : []), [draft])
  // A schema text that is not a JSON object blocks saving like any other issue: the draft would otherwise be saved
  // without the edit the administrator is looking at.
  const issues = useMemo(
    () =>
      document ? [...localIssues(document), ...Object.entries(buffers).map(([field, message]) => ({ id: 'shape', field, message }))] : [],
    [document, buffers],
  )
  const live = useMemo(
    () => (showLive && overrides.reply?.kind === 'ok' ? overrides.reply.body.overrides.filter((item) => item.status === 'active') : []),
    [showLive, overrides.reply],
  )
  const pending = provisional.reply?.kind === 'ok' ? provisional.reply.body : undefined
  const refresh = () => {
    policy.refresh()
    overrides.refresh()
    provisional.refresh()
    if (pendingId !== undefined) provisionalDocument.refresh()
    if (savedId !== undefined) standing.refresh()
    state.refresh()
  }
  function onMutationSettled(reply: Reply<Staged>, request: MutationRequest) {
    refresh()
    const key = request.key
    if (reply.kind === 'ok') {
      const document = submitted.current
      if (document && key !== undefined) step({ kind: 'store', key, document, id: reply.body.saved })
      requestAnimationFrame(() => review.current?.focus())
      return
    }
    if (reply.kind !== 'refused') return
    // Stored but not recorded: the change exists, so the same draft is saved as far as a second save is concerned.
    const candidate = reply.outcome?.candidate
    if (committedAnyway(reply) && candidate !== undefined && submitted.current) {
      if (key !== undefined) step({ kind: 'store', key, document: submitted.current, id: candidate })
      return
    }
    // A refusal settles the save: the draft can be saved again once the refusal is dealt with.
    if (key !== undefined) step({ kind: 'refuse', key })
    const field = reply.outcome?.field ?? reply.field ?? ''
    const code = reply.outcome?.reason ?? reply.error
    if (reply.status === 412) {
      policy.refresh()
      setShowChanges(false)
    }
    const box = submitted.current ? fieldBox(submitted.current, field) : null
    const permitIndex = /^permits\[(\d+)\]/.exec(field)
    const permit = permitIndex && submitted.current ? submitted.current.permits[Number(permitIndex[1])] : undefined
    setRefused({ code, box: box ?? undefined, edge: permit ? `permit:${permit.role}:${permit.operation}` : undefined })
    if (box) {
      setSelection(box)
      setTab('canvas')
      setShowTrace(false)
    }
  }
  const mutation = useMutation(admin, decodeStaged, onMutationSettled)
  const phase = mutation.phase

  useEffect(() => {
    if (!draft && current?.document) {
      const etag = policy.reply?.kind === 'ok' ? policy.reply.etag : null
      setDraft({
        document: structuredClone(current.document),
        base: structuredClone(current.document),
        // The ETag "r<n>" names the version the draft is based on; the version's own id is the same number.
        baseRevision: Number(etag?.match(/^"r(\d+)"$/)?.[1] ?? current.id),
        save: { state: 'idle', stored: [] },
      })
    }
  }, [draft, current, policy.reply, setDraft])
  const serialised = document ? JSON.stringify(document, null, 2) : ''
  // The JSON view shows the draft afresh whenever the draft or the shown version changes.
  const [synced, setSynced] = useState<{ serialised: string; mode: Mode } | null>(typed ? { serialised: typed.over, mode: 'draft' } : null)
  if (synced?.serialised !== serialised || synced.mode !== mode) {
    setSynced({ serialised, mode })
    setJson(serialised)
    setJsonError('')
  }
  const buffered = Object.keys(buffers).length > 0
  // unapplied is JSON tab text not yet applied: leaving the tab applies it or
  // stays on the tab. It is kept when the draft turns read-only, until discarded.
  const unapplied = mode === 'draft' && tab === 'json' && json !== serialised
  useEffect(() => {
    if (unapplied) memory?.set(typedJson, { text: json, over: serialised })
    else memory?.delete(typedJson)
  }, [memory, unapplied, json, serialised])
  // The confirmed policy moves on after an activation or a rollback. A draft
  // with nothing of its own to keep follows it, so no stale change is staged
  // later. A draft with its own changes, unapplied JSON or buffered field text
  // is kept, and the notice below says so.
  useEffect(() => {
    if (!draft || !current?.document || draft.baseRevision === current.id || unapplied || buffered) return
    const document = canonical(draft.document)
    if (document === canonical(draft.base) || document === canonical(current.document)) {
      setDraft({ document: structuredClone(current.document), base: structuredClone(current.document), baseRevision: current.id, save: { state: 'idle', stored: [] } })
    }
  }, [draft, current, setDraft, unapplied, buffered])
  useEffect(() => {
    if ((!dirty || saved) && !buffered && !unapplied) return
    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault()
      event.returnValue = ''
    }
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [dirty, saved, buffered, unapplied])
  if (mode === 'provisional' && pendingId === undefined) setMode('confirmed')

  const select = useCallback((key: BoxKey) => {
    setSelection(key)
    if (key.startsWith('operation:')) setWhat(splitKey(key)[1])
  }, [])
  // A link from another page opens the policy on one box: the canvas shows it
  // selected, its group open, with its editor beside it. A box the draft lacks
  // is selected once a refresh brings it in. Unapplied JSON holds the page on its tab.
  const linked = useFocus('select')
  const linkedKey = linked ? boxKey(linked) : null
  const linkedFound = !!linkedKey && !!draft && findBox(draft.document, ...splitKey(linkedKey)) !== null
  const [followed, setFollowed] = useState<{ key: string | null; found: boolean }>({ key: null, found: false })
  if (followed.key !== linkedKey || followed.found !== linkedFound) {
    setFollowed({ key: linkedKey, found: linkedFound })
    if (linkedKey && linkedFound && !unapplied) {
      setTab('canvas')
      setShowTrace(false)
      select(linkedKey)
    }
  }
  // Another page asks for Connect an API once the draft can be edited.
  // A Connect an API handoff read at mount opens the wizard once the draft
  // can be edited and holds all the JSON typed, since the wizard replaces that
  // text; the handoff is dropped only after the wizard opened.
  const [handoff, setHandoff] = useState(() => Boolean(memory?.get(connectHandoff)))
  if (handoff && draft && editable && !unapplied) {
    setHandoff(false)
    setWizard({ task: 'connect' })
  }
  useEffect(() => {
    if (wizard?.task === 'connect') memory?.delete(connectHandoff)
  }, [wizard, memory])
  function update(next: Policy) {
    if (editable) {
      setDraft((previous) => (previous ? { ...previous, document: next } : previous))
      setRefused(undefined)
    }
  }
  function dropBuffers() {
    setBuffers({})
    setEdition((value) => value + 1)
  }
  function onBufferIssue(key: string, issue: string | null) {
    setBuffers((previous) => {
      if ((!issue && !(key in previous)) || previous[key] === issue) return previous
      const next = { ...previous }
      if (issue) next[key] = issue
      else delete next[key]
      return next
    })
  }
  function renameBox(before: BoxKey, after: BoxKey) {
    if (selection === before) setSelection(after)
    setBuffers((previous) =>
      Object.fromEntries(
        Object.entries(previous).map(([key, value]) => [key.startsWith(`${before}.`) ? after + key.slice(before.length) : key, value]),
      ),
    )
  }
  function addBox(kind: BoxKind) {
    if (!document || !editable) return
    const added = add(document, kind)
    if (added) {
      update(added.document)
      setSelection(added.key)
      setShowTrace(false)
    }
  }
  // addActions are what a group's + offers: a blank box opened in the side
  // form, or a guided change that starts in that group.
  function addActions(kind: BoxKind, api?: string): GroupAction[] {
    if (!document || !editable) return []
    const noApi = document.apis.length ? undefined : 'Add an API first.'
    switch (kind) {
      case 'role':
        return [
          { label: 'Add Role', adds: 'role', run: () => addBox('role') },
          {
            label: 'Give a Role Access',
            run: () => setWizard({ task: 'access' }),
            unavailable: !document.roles.length ? 'Add a role first.' : !document.operations.length ? 'Add an endpoint first.' : undefined,
          },
        ]
      case 'operation':
        return [
          { label: 'Add Endpoint', run: () => setWizard({ task: 'endpoint', api }), unavailable: noApi },
          { label: 'Change a Rate Limit', run: () => setWizard({ task: 'rate', api }), unavailable: document.operations.length ? undefined : 'Add an endpoint first.' },
        ]
      case 'api':
        return [{ label: 'Add API', adds: 'api', run: () => addBox('api'), unavailable: document.upstreams.length ? undefined : 'Add a service address first.' }]
      case 'upstream':
        return [{ label: 'Add Service Address', adds: 'upstream', run: () => addBox('upstream') }]
    }
  }
  function applyJson(): boolean {
    if (!draft || json === serialised) return true
    if (!editable) {
      setJsonError('The Designer is read-only now, so this text cannot be applied. Copy it, then use Discard.')
      return false
    }
    const large = sizeProblem('document', new TextEncoder().encode(json).length, limit)
    if (large) {
      setJsonError(large)
      return false
    }
    try {
      const parsed: unknown = JSON.parse(json)
      const strict = jsonProblem(json)
      if (strict) {
        setJsonError(`$: ${strict}`)
        return false
      }
      const issue = shapeIssue(parsed)
      if (issue) {
        setJsonError(`${issue.field}: ${issue.message}`)
        return false
      }
      update(parsed as Policy)
      dropBuffers()
      setJsonError('')
      return true
    } catch (error) {
      setJsonError(`$: ${error instanceof Error ? error.message : 'Enter valid JSON.'}`)
      return false
    }
  }
  function changeTab(next: Tab) {
    if (tab !== 'json' || applyJson()) {
      setTab(next)
      requestAnimationFrame(() => window.document.getElementById(`designer-tab-${next}`)?.focus())
    }
  }
  // connect applies the JSON tab first, like leaving that tab: the wizard's result replaces its text.
  function connect() {
    if (tab !== 'json' || applyJson()) setWizard({ task: 'connect' })
  }
  function changeMode(next: Mode) {
    if (tab === 'json' && !applyJson()) return
    setMode(next)
    dropBuffers()
    setRefused(undefined)
    setSelection(null)
  }
  async function checkCandidates() {
    setCheckMessage('Reading draft changes…')
    const answer = await candidatesCheck.ask((signal) => admin.get('/admin/candidates', decodePage(decodeCandidate), signal))
    if (!answer) return
    setCheckMessage(
      answer.kind === 'ok'
        ? `${answer.body.items.length} draft changes listed. Look for this draft on the Changes page; until you find it, whether it was saved stays unknown.`
        : 'The draft changes could not be read. Whether this draft was saved stays unknown; try Check again.',
    )
  }
  const currentOperation = document?.operations.find((item) => item.id === what) ?? document?.operations[0]
  const steps = document && currentOperation ? trace(document, actor, currentOperation) : []
  const traceRoles = actor.startsWith('role:') ? [actor.slice(5)] : []
  const tracePath: TracePath | undefined =
    showTrace && currentOperation
      ? { operation: currentOperation.id, roles: traceRoles, forward: steps.find((step) => step.name === 'Forward')?.state === 'passed' }
      : undefined
  const stale = current && draft && current.id !== draft.baseRevision
  const formProps = document
    ? { policy: document, editable, onChange: update, onRename: renameBox, onDelete: setDeleteKey, onBufferIssue }
    : null
  // Save needs all of: may edit, something not yet saved, no issue, no save in flight or unanswered, and the JSON tab
  // applied. Each one missing would save something other than what is on screen, or save it twice. A save sent
  // before the page was left is in flight too: the draft's save stays sending until its answer arrives.
  const canStage =
    editable &&
    dirty &&
    !saved &&
    issues.length === 0 &&
    !mutation.pending &&
    save !== undefined &&
    ready(save) &&
    elsewhere === undefined &&
    !(phase.state === 'replied' && phase.reply.kind === 'unknown' && mutation.found === undefined) &&
    !unapplied
  // unresolved is a save with no answer, kept with the draft: leaving the page and coming back still offers only the same request.
  function resend() {
    if (!unresolved) return
    submitted.current = unresolved.document
    void mutation.run(unresolved.request)
  }
  // begin and lost follow a save this draft sends: the key it waits for, then a lost answer kept with the draft.
  function begin(document: Policy, key: string) {
    submitted.current = document
    step({ kind: 'send', key })
  }
  function lost(request: MutationRequest, document: Policy, code?: string) {
    step({ kind: 'lose', request, document, code })
  }
  // adopt sends the outstanding save of this same draft again, under its own key, as this draft's save.
  function adopt() {
    if (!elsewhere || !draft) return
    const request = elsewhere.request
    const document = structuredClone(draft.document)
    begin(document, request.key ?? '')
    void mutation.run(request).then((reply) => {
      if (reply?.kind === 'unknown') lost(request, document, reply.code)
    })
  }
  const elsewhereNotice = elsewhere ? (
    elsewhere.phase.kind === 'sending' ? (
      <p className="hint" role="status">
        A save of this document sent earlier is still waiting for the gateway's answer.
      </p>
    ) : (
      <div role="status" className="notice tone-unknown">
        <p>A save of this document sent earlier has an unknown outcome. Send the identical request again, or change the draft to save it as a new draft change.</p>
        <button className="btn" type="button" onClick={adopt}>
          Send the Identical Request Again
        </button>
      </div>
    )
  ) : null
  const unknownNotice = unresolved ? (
    <div role="alert" className="notice tone-unknown">
      <p>
        {unresolved.code === undefined ? 'No answer from the gateway' : `The gateway answered ${unresolved.code}`}: the draft may
        or may not have been saved.
      </p>
      <button className="btn" type="button" onClick={() => void checkCandidates()}>
        Check
      </button>{' '}
      <button className="btn" type="button" onClick={resend}>
        Send the Same Request Again
      </button>
      {checkMessage ? <p>{checkMessage}</p> : null}
    </div>
  ) : undefined
  const canDiscard =
    !!draft && (dirty || draft.baseRevision !== current?.id || unapplied || buffered)

  return (
    <ProfilesContext.Provider value={profiles.last?.body.items ?? (profiles.failed ? null : undefined)}>
      <PageHeader
        title="Policy"
        lede="Define which roles may call each endpoint and where each API forwards requests."
      >
        <ReadStamp okAt={policy.last?.at ?? null} failed={policy.failed} loading={policy.loading || overrides.loading || provisional.loading} onRefresh={refresh} />
      </PageHeader>
      {none ? (
        <Empty title="Establish the first policy before designing changes.">
          <button className="btn" type="button" onClick={() => open('changes')}>
            Go to Changes
          </button>
        </Empty>
      ) : null}
      {policy.reply && policy.reply.kind !== 'ok' && !none ? (
        <>
          <Problem reply={policy.reply} />
          {current ? <p className="hint">Your draft and the text you typed are kept. Editing and saving resume once the policy is read again.</p> : null}
          <button className="btn" type="button" onClick={refresh}>
            Retry
          </button>
        </>
      ) : null}
      {!none && current && document && draft ? (
        <>
          {inexact !== undefined ? (
            <p className="notice tone-refused">
              Version {current.id} holds the number {inexact}, which this browser cannot keep exactly, so the Designer shows it read-only. Change the
              policy from your own copy of the complete document on the Changes page.
            </p>
          ) : null}
          {mode === 'provisional' && trialInexact !== undefined ? (
            <p className="notice tone-refused">
              Version {pendingId} on trial holds the number {trialInexact}, which this browser cannot keep exactly, so this view may show
              it rounded.
            </p>
          ) : null}
          {pending ? (
            <div className="notice tone-pending">
              Version {pending.activation.revision} is on trial until <Time value={pending.activation.deadline} /> (
              <Remaining until={pending.activation.deadline} onPassed={refresh} />
              ). Another change can go on trial once it is kept or undone.
            </div>
          ) : null}
          {overrides.reply && overrides.reply.kind !== 'ok' ? (
            <>
              <Problem reply={overrides.reply} />
              <button className="btn btn-small" type="button" onClick={overrides.refresh}>
                Retry Live Overrides
              </button>
            </>
          ) : null}
          {provisional.reply &&
          provisional.reply.kind !== 'ok' &&
          !(provisional.reply.kind === 'refused' && provisional.reply.status === 404) ? (
            <>
              <Problem reply={provisional.reply} />
              <button className="btn btn-small" type="button" onClick={provisional.refresh}>
                Retry Reading the Trial
              </button>
            </>
          ) : null}
          {profiles.reply && profiles.reply.kind !== 'ok' ? (
            <>
              <p className="hint">The gateway's TLS profiles could not be read, so service addresses cannot list them; that does not mean there are none.</p>
              <Problem reply={profiles.reply} />
              <button className="btn btn-small" type="button" onClick={profiles.refresh}>
                Retry Reading TLS Profiles
              </button>
            </>
          ) : null}
          {/* One command row: the views on the left with what each is for, and
              which version is shown, the draft's state and its actions on the
              right, so the canvas below can take the rest of the window. */}
          <DesignerBar
            can={can}
            draft={draft}
            pendingId={pendingId}
            mode={mode}
            tab={tab}
            setStageConfirm={setStageConfirm}
            setDiscardConfirm={setDiscardConfirm}
            current={current}
            served={facts?.revision}
            dirty={dirty}
            saved={saved}
            changed={changed}
            issues={issues}
            mutation={mutation}
            changeTab={changeTab}
            changeMode={changeMode}
            canStage={canStage}
            canDiscard={canDiscard}
            onConnect={editable ? connect : undefined}
          />
          {wizard && editable && document ? (
            <GuidedChange
              policy={document}
              task={wizard.task}
              api={wizard.api}
              close={() => setWizard(null)}
              apply={(next, summary) => {
                setWizard(null)
                update(next)
                setTemplateNote(`Applied to the draft: ${summary} Nothing is saved: review it, then choose Save Changes.`)
              }}
            />
          ) : null}
          {templateNote && mode === 'draft' ? (
            <p role="status" className="hint">
              {templateNote}
            </p>
          ) : null}
          {!can('manage_policy') ? (
            <p className="notice tone-neutral">
              Read-only. Editing needs the “{permissionWords.manage_policy}” permission (manage_policy).
            </p>
          ) : null}
          {unapplied ? (
            <p className="hint">
              {editable
                ? `Apply the JSON to update the draft before saving.${handoff ? ' Connect an API opens once it is applied or discarded.' : ''}`
                : 'This JSON was not applied, and the Designer is read-only now. Copy it before you discard it.'}
            </p>
          ) : null}
          {stale ? (
            <StaleNotice
              draft={draft}
              setDraft={setDraft}
              showChanges={showChanges}
              setShowChanges={setShowChanges}
              current={current}
              confirmed={confirmed}
              mutation={mutation}
            />
          ) : null}
          {phase.state === 'idle' ? unknownNotice : null}
          {mutation.pending ? null : elsewhereNotice}
          <MutationResult
            mutation={mutation}
            onRefresh={refresh}
            unknown={phase.state === 'replied' && phase.reply.kind === 'unknown' ? unknownNotice : undefined}
            success={(body) => (
              <>
                <p className="notice-title">The gateway checked it: saved as draft change {body.saved}. Nothing is active yet.</p>
                <button ref={review} className="btn" type="button" onClick={() => open('changes', { candidate: body.saved })}>
                  Preview Its Impact and Put It on Trial
                </button>
              </>
            )}
          />
          {/* Issues stand above the work, where they are seen before saving. */}
          <Issues
            issues={issues}
            onSelect={(key) => {
              select(key)
              if (tab === 'json') changeTab('canvas')
            }}
          />
          {showLive && live.length ? (
            <ul className="designer-live" aria-label="Active temporary rules">
              {live.map((override) => (
                <li key={override.id}>
                  <Badge tone={override.type === 'containment' ? 'refused' : 'pending'}>Temporary</Badge>{' '}
                  {override.type === 'containment' ? 'Restricts' : 'Allows'} {override.role ? `${override.role} · ` : ''}
                  <code>{override.operation}</code> until <Time value={override.expires_at} /> ·{' '}
                  <Remaining until={override.expires_at} onPassed={refresh} />
                </li>
              ))}
            </ul>
          ) : null}
          <div id="designer-view" role="tabpanel" aria-labelledby={`designer-tab-${tab}`}>
            {tab === 'canvas' ? (
              <div className={`designer-workspace${expanded ? ' is-expanded' : ''}`}>
                <div className="designer-canvas-area">
                  {editable && !document.apis.length ? (
                    <Empty title="This draft has no APIs yet.">
                      <p>Connect one to choose where its requests go, who may call each endpoint and how often.</p>
                      <button className="btn btn-primary" type="button" onClick={() => setWizard({ task: 'connect' })}>
                        Connect an API
                      </button>
                    </Empty>
                  ) : null}
                  <DesignerCanvas
                    policy={document}
                    editable={editable}
                    selection={chosen}
                    issues={issues}
                    overlays={live}
                    provisional={
                      mode === 'confirmed' && pending ? { revision: pending.activation.revision, changes: pending.changes } : undefined
                    }
                    refused={refused}
                    trace={tracePath}
                    expanded={expanded}
                    panelOpen={showTrace || (chosen !== null && formProps !== null)}
                    onExpand={() => setExpanded((value) => !value)}
                    onSelect={select}
                    onDelete={setDeleteKey}
                    actions={addActions}
                    tools={
                      <>
                        <button
                          className="btn btn-small"
                          type="button"
                          aria-pressed={showTrace}
                          onClick={() => setShowTrace((value) => !value)}
                        >
                          Trace
                        </button>
                        <label className="designer-option">
                          <input type="checkbox" checked={showLive} onChange={(event) => setShowLive(event.target.checked)} /> Temporary Rules
                        </label>
                        {editable ? (
                          <Templates
                            policy={document}
                            apply={(next, summary) => {
                              update(next)
                              setTemplateNote(`Template applied to the draft: ${summary} Nothing is saved: review it, then choose Save Changes.`)
                            }}
                          />
                        ) : null}
                      </>
                    }
                  />
                </div>
                {showTrace || (chosen && formProps) ? (
                  <SidePanel
                    key={edition}
                    selection={chosen}
                    setSelection={setSelection}
                    showTrace={showTrace}
                    setShowTrace={setShowTrace}
                    who={actor}
                    setWho={setWho}
                    setWhat={setWhat}
                    document={document}
                    currentOperation={currentOperation}
                    steps={steps}
                    formProps={formProps}
                  />
                ) : null}
              </div>
            ) : null}
            {tab === 'form' && formProps ? <FormView key={edition} {...formProps} actions={addActions} selection={chosen} onSelect={select} /> : null}
            {tab === 'json' ? (
              <JsonView
                draft={draft}
                pendingId={pendingId}
                mode={mode}
                json={json}
                setJson={setJson}
                jsonError={jsonError}
                setJsonError={setJsonError}
                current={current}
                editable={editable}
                limit={limit}
                inexact={shownInexact}
                applyJson={applyJson}
              />
            ) : null}
          </div>
          <SaveDialog
            draft={draft}
            stageConfirm={stageConfirm}
            setStageConfirm={setStageConfirm}
            onSubmit={begin}
            onUnknown={lost}
            changed={changed}
            mutation={mutation}
            canStage={canStage}
            setTemplateNote={setTemplateNote}
          />
          <DiscardDialog
            setDraft={setDraft}
            setJson={setJson}
            setJsonError={setJsonError}
            dropBuffers={dropBuffers}
            discardConfirm={discardConfirm}
            setDiscardConfirm={setDiscardConfirm}
            setRefused={setRefused}
            setTemplateNote={setTemplateNote}
            current={current}
            confirmed={confirmed}
            mutation={mutation}
          />
          <DeleteDialog
            selection={selection}
            setSelection={setSelection}
            setBuffers={setBuffers}
            deleteKey={deleteKey}
            setDeleteKey={setDeleteKey}
            document={document}
            update={update}
          />
        </>
      ) : null}
      {mode === 'provisional' && pendingId !== undefined && provisionalDocument.reply && provisionalDocument.reply.kind !== 'ok' ? (
        <>
          <Problem reply={provisionalDocument.reply} />
          <button type="button" className="btn" onClick={provisionalDocument.refresh}>
            Retry Reading the Version on Trial
          </button>
        </>
      ) : null}
    </ProfilesContext.Provider>
  )
}
