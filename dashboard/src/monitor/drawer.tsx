// The request drawer: one request's facts and checks over the page it was
// opened from, at that page's address plus ?ref=.

import { X } from '@phosphor-icons/react'
import { useContext, useEffect, useId, useRef } from 'react'
import type { Reply } from '../shared/api'
import type { Admin } from '../shared/http'
import { decodeList, decodePage, decodeBlockedAccount } from '../shared/decode'
import { useResource } from '../shared/hooks'
import { useLimit } from '../shared/limits'
import { Can, Navigate } from '../shared/context'
import { ViewMemory, type MemoryKey, blockHandoff, addressHandoff } from '../shared/memory'
import { useFocus } from '../shared/links'
import { Problem } from '../shared/replies'
import { keepTabInside } from '../shared/dialogs'
import { parseFullRef, refAddress } from '../app/views'
import { RequestFacts } from './facts'
import type { RequestEvent } from '../shared/wire'
import { RequestLine } from '../shared/ui'
import { decodeRequestEvent } from '../shared/wire'

// drawerMark marks a history entry whose drawer was opened over its own page,
// so Close goes back to it even after a link away and Back; a pasted or
// reloaded address has no mark.
const drawerMark = 'drawerOpened'

function marked(state: unknown): boolean {
  return typeof state === 'object' && state !== null && drawerMark in state
}

interface Found {
  event: RequestEvent | null
  // log says the Security Log was searched as well as the latest requests.
  log: boolean
}

// findRequest reads a request by its Ref from the latest requests and, for an
// administrator who may read it, then from the Security Log.
async function findRequest(admin: Admin, ref: string, history: boolean, signal: AbortSignal): Promise<Reply<Found>> {
  const recent = await admin.get(`/admin/events?ref=${ref}&limit=1`, decodePage(decodeRequestEvent), signal)
  if (recent.kind !== 'ok') return recent
  const [event] = recent.body.items
  if (event || !history) return { ...recent, body: { event: event ?? null, log: false } }
  const log = await admin.get(`/admin/security-log?ref=${ref}&limit=1`, decodePage(decodeRequestEvent), signal)
  if (log.kind !== 'ok') return log
  return { ...log, body: { event: log.body.items[0] ?? null, log: true } }
}

export function RequestDrawer({ admin }: { admin: Admin }) {
  const held = useLimit(admin, 'recent_requests')
  const searched = held === undefined ? 'the latest requests the gateway holds in memory' : `the latest ${held.toLocaleString()} requests`
  const can = useContext(Can)
  const memory = useContext(ViewMemory)
  const navigate = useContext(Navigate)
  const titleId = useId()
  const dialog = useRef<HTMLDialogElement>(null)
  const opener = useRef<Element | null>(null)
  const rawRef = useFocus('ref')
  const parsedRef = rawRef !== null ? parseFullRef(rawRef) : null
  const ref = parsedRef ?? rawRef?.toLowerCase() ?? null
  const valid = parsedRef !== null
  const history = can('read_history')
  const manage = can('manage_subjects')
  // handOff opens the Blocking page with a block dialog for value.
  const handOff = (key: MemoryKey<string>, value: string) => () => {
    memory?.set(key, value)
    navigate?.('blocking')
  }
  const found = useResource<Found>(parsedRef ? (signal) => findRequest(admin, parsedRef, history, signal) : null, [parsedRef, history])
  // The whole blocked list is read: the gateway's read of it has no paging.
  const blocked = useResource<{ items: { subject: string }[] }>(
    parsedRef && manage ? (signal) => admin.get('/admin/blocked-accounts', decodeList(decodeBlockedAccount), signal) : null,
    [parsedRef, manage],
  )

  useEffect(() => {
    const changed = (event: HashChangeEvent) => {
      const before = new URL(event.oldURL).hash
      const after = new URL(event.newURL).hash
      if (!new URLSearchParams(after.split('?')[1] ?? '').has('ref')) return
      const fromPage = !new URLSearchParams(before.split('?')[1] ?? '').has('ref') && refAddress(null, before) === refAddress(null, after)
      if (fromPage) window.history.replaceState({ [drawerMark]: true }, '')
    }
    window.addEventListener('hashchange', changed)
    return () => window.removeEventListener('hashchange', changed)
  }, [])

  const open = ref !== null
  useEffect(() => {
    const element = dialog.current
    if (!element) return
    if (open && !element.open) {
      opener.current = document.activeElement
      element.showModal()
    }
    if (!open && element.open) {
      element.close()
      // Focus returns to the row or search that opened the drawer, if it is still there.
      const back = opener.current
      opener.current = null
      if (back instanceof HTMLElement && back.isConnected) back.focus()
    }
  }, [open])

  // Back closes a drawer opened from its page; an unmarked entry has no
  // earlier entry of that page to go back to, so Close replaces it instead.
  const close = () => {
    if (marked(window.history.state)) window.history.back()
    else window.location.replace(refAddress(null))
  }

  const answer = found.reply
  const event = answer?.kind === 'ok' ? answer.body?.event : undefined
  const blockedList = blocked.reply?.kind === 'ok' ? blocked.reply.body?.items : undefined
  const isBlocked = !!event?.subject && !!blockedList?.some((b) => b.subject === event.subject)
  // A blocked list that could not be read leaves the account's state unknown, never "not blocked".
  const unread = blocked.reply && blocked.reply.kind !== 'ok' ? blocked.reply : undefined
  const title = !valid ? 'Not a Full Ref' : answer?.kind === 'ok' && answer.body ? 'No Request with This Ref' : 'Request'

  return (
    <dialog
      ref={dialog}
      className="drawer"
      aria-labelledby={titleId}
      onKeyDown={keepTabInside}
      onCancel={(e) => {
        e.preventDefault()
        close()
      }}
      onClick={(e) => {
        // A click on the backdrop beside the drawer closes it.
        if (e.target === e.currentTarget) close()
      }}
    >
      {open ? (
        <div className="drawer-panel">
          <div className="drawer-head">
            <h2 id={titleId} className={event ? 'drawer-request' : undefined}>
              {event ? <RequestLine event={event} /> : title}
            </h2>
            <button type="button" className="btn btn-small" onClick={close}>
              <X size={14} aria-hidden="true" /> Close
            </button>
          </div>
          <div className="drawer-body">
            {!valid ? (
              <p>
                <code>{ref}</code> is not a full Ref. A full Ref is 32 letters and digits, as shown in an error message or in a
                request list.
              </p>
            ) : answer && answer.kind !== 'ok' ? (
              <Problem reply={answer} />
            ) : !answer || found.loading ? (
              <p role="status" className="hint">
                Reading the request…
              </p>
            ) : event ? (
              <RequestFacts
                event={event}
                blocked={isBlocked}
                unread={unread}
                block={manage && event.subject && blockedList && !isBlocked ? handOff(blockHandoff, event.subject) : undefined}
                blockAddress={manage && event.client_address ? handOff(addressHandoff, event.client_address) : undefined}
              />
            ) : (
              <>
                <p>
                  No request has the Ref <code>{ref}</code>.
                </p>
                <p className="hint">
                  {answer.body?.log
                    ? `Searched ${searched} since the gateway started, then the Security Log files the gateway still holds. Files moved away from the gateway are not searched.`
                    : `Only ${searched} since the gateway started are searched. Older requests are in the Security Log, which needs the View History permission.`}
                </p>
              </>
            )}
          </div>
        </div>
      ) : null}
    </dialog>
  )
}
