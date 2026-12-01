// The request drawer: one request's facts and checks over the page it was
// opened from, at that page's address plus ?ref=.

import { X } from '@phosphor-icons/react'
import { useContext, useEffect, useId, useRef } from 'react'
import type { Reply } from '../shared/api'
import type { Admin } from '../shared/http'
import { decodeList, decodePage } from '../shared/decode'
import { Can, Navigate, useResource } from '../shared/hooks'
import { ViewMemory, type MemoryKey } from '../shared/memory'
import { useFocus } from '../shared/links'
import { Problem } from '../shared/replies'
import { keepTabInside } from '../shared/dialogs'
import { refAddress } from '../app/views'
import { blockHandoff } from '../access/blocking'
import { addressHandoff } from '../access/addresses'
import { decodeBlockedAccount } from '../access/decode'
import { decodeRequestEvent } from './decode'
import { RequestLine, type RequestEvent } from './requests'
import { RequestFacts } from './facts'

// A Ref is the gateway's request ID, 32 lowercase hex characters; anything else is never sent as a query.
const fullRef = /^[0-9a-f]{32}$/

interface Found {
  event: RequestEvent | null
  // log says the Security Log was searched as well as the latest requests.
  log: boolean
}

const nothing: Reply<null> = { kind: 'ok', status: 200, body: null, etag: null }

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
  const can = useContext(Can)
  const memory = useContext(ViewMemory)
  const navigate = useContext(Navigate)
  const titleId = useId()
  const dialog = useRef<HTMLDialogElement>(null)
  const opener = useRef<Element | null>(null)
  // Back closes a drawer opened from its page; a pasted or reloaded address
  // has no earlier entry to go back to, so Close replaces it instead.
  const pushed = useRef(false)
  const ref = useFocus('ref')?.toLowerCase() ?? null
  const valid = ref !== null && fullRef.test(ref)
  const history = can('read_history')
  const manage = can('manage_subjects')
  // handOff opens the Blocking page with a block dialog for value.
  const handOff = (key: MemoryKey<string>, value: string) => () => {
    memory?.set(key, value)
    navigate?.('blocking')
  }
  const found = useResource<Found | null>((signal) => (valid ? findRequest(admin, ref, history, signal) : Promise.resolve(nothing)), [ref, history])
  // The whole blocked list is read: the gateway's read of it has no paging.
  const blocked = useResource<{ items: { subject: string }[] } | null>(
    (signal) => (valid && manage ? admin.get('/admin/blocked-accounts', decodeList(decodeBlockedAccount), signal) : Promise.resolve(nothing)),
    [ref, manage],
  )

  useEffect(() => {
    const changed = (event: HashChangeEvent) => {
      const before = new URL(event.oldURL).hash
      const after = new URL(event.newURL).hash
      if (!new URLSearchParams(after.split('?')[1] ?? '').has('ref')) return
      pushed.current = !new URLSearchParams(before.split('?')[1] ?? '').has('ref') && refAddress(null, before) === refAddress(null, after)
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

  const close = () => {
    if (pushed.current) {
      pushed.current = false
      window.history.back()
    } else window.location.replace(refAddress(null))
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
                    ? 'Searched the latest 10,000 requests since the gateway started, then the Security Log files the gateway still holds. Files moved away from the gateway are not searched.'
                    : 'Only the latest 10,000 requests since the gateway started are searched. Older requests are in the Security Log, which needs the View History permission.'}
                </p>
              </>
            )}
          </div>
        </div>
      ) : null}
    </dialog>
  )
}
