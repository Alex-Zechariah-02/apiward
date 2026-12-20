// The Addresses view of the Blocking page: client address ranges the
// gateway refuses at once, before any other check, with no policy change.

import { maxExpiryMs, minExpiryMs } from '../shared/contract'
import { useContext, useEffect, useEffectEvent, useId, useState } from 'react'
import { decodeList } from '../shared/decode'
import { useRereadWhen, useResource } from '../shared/hooks'
import { useGatewayState } from '../shared/context'
import { memoryKey, ViewMemory, type MemoryKey } from '../shared/memory'
import { Badge, Field, TableScroll } from '../shared/ui'
import { Confirm } from '../shared/dialogs'
import { MutationResult, Problem } from '../shared/replies'
import { gatewayNow, Time, Zone } from '../shared/time'
import type { ViewProps } from '../app/views'
import { useBlockAction } from './block-action'
import { maxReasonChars } from '../shared/contract'
import { decodeBlockedAddress, decodeListedAddress, decodeUnblockedAddress } from './decode'

// addressHandoff is the page memory's key for an address another page asks
// to block; the Blocking page then opens this view and its block dialog.
export const addressHandoff = memoryKey<string>('block-address')

// 43 characters hold the longest range, an IPv6 address with /128 (39 + 4).
const maxRangeChars = 43

type ExpiryChoice = 'never' | '1h' | '24h' | '7d' | 'custom'

// Shortcut expiries give a block an end without typing a date; Custom takes
// any time the gateway accepts (minExpiryMs to maxExpiryMs ahead).
const expiries: { value: ExpiryChoice; label: string; aheadMs?: number }[] = [
  { value: 'never', label: 'Never' },
  { value: '1h', label: '1 Hour', aheadMs: 60 * 60_000 },
  { value: '24h', label: '24 Hours', aheadMs: 24 * 60 * 60_000 },
  { value: '7d', label: '7 Days', aheadMs: 7 * 24 * 60 * 60_000 },
  { value: 'custom', label: 'Custom' },
]

function isExpiryChoice(value: string): value is ExpiryChoice {
  return expiries.some((option) => option.value === value)
}

function resolveExpiry(choice: ExpiryChoice, until: string): { ok: true; expiresAt?: string } | { ok: false } {
  if (choice === 'never') return { ok: true }
  if (choice === 'custom') {
    if (!until) return { ok: false }
    const date = new Date(until)
    return Number.isNaN(date.getTime()) ? { ok: false } : { ok: true, expiresAt: date.toISOString() }
  }
  const ahead = expiries.find((option) => option.value === choice)?.aheadMs
  return ahead !== undefined ? { ok: true, expiresAt: new Date(Date.now() + ahead).toISOString() } : { ok: false }
}

// asRange turns a single address into its one-address range; anything else
// is sent as typed, and the gateway decides whether it is a valid range.
export function asRange(text: string): string {
  const value = text.trim()
  if (!value || value.includes('/')) return value
  return value.includes(':') ? `${value}/128` : `${value}/32`
}

// useHandoff takes a value another page left under key in the page memory,
// when the Blocking page opens and whenever its address changes: a request
// drawer over this page hands off without the page being opened again.
export function useHandoff(key: MemoryKey<string>, take: (value: string) => void) {
  const memory = useContext(ViewMemory)
  const taken = useEffectEvent(take)
  useEffect(() => {
    const read = () => {
      const value = memory?.get(key)
      memory?.delete(key)
      if (value !== undefined) taken(value)
    }
    read()
    window.addEventListener('hashchange', read)
    return () => window.removeEventListener('hashchange', read)
  }, [memory, key])
}

// BlockedSwitch chooses what the Blocking page lists: accounts or addresses.
export function BlockedSwitch({ view, onView }: { view: 'accounts' | 'addresses'; onView: (view: 'accounts' | 'addresses') => void }) {
  return (
    <div className="segmented page-switch" role="group" aria-label="Show Blocked">
      <button type="button" className="btn" aria-pressed={view === 'accounts'} onClick={() => onView('accounts')}>
        Accounts
      </button>
      <button type="button" className="btn" aria-pressed={view === 'addresses'} onClick={() => onView('addresses')}>
        Addresses
      </button>
    </div>
  )
}

// expiryMarginMs lets the gateway's clock pass a block's expiry before the reread.
const expiryMarginMs = 1000
// maxWaitMs is the longest wait setTimeout keeps; a later expiry is waited for in steps.
const maxWaitMs = 2_147_483_647

// Handed is an address another page asked to block: a new object for each
// handover, so handing the same address over twice opens the dialog twice.
export type Handed = { address: string }

// useAddressList reads the blocked addresses. The Blocking page owns the
// read, so its Refresh and read time cover this view. A block made elsewhere
// changes the gateway's status, and the list is read again, also while hidden.
export function useAddressList(admin: ViewProps['admin']) {
  const list = useResource((signal) => admin.get('/admin/blocked-addresses', decodeList(decodeListedAddress), signal), [])
  const state = useGatewayState()
  useRereadWhen(state.version, list.refresh)
  // A temporary block that ends changes no status: the list is read again
  // just after the earliest expiry it shows.
  const read = list.last
  useEffect(() => {
    const ends = read?.body.items.flatMap((entry) => (entry.expires_at ? [Date.parse(entry.expires_at)] : [])).filter(Number.isFinite) ?? []
    if (ends.length === 0) return
    const wait = Math.min(Math.max(0, Math.min(...ends) - gatewayNow(read)) + expiryMarginMs, maxWaitMs)
    const timer = window.setTimeout(list.refresh, wait)
    return () => window.clearTimeout(timer)
  }, [read, list.refresh])
  return list
}

// AddressesPanel lists the blocked addresses. handed opens its block dialog
// once; the Blocking page forgets it when the view changes, so coming back to
// this panel does not open the dialog again.
export function AddressesPanel({ admin, can, handed, list }: ViewProps & { handed: Handed | null; list: ReturnType<typeof useAddressList> }) {
  const id = useId()
  const action = useBlockAction({
    admin,
    endpoint: '/admin/blocked-addresses',
    decodeBlock: decodeBlockedAddress,
    decodeUnblock: decodeUnblockedAddress,
    onSettled: list.refresh,
  })
  const manage = can('manage_subjects')
  const [expiry, setExpiry] = useState<ExpiryChoice>('never')
  const [until, setUntil] = useState('')
  const items = list.reply?.kind === 'ok' ? list.reply.body.items : []
  const openBlock = (value = '') => {
    setExpiry('never')
    setUntil('')
    action.openBlock(value)
  }
  const [took, setTook] = useState<Handed | null>(null)
  if (handed && handed !== took) {
    setTook(handed)
    if (manage) openBlock(handed.address)
  }
  const resolved = resolveExpiry(expiry, until)
  const submit = () => {
    if (!resolved.ok) return
    action.submitBlock(asRange(action.target), resolved.expiresAt ? { expires_at: resolved.expiresAt } : undefined)
  }

  return (
    <>
      {list.reply && list.reply.kind !== 'ok' ? <Problem reply={list.reply} /> : null}
      <MutationResult
        mutation={action.block}
        onRefresh={list.refresh}
        success={(b) => (
          <p className="notice-title">
            <code>{b.range}</code> is blocked: its requests are refused at every endpoint from now on
          </p>
        )}
      />
      <MutationResult
        mutation={action.unblock}
        onRefresh={list.refresh}
        success={(u) => (
          <p className="notice-title">
            <code>{u.range}</code> is unblocked; its requests are checked as usual again
          </p>
        )}
      />
      <section className="section card" aria-labelledby={`${id}-list`}>
        <div className="card-head card-head-pad accounts-head">
          <h2 id={`${id}-list`}>Blocked Addresses</h2>
          {manage ? (
            <button type="button" className="btn btn-primary btn-small" onClick={() => openBlock()}>
              Block an Address
            </button>
          ) : null}
        </div>
        <div className="card-body">
          {list.reply?.kind === 'ok' && items.length === 0 ? (
            <p className="hint card-empty">No address is blocked. Block one from here or from a request's client address.</p>
          ) : null}
          {items.length > 0 ? (
            <TableScroll label="Blocked Address List">
              <table className="accounts-table">
                <thead>
                  <tr>
                    <th scope="col">Range</th>
                    <th scope="col">Reason</th>
                    <th scope="col">Blocked By</th>
                    <th scope="col">
                      Blocked At (<Zone />)
                    </th>
                    <th scope="col">Expires</th>
                    {manage ? (
                      <th scope="col">
                        <span className="visually-hidden">Actions</span>
                      </th>
                    ) : null}
                  </tr>
                </thead>
                <tbody>
                  {items.map((entry) => (
                    <tr key={entry.range}>
                      <td>
                        <code>{entry.range}</code>
                      </td>
                      <td>{entry.reason}</td>
                      <td>{entry.blocked_by}</td>
                      <td className="nowrap muted">
                        <Time value={entry.blocked_at} compact />
                      </td>
                      <td className="nowrap">{entry.expires_at ? <Time value={entry.expires_at} compact /> : <Badge tone="refused">Never</Badge>}</td>
                      {manage ? (
                        <td className="row-actions">
                          <button type="button" className="btn btn-small" onClick={() => action.setConfirming({ target: entry.range, etag: entry.etag })} disabled={action.unblock.pending}>
                            Unblock
                            <span className="visually-hidden"> {entry.range}</span>
                          </button>
                        </td>
                      ) : null}
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableScroll>
          ) : null}
        </div>
      </section>
      {manage ? (
        <Confirm
          open={action.blocking}
          title="Block an Address"
          confirmLabel="Block Now"
          danger
          disabled={action.block.pending || !action.target.trim() || !action.reason.trim() || !resolved.ok}
          onCancel={() => action.setBlocking(false)}
          onConfirm={submit}
        >
          <p>Every request from this address or range is refused at once, at every endpoint, until it is unblocked or expires.</p>
          <Field id={`${id}-address`} label="Address or Range" hint="For example 203.0.113.7 or 203.0.113.0/24.">
            <input id={`${id}-address`} className="input mono" value={action.target} onChange={(e) => action.setTarget(e.target.value)} maxLength={maxRangeChars}
              spellCheck={false} autoComplete="off" aria-describedby={`${id}-address-hint`} />
          </Field>
          <Field id={`${id}-reason`} label="Reason" hint="Recorded in the history with your name.">
            <input id={`${id}-reason`} className="input" value={action.reason} onChange={(e) => action.setReason(e.target.value)} maxLength={maxReasonChars}
              aria-describedby={`${id}-reason-hint`} />
          </Field>
          <Field id={`${id}-expiry`} label="Expires">
            <select
              id={`${id}-expiry`}
              className="input"
              value={expiry}
              onChange={(e) => {
                if (isExpiryChoice(e.target.value)) setExpiry(e.target.value)
              }}
            >
              {expiries.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </Field>
          {expiry === 'custom' ? (
            <Field id={`${id}-until`} label="Expires At" hint={`Your local time; between ${minExpiryMs / 60_000} minute and ${maxExpiryMs / 86_400_000} days from now.`}>
              <input id={`${id}-until`} className="input" type="datetime-local" value={until} onChange={(e) => setUntil(e.target.value)}
                aria-describedby={`${id}-until-hint`} />
            </Field>
          ) : null}
        </Confirm>
      ) : null}
      <Confirm
        open={action.confirming !== null}
        title="Unblock this address?"
        confirmLabel="Unblock"
        onCancel={() => action.setConfirming(null)}
        onConfirm={action.confirmUnblock}
      >
        <p>
          Requests from <code>{action.confirming?.target}</code> are checked as usual again at once.
        </p>
      </Confirm>
    </>
  )
}
