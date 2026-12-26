// The Blocking page: blocked accounts and accounts seen in traffic, and the
// blocked client addresses.

import { useId, useState } from 'react'
import { decodeList, decodePage, decodeBlockedAccount } from '../shared/decode'
import { useRereadWhen, useResource } from '../shared/hooks'
import { useGatewayState } from '../shared/context'
import { addressHandoff, blockHandoff } from '../shared/memory'
import { AccountLink, XRef } from '../shared/links'
import { Badge, Field, ListToolbar, matches, TableScroll, RequestLine } from '../shared/ui'
import { Confirm } from '../shared/dialogs'
import { MutationResult, Problem } from '../shared/replies'
import { PageHeader } from '../app/header'
import { ReadStamp, Time, Zone } from '../shared/time'
import type { ViewProps } from '../app/views'
import { AddressesPanel, BlockedSwitch, useAddressList, useHandoff, type Handed } from './addresses'
import { useBlockAction } from './block-action'
import { maxReasonChars, maxSubjectChars } from '../shared/contract'
import { decodeListedAccount, decodeUnblockedAccount } from './decode'
import { refusalOf } from '../shared/checks'
import { decodeRequestEvent, type RequestEvent } from '../shared/wire'

const recentLimit = 100

// BlockingView blocks and unblocks accounts instantly. A block is not a
// policy change: no trial, no rollback, and it lasts until an explicit unblock.
// Accounts recently seen in traffic, with the roles their tokens carried, are
// listed so an administrator can act on what is happening.
export function BlockingView(props: ViewProps) {
  const { admin, can } = props
  const id = useId()
  const [view, setView] = useState<'accounts' | 'addresses'>('accounts')
  const [handedAddress, setHandedAddress] = useState<Handed | null>(null)
  const list = useResource((signal) => admin.get('/admin/blocked-accounts', decodeList(decodeListedAccount), signal), [])
  const [query, setQuery] = useState('')
  const [show, setShow] = useState<'all' | 'blocked' | 'seen'>('all')
  const recent = useResource((signal) => admin.get(`/admin/events?limit=${recentLimit}`, decodePage(decodeRequestEvent), signal), [])
  const addresses = useAddressList(admin)
  // A block made elsewhere changes the gateway's status: the list is read again.
  const state = useGatewayState()
  useRereadWhen(state.version, list.refresh)
  // Refresh and the read time follow the view on show.
  const refresh = () => {
    if (view === 'addresses') {
      addresses.refresh()
      return
    }
    list.refresh()
    recent.refresh()
  }
  const stamped = view === 'addresses' ? addresses : list
  const action = useBlockAction({
    admin,
    endpoint: '/admin/blocked-accounts',
    decodeBlock: decodeBlockedAccount,
    decodeUnblock: decodeUnblockedAccount,
    onSettled: list.refresh,
  })
  const manage = can('manage_subjects')
  // The last list read counts until a newer one arrives. Before the first, no account is known to be blocked or not.
  const blockedList = list.last?.body.items ?? []
  const blocked = new Map(blockedList.map((b) => [b.subject, b]))
  useHandoff(blockHandoff, (account) => manage && action.openBlock(account))
  useHandoff(addressHandoff, (address) => {
    setView('addresses')
    setHandedAddress({ address })
  })

  // Every account the gateway knows about in one list: the blocked ones
  // first, newest block first, then the accounts seen in the latest
  // requests, newest first, with the roles and outcome of their last request.
  const seen = new Map<string, RequestEvent>()
  if (recent.reply?.kind === 'ok') for (const e of recent.reply.body.items) if (e.subject && !seen.has(e.subject)) seen.set(e.subject, e)
  const accounts = [
    ...[...blockedList].sort((a, b) => b.blocked_at.localeCompare(a.blocked_at)).map((b) => b.subject),
    ...[...seen.keys()].filter((account) => !blocked.has(account)),
  ]
  const counts = { all: accounts.length, blocked: list.last ? blocked.size : '–', seen: seen.size }
  const shown = accounts.filter((account) => {
    if (show === 'blocked' && !blocked.has(account)) return false
    if (show === 'seen' && !seen.has(account)) return false
    const b = blocked.get(account)
    const e = seen.get(account)
    return matches(query, account, b?.reason, b?.blocked_by, ...(e?.roles ?? []), e ? `${e.method} ${e.path}` : undefined)
  })
  const filters: ['all' | 'blocked' | 'seen', string][] = [
    ['all', 'All'],
    ['blocked', 'Blocked'],
    ['seen', 'Recently Seen'],
  ]

  return (
    <>
      <PageHeader title="Blocking" lede="Block or unblock accounts and client addresses at once. An account block applies at every endpoint that needs a sign-in, an address block at every endpoint.">
        <ReadStamp okAt={stamped.last?.at ?? null} failed={stamped.failed} loading={stamped.loading} onRefresh={refresh} />
        {manage && view === 'accounts' ? (
          <button type="button" className="btn btn-primary btn-small" onClick={() => action.openBlock()}>
            Block an Account
          </button>
        ) : null}
      </PageHeader>
      <BlockedSwitch
        view={view}
        onView={(next) => {
          setView(next)
          setHandedAddress(null)
          // A temporary block that ended changes no status: entering the view reads the list again.
          if (next === 'addresses') addresses.refresh()
        }}
      />
      {view === 'addresses' ? <AddressesPanel {...props} handed={handedAddress} list={addresses} /> : null}
      {view === 'accounts' && list.reply && list.reply.kind !== 'ok' ? <Problem reply={list.reply} /> : null}
      {view === 'accounts' && recent.reply && recent.reply.kind !== 'ok' ? <Problem reply={recent.reply} /> : null}
      <MutationResult
        mutation={action.block}
        onRefresh={list.refresh}
        success={(b) => (
          <p className="notice-title">
            <code>{b.subject}</code> was blocked: every endpoint that needs a sign-in refuses it until it is unblocked
          </p>
        )}
      />
      <MutationResult
        mutation={action.unblock}
        onRefresh={list.refresh}
        success={(u) => (
          <>
            <p className="notice-title">
              <code>{u.subject}</code> was unblocked and can use Fetch again
            </p>
            <p>Access is again limited to what its token roles and the policy allow.</p>
          </>
        )}
      />
      <section className="section card" aria-labelledby={`${id}-list`} hidden={view !== 'accounts'}>
        <h2 id={`${id}-list`} className="visually-hidden">
          Accounts
        </h2>
        <div className="card-head card-head-pad accounts-head">
          <div className="segmented" role="group" aria-label="Show">
            {filters.map(([value, label]) => (
              <button key={value} type="button" className="btn" aria-pressed={show === value} onClick={() => setShow(value)}>
                {label} <span className="segmented-count">{counts[value]}</span>
              </button>
            ))}
          </div>
          <ListToolbar label="Filter accounts" query={query} onQuery={setQuery} shown={shown.length} total={accounts.length} noun={['account', 'accounts']} />
        </div>
        <div className="card-body">
          {list.reply?.kind === 'ok' && recent.reply?.kind === 'ok' && accounts.length === 0 ? (
            <p className="hint card-empty">No account is blocked, and no signed-in request was seen recently.</p>
          ) : accounts.length > 0 && shown.length === 0 ? (
            <p className="hint card-empty">No account matches.</p>
          ) : null}
          {shown.length > 0 ? (
            <TableScroll label="Account List">
              <table className="accounts-table">
                <thead>
                  <tr>
                    <th scope="col">Account</th>
                    <th scope="col">Status</th>
                    <th scope="col">Roles</th>
                    <th scope="col">Last Request</th>
                    <th scope="col">
                      Seen (<Zone />)
                    </th>
                    {manage ? (
                      <th scope="col">
                        <span className="visually-hidden">Actions</span>
                      </th>
                    ) : null}
                  </tr>
                </thead>
                <tbody>
                  {shown.map((account) => {
                    const b = blocked.get(account)
                    const e = seen.get(account)
                    return (
                      <tr key={account}>
                        <td>
                          <AccountLink account={account}>
                            <code>{account}</code>
                          </AccountLink>
                          {b ? (
                            <span className="cell-sub">
                              {b.reason} · by {b.blocked_by} · <Time value={b.blocked_at} />
                            </span>
                          ) : null}
                        </td>
                        <td>
                          {b ? <Badge tone="refused">Blocked</Badge> : list.last ? <Badge tone="ok">Active</Badge> : <Badge tone="neutral">Not Known</Badge>}
                        </td>
                        <td>
                          {e ? (
                            e.roles.length ? (
                              <span className="chips">
                                {e.roles.map((role) => (
                                  <XRef key={role} view="versions" focus={{ role }}>
                                    <span className="chip">{role}</span>
                                  </XRef>
                                ))}
                              </span>
                            ) : (
                              <span className="muted">None the policy defines</span>
                            )
                          ) : (
                            <span className="muted">—</span>
                          )}
                        </td>
                        <td>
                          {e ? (
                            <>
                              <RequestLine event={e} className="soft" />
                              <span className={`cell-sub ${e.decision === 'allowed' ? '' : 'refused-word'}`}>
                                {e.decision === 'allowed' ? 'Allowed' : e.decision === 'unknown' ? 'Unknown (Unclean Stop)' : refusalOf(e)}
                              </span>
                            </>
                          ) : (
                            <span className="muted">Not in the latest {recentLimit} requests</span>
                          )}
                        </td>
                        <td className="nowrap muted">{e ? <Time value={e.time} compact /> : '—'}</td>
                        {manage ? (
                          <td className="row-actions">
                            {b ? (
                              <button type="button" className="btn btn-small" onClick={() => action.setConfirming({ target: account, etag: b.etag })} disabled={action.unblock.pending}>
                                Unblock
                                <span className="visually-hidden"> {account}</span>
                              </button>
                            ) : (
                              <button type="button" className="btn btn-small" onClick={() => action.openBlock(account)}>
                                Block…
                                <span className="visually-hidden"> {account}</span>
                              </button>
                            )}
                          </td>
                        ) : null}
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </TableScroll>
          ) : null}
        </div>
      </section>
      {manage ? (
        <Confirm
          open={action.blocking}
          title="Block an Account"
          confirmLabel="Block Now"
          danger
          disabled={action.block.pending || !action.target.trim() || !action.reason.trim()}
          onCancel={() => action.setBlocking(false)}
          onConfirm={() => action.submitBlock(action.target)}
        >
          <p>Every endpoint that needs a sign-in refuses this account at once, until it is unblocked.</p>
          <p className="hint">A public endpoint does not check who is calling, so it still answers. To stop those requests too, block the client address.</p>
          <Field id={`${id}-subject`} label="Account ID" hint="As shown in requests, for example cust-002.">
            <input
              id={`${id}-subject`}
              className="input mono"
              value={action.target}
              onChange={(e) => action.setTarget(e.target.value)}
              maxLength={maxSubjectChars}
              spellCheck={false}
              autoComplete="off"
              aria-describedby={`${id}-subject-hint`}
            />
          </Field>
          <Field id={`${id}-reason`} label="Reason" hint="Recorded in the history with your name.">
            <input
              id={`${id}-reason`}
              className="input"
              value={action.reason}
              onChange={(e) => action.setReason(e.target.value)}
              maxLength={maxReasonChars}
              aria-describedby={`${id}-reason-hint`}
            />
          </Field>
        </Confirm>
      ) : null}
      <Confirm
        open={action.confirming !== null}
        title="Unblock this account?"
        confirmLabel="Unblock"
        onCancel={() => action.setConfirming(null)}
        onConfirm={action.confirmUnblock}
      >
        <p>
          <code>{action.confirming?.target}</code> can use Fetch again at once, with whatever roles its token carries and the policy allows.
        </p>
      </Confirm>
    </>
  )
}
