// The impact preview: recent requests a draft change would decide differently.

import type { Unpreviewed } from '../shared/contract'
import { useState } from 'react'
import type { Admin } from '../shared/http'
import type { Reply } from '../shared/api'
import { bad, decodeArray, isRecord, nullableStr, num, ok, str, strArray, type Decoder } from '../shared/decode'
import { useQuestion } from '../shared/question'
import { Badge, TableScroll } from '../shared/ui'
import { Problem } from '../shared/replies'
import { Time } from '../shared/time'
import { reasonOf } from '../shared/checks'

// requests = previewed + identity_unknown + request_unknown. A request whose
// sign-in was never checked (refused before the token check, or a public
// operation) cannot be replayed under a policy that would check it, nor one
// whose decision needs a host, a header or a preflight's question, which the
// gateway does not keep; the gateway counts each apart.
interface Impact {
  window: { from: string; to: string; requests: number; previewed: number; identity_unknown: number; request_unknown: number }
  flips: { operation: string; subject: string | null; roles: string[]; before: string; after: string; after_code: string | null; count: number }[]
  not_previewed: string[]
}

const decodeFlip: Decoder<Impact['flips'][number]> = (raw) => {
  if (!isRecord(raw)) return bad
  const operation = str(raw.operation), before = str(raw.before), after = str(raw.after), count = num(raw.count)
  const subject = nullableStr(raw.subject), after_code = nullableStr(raw.after_code), roles = strArray(raw.roles)
  if (operation === undefined || before === undefined || after === undefined || count === undefined || !subject.ok || !after_code.ok || !roles.ok) return bad
  return ok({ operation, subject: subject.value, roles: roles.value, before, after, after_code: after_code.value, count })
}

const decodeImpact: Decoder<Impact> = (raw) => {
  if (!isRecord(raw) || !isRecord(raw.window)) return bad
  const from = str(raw.window.from), to = str(raw.window.to)
  const requests = num(raw.window.requests), previewed = num(raw.window.previewed), identity_unknown = num(raw.window.identity_unknown), request_unknown = num(raw.window.request_unknown)
  const flips = decodeArray(raw.flips, decodeFlip), not_previewed = strArray(raw.not_previewed)
  if (from === undefined || to === undefined || requests === undefined || previewed === undefined || identity_unknown === undefined || request_unknown === undefined || !flips.ok || !not_previewed.ok) return bad
  return ok({ window: { from, to, requests, previewed, identity_unknown, request_unknown }, flips: flips.value, not_previewed: not_previewed.value })
}

const notPreviewed: Record<string, string> = {
  rate: 'rate limits',
  body: 'body checks (bodies are never stored)',
  unobserved_identity: 'sign-in on requests whose token was never checked',
  unrecorded_request: 'endpoints chosen by host or header, and browser preflights',
} satisfies Record<Unpreviewed, string>

function listOf(items: string[]): string {
  return items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`
}

function noneChanged(previewed: number): string {
  if (previewed === 0) return 'No recent request could be replayed.'
  if (previewed === 1) return 'The one replayed request would not be decided differently.'
  return `None of the ${previewed.toLocaleString()} replayed requests would be decided differently.`
}

// unknownText explains the requests the preview leaves out: the gateway never
// checked their sign-in token (a public operation, or a refusal before the
// sign-in check), and this change would need to know it.
function unknownText(count: number): string {
  const requests = count === 1 ? '1 request was' : `${count.toLocaleString()} requests were`
  const which = count === 1 ? 'a public operation, or a refusal before the sign-in check' : 'public operations, or refusals before the sign-in check'
  return `${requests} decided without the gateway checking a sign-in token (${which}), so the gateway cannot tell how this change would decide ${count === 1 ? 'it' : 'them'}; ${count === 1 ? 'it is' : 'they are'} left out.`
}

// unrecordedText explains the requests left out because the gateway does not
// keep what decides them.
function unrecordedText(count: number): string {
  const requests = count === 1 ? '1 request was' : `${count.toLocaleString()} requests were`
  return `${requests} left out because the decision depends on the host, a header or what a browser preflight asked about, which the gateway does not keep.`
}

// ImpactPreview asks the gateway which recent requests a staged change would
// decide differently. The gateway's own compiler evaluates it; rate
// limits and bodies cannot be replayed and are said so.
export function ImpactPreview({ admin, candidate }: { admin: Admin; candidate: number }) {
  // The preview changes nothing, so leaving it aborts a replay still on its way.
  const question = useQuestion()
  const [reply, setReply] = useState<Reply<Impact> | null>(null)
  const [pending, setPending] = useState(false)
  async function preview() {
    setPending(true)
    const answer = await question.ask((signal) => admin.ask({ path: `/admin/candidates/${candidate}/impact` }, decodeImpact, signal))
    if (!answer) return
    setPending(false)
    setReply(answer)
  }
  const result = reply?.kind === 'ok' ? reply.body : null
  const changed = result ? result.flips.reduce((n, f) => n + f.count, 0) : 0
  const refused = result ? result.flips.filter((f) => f.after !== 'allowed').reduce((n, f) => n + f.count, 0) : 0
  const unidentified = result?.window.identity_unknown ?? 0
  const unrecorded = result?.window.request_unknown ?? 0
  const omitted = [unidentified ? unknownText(unidentified) : '', unrecorded ? unrecordedText(unrecorded) : ''].filter(Boolean).join(' ')
  return (
    <section className="impact" aria-labelledby={`impact-${candidate}`}>
      <div className="impact-head">
        <h3 id={`impact-${candidate}`}>Impact on Recent Traffic</h3>
        <button type="button" className="btn btn-small" disabled={pending} onClick={() => void preview()}>
          {pending ? 'Replaying…' : result ? 'Preview Again' : 'Preview Impact'}
        </button>
      </div>
      {result ? (
        <>
          {result.flips.length === 0 ? (
            <p className={omitted ? 'notice tone-pending' : 'notice tone-ok'}>
              <span className="notice-title">
                {omitted
                  ? noneChanged(result.window.previewed)
                  : 'No recent request would be decided differently.'}
              </span>
              {omitted ? <> {omitted}</> : null}
            </p>
          ) : (
            <>
              <p className={refused ? 'notice tone-refused' : 'notice tone-pending'}>
                <span className="notice-title">
                  {changed === 1 ? '1 recent request' : `${changed.toLocaleString()} recent requests`} would be decided differently
                  {refused ? (changed === 1 ? '; it would now be refused' : `; ${refused.toLocaleString()} of them would now be refused`) : ''}.
                </span>
                {omitted ? <> {omitted}</> : null}
              </p>
              <TableScroll label="Decisions that would change">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Endpoint</th>
                      <th scope="col">Account</th>
                      <th scope="col">Now</th>
                      <th scope="col">With This Change</th>
                      <th scope="col" className="num end">
                        Requests
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.flips.map((f) => (
                      <tr key={`${f.operation}|${f.subject ?? ''}|${f.roles.join(',')}|${f.before}|${f.after}|${f.after_code ?? ''}`}>
                        <td>
                          <code>{f.operation}</code>
                        </td>
                        <td>
                          <code>{f.subject ?? 'anyone'}</code>
                          {f.roles.length ? <span className="muted"> {f.roles.join(', ')}</span> : null}
                        </td>
                        <td>
                          <Badge tone={f.before === 'allowed' ? 'ok' : 'refused'}>{f.before === 'allowed' ? 'Allowed' : 'Refused'}</Badge>
                        </td>
                        <td>
                          <Badge tone={f.after === 'allowed' ? 'ok' : 'refused'}>{f.after === 'allowed' ? 'Allowed' : 'Refused'}</Badge>
                          {f.after_code ? <span className="muted"> {reasonOf(f.after_code)}</span> : null}
                        </td>
                        <td className="num end">{f.count.toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableScroll>
            </>
          )}
          <p className="hint">
            Replayed {result.window.previewed.toLocaleString()} of {result.window.requests.toLocaleString()} requests from <Time value={result.window.from} /> to{' '}
            <Time value={result.window.to} />. Not replayed: {listOf(result.not_previewed.map((n) => (Object.hasOwn(notPreviewed, n) ? notPreviewed[n] : n)))}.
          </p>
        </>
      ) : reply ? (
        <Problem reply={reply} />
      ) : (
        <p className="hint">Replays recent requests against this change. Read-only.</p>
      )}
    </section>
  )
}
