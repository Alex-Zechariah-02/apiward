// Connect an API's input: one endpoint row and the checks of each field's form.
// Whether the policy is valid stays the gateway compiler's answer on saving.

import { maxIDChars } from '../../shared/contract'
import type { Policy, Upstream } from '../../shared/api'
import { jsonProblem } from '../../shared/json'
import type { NewEndpoint } from './edits'
import { closedBodySchema, startRate, withBody } from './model'

export function wholeNumber(text: string): number | null {
  // At least 1, as a count or window of 0 makes no limit; the gateway checks the upper bounds on save.
  const value = Number(text)
  return text.trim() !== '' && Number.isInteger(value) && value >= 1 ? value : null
}

export interface Row {
  key: number
  method: string
  target: string
  // id is null until typed; until then it follows the API and the path.
  id: string | null
  open: boolean
  roles: string[]
  count: string
  seconds: string
  checked: boolean
  bytes: string
  schema: string
}

// A body schema starts closed: an empty object, so nothing is accepted until members are declared.
const starter = JSON.stringify(closedBodySchema, null, 2)

// A new row starts like an endpoint added elsewhere: GET, sign-in required, the start rate; 4 KiB for a body.
export function blank(key: number): Row {
  const count = String(startRate.count)
  const seconds = String(startRate.window_seconds)
  return { key, method: 'GET', target: '', id: null, open: false, roles: [], count, seconds, checked: false, bytes: '4096', schema: starter }
}

// suggestedId names an endpoint after its API and the path's last fixed part.
export function suggestedId(api: string, target: string): string {
  const segment =
    target
      .split('/')
      .filter((part) => part && !part.startsWith('{') && part !== '*')
      .pop() ?? ''
  return segment ? `${api}.${segment}` : ''
}

// rowId is the row's endpoint ID: the one typed, or the suggested one.
export function rowId(api: string, row: Row): string {
  return row.id ?? suggestedId(api, row.target)
}

export function writes(row: Row): boolean {
  return withBody.has(row.method)
}

// Policy IDs are letters and digits, with dots, hyphens and underscores after the first.
const idForm = /^[A-Za-z0-9][A-Za-z0-9._-]*$/

export function idProblem(id: string, taken: string | undefined): string | undefined {
  if (!id) return 'Enter an ID.'
  // 64 characters is the gateway's own ID limit; checking it here saves a refused save.
  if (id.length > maxIDChars) return `Use at most ${maxIDChars} characters.`
  if (!idForm.test(id)) return 'Use letters, digits, dots, hyphens and underscores, starting with a letter or digit.'
  return taken
}

// addressProblem checks the form of a service address: host:port on this
// computer, or an http or https URL ending at the host and port. Which
// addresses are allowed stays the gateway's answer on saving.
export function addressProblem(address: string): string | undefined {
  const url = /^https?:\/\/(\[[0-9A-Fa-f:.]+\]|[a-z0-9.-]+)(:(\d{1,5}))?\/?$/.exec(address)
  const dial = /^(\[[0-9A-Fa-f:.]+\]|[^\s:[\]/]+):(\d{1,5})$/.exec(address)
  const port = url ? Number(url[3] ?? 1) : Number(dial?.[2])
  if ((url || dial) && port >= 1 && port <= 65535) return undefined
  return 'Enter host:port, such as 127.0.0.1:9600, or a URL such as https://orders.internal:8443.'
}

// upstreamFrom writes a service address in the form its text names: a URL
// with its TLS settings (https only), or a dial address.
export function upstreamFrom(id: string, address: string, transport: Pick<Upstream, 'tls' | 'host'>): Upstream {
  if (!address.includes('://')) return { id, dial: address }
  if (!address.startsWith('https://')) return { id, url: address }
  return { id, url: address, ...(transport.tls ? { tls: transport.tls } : {}), ...(transport.host ? { host: transport.host } : {}) }
}

export function pathProblem(target: string): string | undefined {
  // Two quick mistakes caught before saving; the gateway's compiler checks the full path form.
  if (!target.startsWith('/')) return 'Enter a path starting with /.'
  if (/\s/.test(target)) return 'A path cannot contain spaces.'
  return undefined
}

export function countProblem(text: string): string | undefined {
  return wholeNumber(text) ? undefined : 'Enter a whole number of at least 1.'
}

// schemaValue reads a schema's text as one JSON object, or null; its rules are the gateway's to check.
function schemaValue(text: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(text)
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return null
    if (jsonProblem(text)) return null
    return value as Record<string, unknown>
  } catch {
    return null
  }
}

const schemaProblem = 'Enter well-formed JSON: one object, such as {"type": "object"}.'

function schemaError(text: string): string | undefined {
  try {
    const value: unknown = JSON.parse(text)
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return schemaProblem
    return jsonProblem(text)
  } catch {
    return schemaProblem
  }
}

// rowErrors names each field of one row whose form is wrong, keyed by field.
export function rowErrors(policy: Policy, api: string, rows: Row[], index: number): Record<string, string | undefined> {
  const row = rows[index]
  const id = rowId(api, row)
  const repeated = rows.slice(0, index).some((other) => rowId(api, other) === id)
  const taken = policy.operations.some((operation) => operation.id === id)
    ? 'This draft already has an endpoint with this ID.'
    : repeated
      ? 'Another endpoint in this flow has this ID.'
      : undefined
  return {
    target: pathProblem(row.target),
    id: idProblem(id, taken),
    count: countProblem(row.count),
    seconds: countProblem(row.seconds),
    bytes: row.checked && writes(row) ? countProblem(row.bytes) : undefined,
    schema: row.checked && writes(row) ? schemaError(row.schema) : undefined,
  }
}

// endpoints turns rows whose fields all passed their checks into the draft's new endpoints.
export function endpoints(api: string, rows: Row[]): NewEndpoint[] {
  return rows.map((row) => {
    const schema = row.checked && writes(row) ? schemaValue(row.schema) : null
    return {
      id: rowId(api, row),
      api,
      method: row.method,
      target: row.target,
      open: row.open,
      roles: row.open ? [] : row.roles,
      count: Number(row.count),
      windowSeconds: Number(row.seconds),
      body: schema ? { max_bytes: Number(row.bytes), schema } : undefined,
    }
  })
}
