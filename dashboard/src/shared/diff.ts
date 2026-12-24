import type { Operation, Policy } from './api'
import type { ApiEntry, When } from './rules'

// Differences between two policy documents, computed in the browser to help
// an administrator review a candidate or an earlier revision. It is a reading
// aid only: the gateway validates every document with its own compiler and
// reports the controls it changes once a candidate is provisional.

export interface Change {
  kind: 'added' | 'changed' | 'removed'
  // section is the document's list the item belongs to, and id its name
  // there (a permission is named "ROLE → operation"); empty for the
  // document's own fields.
  section: string
  id: string
  // text names the item, as "section: kind name", with the section in plain
  // words; details keep the document's own member names.
  text: string
  // details list the members that differ, for a changed item.
  details: string[]
}

type Item = Record<string, unknown>

const sections = ['upstreams', 'apis', 'operations', 'roles', 'permits'] as const
const sectionNames: Record<(typeof sections)[number], string> = {
  upstreams: 'service addresses',
  apis: 'APIs',
  operations: 'endpoints',
  roles: 'roles',
  permits: 'permissions',
}

// canonical writes a JSON value with object members sorted, so the order in
// which a document was written never shows as a difference.
export function canonical(value: unknown): string {
  return JSON.stringify(value, (_, v: unknown) =>
    v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1))) : v,
  )
}

// canonicalPolicy returns a copy in the gateway's canonical form
// (policy.Canonical): lists whose order carries no meaning are sorted and
// header names take their canonical case, so reordering never shows as a change.
// e2e/canonical.spec.ts checks it against the gateway's own output.
export function canonicalPolicy(policy: Policy): Policy {
  return {
    ...policy,
    upstreams: [...policy.upstreams].sort((a, b) => byText(a.id, b.id)),
    apis: policy.apis.map(canonicalApi).sort((a, b) => byText(a.id, b.id)),
    roles: [...policy.roles].sort((a, b) => byText(a.id, b.id)),
    permits: [...policy.permits].sort((a, b) => byText(a.role, b.role) || byText(a.operation, b.operation)),
    operations: policy.operations
      .map(canonicalOperation)
      .sort((a, b) => byText(a.api, b.api) || byText(a.target, b.target) || methodRank(a.method) - methodRank(b.method) || byText(a.id, b.id)),
  }
}

function byText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}

// methodRank is the gateway's method order (the OpenAPI order), unknown methods last.
const methodOrder = ['GET', 'PUT', 'POST', 'DELETE', 'OPTIONS', 'HEAD', 'PATCH']
function methodRank(method: string): number {
  const rank = methodOrder.indexOf(method)
  return rank < 0 ? methodOrder.length : rank
}

function canonicalApi(api: ApiEntry): ApiEntry {
  const out: ApiEntry = { ...api }
  if (api.cors) {
    out.cors = { ...api.cors, origins: [...api.cors.origins].sort(), methods: [...api.cors.methods].sort() }
    if (api.cors.headers) out.cors.headers = headerNames(api.cors.headers)
    if (api.cors.expose) out.cors.expose = headerNames(api.cors.expose)
  }
  if (api.response_headers?.remove) out.response_headers = { ...api.response_headers, remove: headerNames(api.response_headers.remove) }
  if (api.allow_addresses) out.allow_addresses = [...api.allow_addresses].sort()
  return out
}

function canonicalOperation(operation: Operation): Operation {
  const out: Operation = { ...operation }
  if (operation.when) out.when = canonicalWhen(operation.when)
  if (operation.headers !== undefined) out.headers = sortRequired(operation.headers)
  if (operation.body) out.body = { ...operation.body, schema: sortRequired(operation.body.schema) }
  return out
}

function canonicalWhen(when: When): When {
  const headers = (when.headers ?? []).map((h) => ({ name: headerKey(h.name), value: h.value }))
  headers.sort((a, b) => byText(a.name, b.name) || byText(a.value, b.value))
  const hosts = [...(when.hosts ?? [])].sort()
  // The gateway omits an empty list (omitempty), so an empty one is left out here too.
  return { ...(hosts.length ? { hosts } : {}), ...(headers.length ? { headers } : {}) }
}

function headerNames(names: string[]): string[] {
  return names.map(headerKey).sort()
}

// headerKey mirrors Go's http.CanonicalHeaderKey: a name with a character
// outside the header token set stays as written.
function headerKey(name: string): string {
  if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) return name
  return name.toLowerCase().replace(/(^|-)([a-z])/g, (_, dash: string, letter: string) => dash + letter.toUpperCase())
}

// sortRequired sorts "required" lists along schema positions only
// (properties and items), as the gateway does; data inside enum values keeps its order.
function sortRequired(schema: unknown): unknown {
  if (!isObject(schema)) return schema
  const out: Item = { ...schema }
  const required = schema.required
  if (Array.isArray(required) && required.every((name) => typeof name === 'string')) out.required = [...required].sort()
  if (isObject(schema.properties)) {
    out.properties = Object.fromEntries(Object.entries(schema.properties).map(([name, value]) => [name, sortRequired(value)]))
  }
  if (schema.items !== undefined) out.items = sortRequired(schema.items)
  return out
}

function isObject(value: unknown): value is Item {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function shown(value: unknown): string {
  if (value === undefined) return 'none'
  if (Array.isArray(value) && value.every((v) => typeof v === 'string')) return value.length > 0 ? value.join(', ') : 'none'
  const text = canonical(value)
  // 80 characters keep a change on one line; a longer value is cut with an ellipsis.
  return text.length > 80 ? `${text.slice(0, 77)}…` : text
}

// members lists the members of two versions of one item that differ, with
// nested objects such as a rate rule or a schema followed member by member.
function members(before: Item, after: Item, path = '', depth = 0): string[] {
  const names = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort()
  const lines: string[] = []
  for (const name of names) {
    // Only own members: a module or schema member may be called constructor, which every object inherits.
    const old = Object.hasOwn(before, name) ? before[name] : undefined
    const now = Object.hasOwn(after, name) ? after[name] : undefined
    if (canonical(old) === canonical(now)) continue
    const where = `${path}${name}`
    // Four levels reach a schema's members; deeper changes show as one changed value.
    if (isObject(old) && isObject(now) && depth < 4) {
      lines.push(...members(old, now, `${where}.`, depth + 1))
    } else if (old === undefined) {
      lines.push(`${where} added: ${shown(now)}`)
    } else if (now === undefined) {
      lines.push(`${where} removed (was ${shown(old)})`)
    } else {
      lines.push(`${where}: ${shown(old)} → ${shown(now)}`)
    }
  }
  return lines
}

function sectionItems(policy: Policy, section: (typeof sections)[number]): Item[] {
  return (policy[section] ?? []).map((entry) => Object.fromEntries(Object.entries(entry)))
}

export function differences(original: Policy, edited: Policy): Change[] {
  const before = canonicalPolicy(original)
  const after = canonicalPolicy(edited)
  const changes: Change[] = []
  for (const section of sections) {
    const name = (item: Item) => (section === 'permits' ? `${item.role} → ${item.operation}` : String(item.id))
    const old = new Map(sectionItems(before, section).map((item) => [name(item), item]))
    const now = new Map(sectionItems(after, section).map((item) => [name(item), item]))
    for (const [id, item] of now) {
      const previous = old.get(id)
      if (!previous) {
        changes.push({ kind: 'added', section, id, text: `${sectionNames[section]}: added ${id}`, details: [] })
      } else if (canonical(previous) !== canonical(item)) {
        changes.push({ kind: 'changed', section, id, text: `${sectionNames[section]}: changed ${id}`, details: members(previous, item) })
      }
    }
    for (const id of old.keys()) {
      if (!now.has(id)) changes.push({ kind: 'removed', section, id, text: `${sectionNames[section]}: removed ${id}`, details: [] })
    }
  }
  if (before.profile !== after.profile || before.schema_version !== after.schema_version) {
    changes.push({
      kind: 'changed',
      section: '',
      id: '',
      text: 'profile or schema version changed',
      details: members({ profile: before.profile, schema_version: before.schema_version }, { profile: after.profile, schema_version: after.schema_version }),
    })
  }
  return changes
}

const nouns: Record<string, string> = { upstreams: 'Service address', apis: 'API', operations: 'Endpoint', roles: 'Role' }

// plainChange says one difference as a sentence, for the review before a
// trial. The exact member names stay in the details.
export function plainChange(change: Change): string {
  if (change.section === 'permits') {
    const [role, operation] = change.id.split(' → ')
    if (change.kind === 'added') return `${role} can now call ${operation}`
    if (change.kind === 'removed') return `${role} can no longer call ${operation}`
  }
  const noun = nouns[change.section] ?? 'The document'
  if (change.kind === 'changed') return `${noun}${change.id ? ` ${change.id}` : ''}: ${change.details.join('; ')}`
  if (change.section === 'apis' && change.kind === 'removed') return `API ${change.id} removed, so its endpoints can no longer be routed`
  return `${noun} ${change.id} ${change.kind}`
}

// removedApis lists the APIs a change removes whole: the riskiest kind of
// edit, confirmed by typing the API's ID.
export function removedApis(changes: Change[]): string[] {
  return changes.filter((change) => change.section === 'apis' && change.kind === 'removed').map((change) => change.id)
}

// Risk is the change of a trial that most needs a typed confirmation: a policy
// that denies everything, a removed API, or a role that loses its last
// permission (whether the role itself stays or goes).
export type Risk = { kind: 'deny_all' } | { kind: 'api'; id: string } | { kind: 'role'; id: string }

// riskOf classifies a trial's changes against the confirmed policy, the most
// sweeping first; null needs no typed word.
export function riskOf(denyAll: boolean, before: Policy | undefined, changes: Change[]): Risk | null {
  if (denyAll) return { kind: 'deny_all' }
  const api = removedApis(changes)[0]
  if (api !== undefined) return { kind: 'api', id: api }
  const permitOf = (change: Change) => (change.section === 'permits' ? change.id.split(' → ')[0] : undefined)
  const role = before?.roles.find(({ id }) => {
    const had = before.permits.filter((permit) => permit.role === id).length
    const lost = changes.filter((change) => change.kind === 'removed' && permitOf(change) === id).length
    const gained = changes.some((change) => change.kind === 'added' && permitOf(change) === id)
    return had > 0 && lost === had && !gained
  })
  return role ? { kind: 'role', id: role.id } : null
}

// riskWord is the word an administrator types to start a trial with that risk.
export function riskWord(risk: Risk): string {
  return risk.kind === 'deny_all' ? 'deny all' : risk.id
}
