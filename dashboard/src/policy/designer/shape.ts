import type { Issue } from './model'

// The draft's shape check: whether a document can be drawn as a canvas, a
// form and JSON. Formats, ranges, schema keywords and security semantics are
// validated exclusively by the Gateway.

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}
function members(value: unknown, required: Record<string, string>, optional: Record<string, string> = {}): string | null {
  if (!object(value)) return 'must be an object'
  for (const [name, type] of Object.entries(required)) {
    if (!(name in value)) return `${name} is required`
    if (!primitive(value[name], type)) return `${name} must be ${type}`
  }
  for (const [name, item] of Object.entries(value)) {
    const type = required[name] ?? optional[name]
    if (!type) return `${name} is not a recognised member`
    if (!primitive(item, type)) return `${name} must be ${type}`
  }
  return null
}
function primitive(value: unknown, type: string): boolean {
  if (type === 'array') return Array.isArray(value)
  if (type === 'object') return object(value)
  return typeof value === type
}

export function shapeIssue(value: unknown): Issue | null {
  const root = members(value, {
    schema_version: 'number',
    profile: 'string',
    upstreams: 'array',
    apis: 'array',
    operations: 'array',
    roles: 'array',
    permits: 'array',
  })
  if (root) return { id: 'shape', field: '$', message: root }
  if (!object(value)) return { id: 'shape', field: '$', message: 'must be an object' }
  const definitions: Record<string, [Record<string, string>, Record<string, string>?]> = {
    upstreams: [{ id: 'string' }, { dial: 'string', url: 'string', tls: 'string', host: 'string' }],
    apis: [{ id: 'string', upstream: 'string' }, { forward: 'object', cors: 'object', response_headers: 'object', allow_addresses: 'array' }],
    operations: [
      { id: 'string', api: 'string', method: 'string', target: 'string', access: 'string', auth: 'string' },
      { body: 'object', headers: 'object', rate: 'object', when: 'object' },
    ],
    roles: [{ id: 'string' }],
    permits: [{ role: 'string', operation: 'string' }],
  }
  for (const [section, [required, optional]] of Object.entries(definitions)) {
    const raw = value[section]
    const items = Array.isArray(raw) ? raw : []
    for (let index = 0; index < items.length; index++) {
      const item = items[index]
      let error = members(item, required, optional)
      let field = `${section}[${index}]`
      if (!error && object(item)) {
        if (section === 'operations') {
          if (item.rate !== undefined) {
            error = members(item.rate, { algorithm: 'string', count: 'number', window_seconds: 'number', key: 'string' })
            if (error) field += '.rate'
          }
          if (!error && item.body !== undefined) {
            error = members(item.body, { max_bytes: 'number', schema: 'object' })
            if (error) field += '.body'
          }
          if (!error && item.when !== undefined) {
            error = members(item.when, {}, { hosts: 'array', headers: 'array' })
            if (error) field += '.when'
          }
        }
        if (section === 'apis' && item.forward !== undefined) {
          error = members(item.forward, {}, { strip_prefix: 'string', add_prefix: 'string' })
          if (error) field += '.forward'
        }
        if (section === 'apis' && !error && item.cors !== undefined) {
          error = members(item.cors, { origins: 'array', methods: 'array' }, { headers: 'array', expose: 'array', credentials: 'boolean', max_age_seconds: 'number' })
          if (error) field += '.cors'
        }
        if (section === 'apis' && !error && item.response_headers !== undefined) {
          error = members(item.response_headers, {}, { hsts: 'boolean', nosniff: 'boolean', frame: 'string', referrer: 'string', remove: 'array' })
          if (error) field += '.response_headers'
        }
      }
      if (error) return { id: 'shape', field, message: error }
    }
  }
  return null
}
