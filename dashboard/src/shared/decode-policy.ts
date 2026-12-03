// Runtime decoder for policy documents returned by the Admin API.

import type { Operation, Policy, Upstream } from './api'
import { bad, bool, decodeArray, isRecord, num, ok, optNum, optStr, str, strArray, type Decoded, type Decoder } from './decode-core'
import type { ApiEntry, Cors, Forward, ResponseHeaders, When } from './rules'

function optStrArray(raw: unknown): Decoded<string[] | undefined> {
  return raw === undefined ? ok(undefined) : strArray(raw)
}

function optBool(raw: unknown): Decoded<boolean | undefined> {
  if (raw === undefined) return ok(undefined)
  const v = bool(raw)
  return v === undefined ? bad : ok(v)
}

const decodeUpstream: Decoder<Upstream> = (raw) => {
  if (!isRecord(raw)) return bad
  const id = str(raw.id), dial = optStr(raw.dial), url = optStr(raw.url), tls = optStr(raw.tls)
  const host = raw.host === undefined ? undefined : raw.host === 'inbound' || raw.host === 'upstream' ? raw.host : null
  if (id === undefined || !dial.ok || !url.ok || !tls.ok || host === null) return bad
  const out: Upstream = { id }
  if (dial.value !== undefined) out.dial = dial.value
  if (url.value !== undefined) out.url = url.value
  if (tls.value !== undefined) out.tls = tls.value
  if (host !== undefined) out.host = host
  return ok(out)
}

const decodeForward: Decoder<Forward> = (raw) => {
  if (!isRecord(raw)) return bad
  const strip_prefix = optStr(raw.strip_prefix), add_prefix = optStr(raw.add_prefix)
  if (!strip_prefix.ok || !add_prefix.ok) return bad
  const out: Forward = {}
  if (strip_prefix.value !== undefined) out.strip_prefix = strip_prefix.value
  if (add_prefix.value !== undefined) out.add_prefix = add_prefix.value
  return ok(out)
}

const decodeCors: Decoder<Cors> = (raw) => {
  if (!isRecord(raw)) return bad
  const origins = strArray(raw.origins), methods = strArray(raw.methods)
  const headers = optStrArray(raw.headers), expose = optStrArray(raw.expose)
  const credentials = optBool(raw.credentials), max_age_seconds = optNum(raw.max_age_seconds)
  if (!origins.ok || !methods.ok || !headers.ok || !expose.ok || !credentials.ok || !max_age_seconds.ok) return bad
  const out: Cors = { origins: origins.value, methods: methods.value }
  if (headers.value !== undefined) out.headers = headers.value
  if (expose.value !== undefined) out.expose = expose.value
  if (credentials.value !== undefined) out.credentials = credentials.value
  if (max_age_seconds.value !== undefined) out.max_age_seconds = max_age_seconds.value
  return ok(out)
}

const decodeResponseHeaders: Decoder<ResponseHeaders> = (raw) => {
  if (!isRecord(raw)) return bad
  const hsts = optBool(raw.hsts), nosniff = optBool(raw.nosniff), remove = optStrArray(raw.remove)
  const frame = raw.frame === undefined ? undefined : raw.frame === 'deny' || raw.frame === 'sameorigin' ? raw.frame : null
  const referrer =
    raw.referrer === undefined
      ? undefined
      : raw.referrer === 'no-referrer' || raw.referrer === 'strict-origin-when-cross-origin'
        ? raw.referrer
        : null
  if (!hsts.ok || !nosniff.ok || !remove.ok || frame === null || referrer === null) return bad
  const out: ResponseHeaders = {}
  if (hsts.value !== undefined) out.hsts = hsts.value
  if (nosniff.value !== undefined) out.nosniff = nosniff.value
  if (frame !== undefined) out.frame = frame
  if (referrer !== undefined) out.referrer = referrer
  if (remove.value !== undefined) out.remove = remove.value
  return ok(out)
}

const decodeApi: Decoder<ApiEntry> = (raw) => {
  if (!isRecord(raw)) return bad
  const id = str(raw.id), upstream = str(raw.upstream)
  const forward = raw.forward === undefined ? ok(undefined) : decodeForward(raw.forward)
  const cors = raw.cors === undefined ? ok(undefined) : decodeCors(raw.cors)
  const response_headers = raw.response_headers === undefined ? ok(undefined) : decodeResponseHeaders(raw.response_headers)
  const allow_addresses = optStrArray(raw.allow_addresses)
  if (id === undefined || upstream === undefined || !forward.ok || !cors.ok || !response_headers.ok || !allow_addresses.ok) return bad
  const out: ApiEntry = { id, upstream }
  if (forward.value !== undefined) out.forward = forward.value
  if (cors.value !== undefined) out.cors = cors.value
  if (response_headers.value !== undefined) out.response_headers = response_headers.value
  if (allow_addresses.value !== undefined) out.allow_addresses = allow_addresses.value
  return ok(out)
}

const decodeHeaderCond: Decoder<{ name: string; value: string }> = (raw) => {
  if (!isRecord(raw)) return bad
  const name = str(raw.name), value = str(raw.value)
  return name !== undefined && value !== undefined ? ok({ name, value }) : bad
}

const decodeWhen: Decoder<When> = (raw) => {
  if (!isRecord(raw)) return bad
  const hosts = optStrArray(raw.hosts)
  const headers = raw.headers === undefined ? ok(undefined) : decodeArray(raw.headers, decodeHeaderCond)
  if (!hosts.ok || !headers.ok) return bad
  const out: When = {}
  if (hosts.value !== undefined) out.hosts = hosts.value
  if (headers.value !== undefined) out.headers = headers.value
  return ok(out)
}

const decodeOperation: Decoder<Operation> = (raw) => {
  if (!isRecord(raw)) return bad
  const id = str(raw.id), api = str(raw.api), method = str(raw.method), target = str(raw.target)
  const access = str(raw.access), auth = str(raw.auth)
  if (id === undefined || api === undefined || method === undefined || target === undefined || access === undefined || auth === undefined) return bad
  const out: Operation = { id, api, method, target, access, auth }
  if (raw.body !== undefined) {
    if (!isRecord(raw.body)) return bad
    const max_bytes = num(raw.body.max_bytes)
    if (max_bytes === undefined) return bad
    out.body = { max_bytes, schema: raw.body.schema }
  }
  if (raw.headers !== undefined) out.headers = raw.headers
  if (raw.rate !== undefined) {
    if (!isRecord(raw.rate)) return bad
    const algorithm = str(raw.rate.algorithm), count = num(raw.rate.count), window_seconds = num(raw.rate.window_seconds), key = str(raw.rate.key)
    if (algorithm === undefined || count === undefined || window_seconds === undefined || key === undefined) return bad
    out.rate = { algorithm, count, window_seconds, key }
  }
  if (raw.when !== undefined) {
    const when = decodeWhen(raw.when)
    if (!when.ok) return bad
    out.when = when.value
  }
  // Members owned by compiled-in modules are kept as written, so a save keeps them.
  for (const [name, value] of Object.entries(raw)) {
    if (!builtIn.has(name)) out[name] = value
  }
  return ok(out)
}

const builtIn = new Set(['id', 'api', 'method', 'target', 'access', 'auth', 'body', 'headers', 'rate', 'when'])

const decodeRole: Decoder<{ id: string }> = (raw) => {
  if (!isRecord(raw)) return bad
  const id = str(raw.id)
  return id !== undefined ? ok({ id }) : bad
}

const decodePermit: Decoder<{ role: string; operation: string }> = (raw) => {
  if (!isRecord(raw)) return bad
  const role = str(raw.role), operation = str(raw.operation)
  return role !== undefined && operation !== undefined ? ok({ role, operation }) : bad
}

// listOrNull reads a top-level list; the gateway writes an omitted list as null.
function listOrNull<T>(raw: unknown, item: Decoder<T>): Decoded<T[]> {
  return raw === null ? ok([]) : decodeArray(raw, item)
}

export const decodePolicy: Decoder<Policy> = (raw) => {
  if (!isRecord(raw)) return bad
  const schema_version = num(raw.schema_version), profile = str(raw.profile)
  const upstreams = listOrNull(raw.upstreams, decodeUpstream)
  const apis = listOrNull(raw.apis, decodeApi)
  const operations = listOrNull(raw.operations, decodeOperation)
  const roles = listOrNull(raw.roles, decodeRole)
  const permits = listOrNull(raw.permits, decodePermit)
  if (schema_version === undefined || profile === undefined || !upstreams.ok || !apis.ok || !operations.ok || !roles.ok || !permits.ok) return bad
  return ok({ schema_version, profile, upstreams: upstreams.value, apis: apis.value, operations: operations.value, roles: roles.value, permits: permits.value })
}
