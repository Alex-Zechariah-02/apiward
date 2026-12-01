// Primitive runtime JSON decoder combinators shared across Dashboard decoders.

import type { Page } from './api'

export type Decoded<T> = { ok: true; value: T } | { ok: false }
export type Decoder<T> = (raw: unknown) => Decoded<T>

export function ok<T>(value: T): Decoded<T> {
  return { ok: true, value }
}

export const bad: Decoded<never> = { ok: false }

export const anyBody: Decoder<unknown> = (raw) => ok(raw)

export function isRecord(raw: unknown): raw is Record<string, unknown> {
  return typeof raw === 'object' && raw !== null && !Array.isArray(raw)
}

export function str(raw: unknown): string | undefined {
  return typeof raw === 'string' ? raw : undefined
}

export function num(raw: unknown): number | undefined {
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : undefined
}

export function bool(raw: unknown): boolean | undefined {
  return typeof raw === 'boolean' ? raw : undefined
}

export function optStr(raw: unknown): Decoded<string | undefined> {
  if (raw === undefined || raw === null) return ok(undefined)
  return typeof raw === 'string' ? ok(raw) : bad
}

export function optNum(raw: unknown): Decoded<number | undefined> {
  if (raw === undefined || raw === null) return ok(undefined)
  return typeof raw === 'number' && Number.isFinite(raw) ? ok(raw) : bad
}

export function nullableStr(raw: unknown): Decoded<string | null> {
  if (raw === null || raw === undefined) return ok(null)
  return typeof raw === 'string' ? ok(raw) : bad
}

export function strArray(raw: unknown): Decoded<string[]> {
  if (!Array.isArray(raw) || !raw.every((x): x is string => typeof x === 'string')) return bad
  return ok(raw)
}

export function decodeArray<T>(raw: unknown, item: Decoder<T>): Decoded<T[]> {
  if (!Array.isArray(raw)) return bad
  const out: T[] = []
  for (const entry of raw) {
    const parsed = item(entry)
    if (!parsed.ok) return bad
    out.push(parsed.value)
  }
  return ok(out)
}

export function decodeList<T>(item: Decoder<T>): Decoder<{ items: T[] }> {
  return (raw) => {
    if (!isRecord(raw)) return bad
    const items = decodeArray(raw.items, item)
    return items.ok ? ok({ items: items.value }) : bad
  }
}

export function decodePage<T>(item: Decoder<T>): Decoder<Page<T>> {
  return (raw) => {
    if (!isRecord(raw)) return bad
    const items = decodeArray(raw.items, item)
    const next = optStr(raw.next)
    if (!items.ok || !next.ok) return bad
    return ok({ items: items.value, next: next.value })
  }
}
