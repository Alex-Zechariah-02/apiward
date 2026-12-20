// Runtime decoders for the Security Log search and the live stream: search
// pages, dropped-event counts and stream messages.

import { bad, bool, decodeArray, isRecord, nullableStr, num, ok, strArray, type Decoded, type Decoder } from '../shared/decode'
import { decodeRequestEvent, type RequestEvent } from '../shared/wire'

export interface LogPage {
  items: RequestEvent[]
  next: string | null
  complete: boolean
  files_searched: string[]
  files_missing: string[]
  unreadable_lines: number
}

export const decodeLogPage: Decoder<LogPage> = (raw) => {
  if (!isRecord(raw)) return bad
  const items = decodeArray(raw.items, decodeRequestEvent)
  const next = nullableStr(raw.next)
  const complete = bool(raw.complete)
  const files_searched = strArray(raw.files_searched)
  const files_missing = strArray(raw.files_missing)
  const unreadable_lines = num(raw.unreadable_lines)
  if (!items.ok || !next.ok || complete === undefined || !files_searched.ok || !files_missing.ok || unreadable_lines === undefined) return bad
  return ok({ items: items.value, next: next.value, complete, files_searched: files_searched.value, files_missing: files_missing.value, unreadable_lines })
}

export const decodeDropped: Decoder<{ count: number }> = (raw) => {
  if (!isRecord(raw)) return bad
  const count = num(raw.count)
  return count !== undefined && Number.isInteger(count) && count >= 0 ? ok({ count }) : bad
}

export function decodeStreamData<T>(raw: unknown, decode: Decoder<T>): Decoded<T> {
  if (typeof raw !== 'string') return bad
  try {
    return decode(JSON.parse(raw))
  } catch {
    return bad
  }
}
