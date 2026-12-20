// The gateway's policy size limit, read from the gateway itself, so the
// browser's size checks never disagree with the limit the gateway enforces.

import type { Admin } from './http'
import type { LimitKey } from './contract'
import { decodeLimits } from './decode'
import { usePoll, useResource } from './hooks'

export interface Limit {
  used: number
  max: number
}

// usePolicyLimit is the most bytes a policy document may have, or undefined
// until the gateway's limits are read; the gateway still refuses an oversized
// document when it is saved. Until a read succeeds it is tried again every
// few seconds through the shared poll, which pauses on a hidden or inactive
// page, so a chosen file is not refused for the page's life.
export function usePolicyLimit(admin: Admin): number | undefined {
  return useLimit(admin, 'policy_bytes')
}

// useLimit is the gateway's configured maximum for one limit, or undefined
// until the limits answer is read.
export function useLimit(admin: Admin, key: LimitKey): number | undefined {
  const limits = useResource((signal) => admin.get('/admin/limits', decodeLimits, signal), [])
  const unread = limits.failed && !limits.last
  usePoll([limits], unread ? limitRetry : null, false)
  return limits.last?.body[key]?.max
}

const limitRetry = 5000

// sizeProblem says that a document or file of this many bytes is more than
// the gateway accepts.
export function sizeProblem(what: 'document' | 'file', bytes: number, max: number | undefined): string | undefined {
  if (max === undefined || bytes <= max) return undefined
  return `The ${what} is ${bytes.toLocaleString()} bytes; the gateway accepts at most ${max.toLocaleString()}.`
}

// readPolicy reads a chosen file as text. Its size is checked first, so a
// file the gateway would refuse is never read into the page.
export async function readPolicy(file: File, max: number | undefined): Promise<{ text: string } | { problem: string }> {
  if (max === undefined) return { problem: "The gateway's size limit has not been read yet. It is read again every few seconds; choose the file again in a moment." }
  const problem = sizeProblem('file', file.size, max)
  if (problem) return { problem }
  try {
    return { text: await file.text() }
  } catch {
    return { problem: 'The file could not be read.' }
  }
}
