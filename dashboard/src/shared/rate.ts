// Rate limits in words: what each one counts by, the key a new one starts
// with, and the limit a group of endpoints shares.

import type { Operation } from './api'
import type { RateKey } from './contract'

const keyWords: Record<string, string> = {
  subject: 'account',
  client_address: 'client address',
} satisfies Record<RateKey, string>

// keyText names what a limit counts by; a key this page does not know shows as it is written.
export function keyText(key: string): string {
  return Object.hasOwn(keyWords, key) ? keyWords[key] : key
}

// usualKey is the key a new limit starts with: per account where callers sign
// in, per client address where they do not, the only key a public endpoint may use.
export function usualKey(auth: string | undefined): RateKey {
  return auth === 'none' ? 'client_address' : 'subject'
}

// limitWords is an endpoint's rate limit in words, such as "60 per minute
// per account"; the same words always mean the same limit.
export function limitWords(operation: Operation): string {
  if (!operation.rate) return 'No rate limit'
  const { count, window_seconds: seconds, key } = operation.rate
  const span = seconds === 1 ? 'second' : seconds === 60 ? 'minute' : seconds === 3600 ? 'hour' : `${seconds} s`
  return `${count} per ${span} per ${keyText(key)}`
}

// sharedLimit is the limit more than half of a group's endpoints have, said
// once in the group's heading; each endpoint with another limit shows its own.
export function sharedLimit(operations: Operation[]): string | undefined {
  const counts = new Map<string, number>()
  for (const operation of operations) counts.set(limitWords(operation), (counts.get(limitWords(operation)) ?? 0) + 1)
  const [words, count] = [...counts].sort((a, b) => b[1] - a[1])[0] ?? []
  return words && count && count * 2 > operations.length ? words : undefined
}
