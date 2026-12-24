// Strict reading of JSON the administrator types or loads: JSON.parse keeps
// the last of repeated members and rounds integers beyond 2^53, so a
// document read with it alone could be saved differently from what was
// reviewed. The gateway refuses repeated members; this check says so first.

import { maxNesting } from './contract'

// container is one open object (keys holds its member names) or array (keys
// null); keyNext says the next string in an object is a member name.
interface Container {
  keys: Set<string> | null
  keyNext: boolean
}

// Found is the first problem a scan finds: a repeated member name, a number
// that JSON.parse rounds, or nesting no policy may have.
interface Found {
  kind: 'repeated' | 'inexact' | 'deep'
  value: string
}

// scan finds the first inexact number in text, which must already be valid
// JSON and, when typed is set, the first repeated member or too deep a value.
function scan(text: string, typed: boolean): Found | undefined {
  const open: Container[] = []
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    const top = open.at(-1)
    if (c === '{' || c === '[') {
      open.push({ keys: c === '{' ? new Set() : null, keyNext: c === '{' })
      // Refused before anything walks the value: code that follows its nesting would overflow the stack.
      if (typed && open.length > maxNesting) return { kind: 'deep', value: '' }
    } else if (c === '}' || c === ']') {
      open.pop()
    } else if (c === ',' && top) {
      top.keyNext = top.keys !== null
    } else if (c === '"') {
      const end = stringEnd(text, i)
      if (typed && top?.keys && top.keyNext) {
        const name = JSON.parse(text.slice(i, end + 1)) as string
        if (top.keys.has(name)) return { kind: 'repeated', value: name }
        top.keys.add(name)
        top.keyNext = false
      }
      i = end
    } else if (c === '-' || (c >= '0' && c <= '9')) {
      const literal = /^-?\d+(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(i))?.[0] ?? c
      if (inexactNumber(literal)) return { kind: 'inexact', value: literal }
      i += literal.length - 1
    }
  }
  return undefined
}

// jsonProblem names the first repeated member, inexact number or too deep nesting in text,
// which must already be valid JSON, or returns undefined.
export function jsonProblem(text: string): string | undefined {
  const found = scan(text, true)
  if (!found) return undefined
  if (found.kind === 'deep') return `The JSON is nested more than ${maxNesting} levels deep, more than any policy may be.`
  return found.kind === 'repeated'
    ? `The member "${found.value}" is repeated in one object; keep only one.`
    : `The number ${found.value} cannot be kept exactly in JSON here.`
}

// longNumber matches text that may hold a number of 16 or more characters or
// an exponent of 2 or more digits: only such a number can be inexact.
const longNumber = /\d[\d.]{15}|[eE][+-]?\d{2}/

// inexactIn is the first number in text, which must be valid JSON, that
// JSON.parse rounds, or undefined. A gateway answer has no repeated members.
export function inexactIn(text: string): string | undefined {
  if (!longNumber.test(text)) return undefined
  return scan(text, false)?.value
}

// canonicalDecimal parses a JSON number literal into its exact normalized
// decimal tuple (negative, significant digits without leading/trailing zeros,
// base-10 exponent), or null if malformed.
function canonicalDecimal(literal: string): [boolean, string, number] | null {
  const match = /^(-)?(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(literal)
  if (!match) return null
  const frac = match[3] ?? ''
  const raw = (match[2] + frac).replace(/^0+/, '')
  if (raw === '') return [false, '0', 0]
  const digits = raw.replace(/0+$/, '')
  const exp = match[4] ? Number(match[4]) : 0
  if (!Number.isSafeInteger(exp)) return null
  return [Boolean(match[1]), digits, exp - frac.length + (raw.length - digits.length)]
}

const maxSafeInt = BigInt(Number.MAX_SAFE_INTEGER)

// inexactNumber reports whether JSON.parse(literal) -> JSON.stringify changes
// the mathematical value of literal (for example integers beyond 2^53 or
// high-precision decimals such as 0.99999999999999999 rounding to 1).
function inexactNumber(literal: string): boolean {
  const parsed = Number(literal)
  if (!Number.isFinite(parsed)) return true
  const want = canonicalDecimal(literal)
  const got = canonicalDecimal(String(parsed))
  if (!want || !got) return true
  if (want[0] !== got[0] || want[1] !== got[1] || want[2] !== got[2]) return true
  if (want[2] >= 0) {
    if (want[1].length + want[2] > 16) return true
    if (BigInt(want[1]) * 10n ** BigInt(want[2]) > maxSafeInt) return true
  }
  return false
}

// stringEnd is the index of the quote that closes the string opening at start.
function stringEnd(text: string, start: number): number {
  let i = start + 1
  while (text[i] !== '"') i += text[i] === '\\' ? 2 : 1
  return i
}
