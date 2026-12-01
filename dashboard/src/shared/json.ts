// Strict reading of JSON the administrator types or loads: JSON.parse keeps
// the last of repeated members and rounds integers beyond 2^53, so a
// document read with it alone could be saved differently from what was
// reviewed. The gateway refuses repeated members; this check says so first.

// container is one open object (keys holds its member names) or array (keys
// null); keyNext says the next string in an object is a member name.
interface Container {
  keys: Set<string> | null
  keyNext: boolean
}

// jsonProblem names the first repeated member or inexact integer in text,
// which must already be valid JSON, or returns undefined.
export function jsonProblem(text: string): string | undefined {
  const open: Container[] = []
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    const top = open.at(-1)
    if (c === '{' || c === '[') {
      open.push({ keys: c === '{' ? new Set() : null, keyNext: c === '{' })
    } else if (c === '}' || c === ']') {
      open.pop()
    } else if (c === ',' && top) {
      top.keyNext = top.keys !== null
    } else if (c === '"') {
      const end = stringEnd(text, i)
      if (top?.keys && top.keyNext) {
        const name = JSON.parse(text.slice(i, end + 1)) as string
        if (top.keys.has(name)) return `The member "${name}" is repeated in one object; keep only one.`
        top.keys.add(name)
        top.keyNext = false
      }
      i = end
    } else if (c === '-' || (c >= '0' && c <= '9')) {
      const literal = /^-?\d+(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(i))?.[0] ?? c
      if (inexactInteger(literal)) {
        return `The number ${literal} cannot be kept exactly; use a whole number from -9007199254740991 to 9007199254740991.`
      }
      i += literal.length - 1
    }
  }
  return undefined
}

const maxSafeInt = BigInt(Number.MAX_SAFE_INTEGER)

// inexactInteger reports whether a valid JSON number literal denotes an exact
// integer outside JavaScript's safe integer range, including float or exponent
// forms such as 9007199254740993.0 or 1e20.
function inexactInteger(literal: string): boolean {
  const match = /^-?(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(literal)
  if (!match) return false
  const frac = match[2] ?? ''
  const raw = (match[1] + frac).replace(/^0+/, '')
  if (raw === '') return false
  const trimmed = raw.replace(/0+$/, '')
  const exp = match[3] ? Number(match[3]) : 0
  if (!Number.isSafeInteger(exp)) return exp > 0
  const scale = exp - frac.length + (raw.length - trimmed.length)
  if (scale < 0) return false
  if (trimmed.length + scale > 16) return true
  return BigInt(trimmed) * 10n ** BigInt(scale) > maxSafeInt
}

// stringEnd is the index of the quote that closes the string opening at start.
function stringEnd(text: string, start: number): number {
  let i = start + 1
  while (text[i] !== '"') i += text[i] === '\\' ? 2 : 1
  return i
}
