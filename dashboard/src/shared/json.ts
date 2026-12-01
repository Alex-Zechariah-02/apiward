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
      if (/^-?\d+$/.test(literal) && !Number.isSafeInteger(Number(literal))) {
        return `The number ${literal} is too large to keep exactly; use at most 9007199254740991.`
      }
      i += literal.length - 1
    }
  }
  return undefined
}

// stringEnd is the index of the quote that closes the string opening at start.
function stringEnd(text: string, start: number): number {
  let i = start + 1
  while (text[i] !== '"') i += text[i] === '\\' ? 2 : 1
  return i
}
