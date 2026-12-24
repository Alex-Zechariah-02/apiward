// Finds the style declarations that can never apply, because the same selector
// sets the same property again later.

interface Declaration {
  // Where the rule stands: its enclosing at-rules.
  context: string
  selectors: string[]
  property: string
  important: boolean
  text: string
}

// split cuts text at each separator outside strings and brackets.
function split(text: string, separator: string): string[] {
  const parts: string[] = []
  let quote = ''
  let depth = 0
  let start = 0
  for (let at = 0; at < text.length; at++) {
    const letter = text[at]
    if (quote) {
      if (letter === '\\') at++
      else if (letter === quote) quote = ''
    } else if (letter === '"' || letter === "'") quote = letter
    else if (letter === '(' || letter === '[') depth++
    else if (letter === ')' || letter === ']') depth--
    else if (letter === separator && depth === 0) {
      parts.push(text.slice(start, at))
      start = at + 1
    }
  }
  return [...parts, text.slice(start)].map((part) => part.trim().replace(/\s+/g, ' '))
}

// declarations lists a style sheet's declarations in order. Strings and url()
// values here hold no braces, so braces alone delimit the blocks.
function declarations(name: string, sheet: string): Declaration[] {
  const found: Declaration[] = []
  const blocks: string[] = []
  const plain = sheet.replace(/\/\*[\s\S]*?\*\//g, '')
  for (const [, body, end] of plain.matchAll(/([^{}]*)([{}])/g)) {
    const parts = split(body, ';')
    // Before "{" the last part opens a block; before "}" it can be a declaration without its semicolon.
    const opened = end === '{' ? parts.pop() : undefined
    const selector = blocks.at(-1) ?? ''
    for (const part of parts) {
      const [property, value] = split(part, ':')
      if (!value) continue
      found.push({
        context: blocks.slice(0, -1).join(' | '),
        selectors: split(selector, ','),
        property: property.startsWith('--') ? property : property.toLowerCase(),
        important: /!\s*important$/.test(part),
        text: `${name}: ${[...blocks, part].join(' | ')}`,
      })
    }
    if (opened === undefined) blocks.pop()
    else blocks.push(opened)
  }
  return found
}

// dead lists the declarations that a later one replaces wherever they match,
// in sheets given in the order they load.
export function dead(sheets: { name: string; text: string }[]): string[] {
  const all = sheets.flatMap(({ name, text }) => declarations(name, text))
  // Each @font-face block describes another face.
  const rules = all.filter(({ selectors }) => selectors[0] !== '@font-face')
  return rules
    .filter((early, index) =>
      early.selectors.every((selector) =>
        rules.slice(index + 1).some((late) => late.property === early.property && late.context === early.context && late.selectors.includes(selector) && (late.important || !early.important)),
      ),
    )
    .map(({ text }) => text)
}
