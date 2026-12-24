// Parsing the gateway's audit file: one JSON record per line, broken lines
// allowed only where an audit.recovered record names them.

// parseAudit returns the records of the audit file named file. The gateway may
// be appending, so an unterminated tail is a record still being written and is
// skipped. A record a crash cut short stays in the file, ended by the next
// start, which names its byte offset in an audit.recovered record; only such a
// line may fail to decode.
export function parseAudit(data: Buffer, file: string): Record<string, unknown>[] {
  const events: Record<string, unknown>[] = []
  const broken: number[] = []
  const recovered = new Set<number>()
  let offset = 0
  for (let end = data.indexOf('\n'); end !== -1; end = data.indexOf('\n', offset)) {
    const line = data.toString('utf8', offset, end)
    const event = line.trim() === '' ? undefined : decode(line)
    if (event === null) broken.push(offset)
    else if (event) {
      events.push(event)
      // A record leaves offset 0 out.
      if (event.kind === 'audit.recovered' && event.file === file) recovered.add(Number(event.offset ?? 0))
    }
    offset = end + 1
  }
  const unexplained = broken.filter((at) => !recovered.has(at))
  if (unexplained.length > 0) throw new Error(`${file} holds a line that is not one JSON record at byte ${unexplained.join(', ')}`)
  return events
}

// decode returns the line's record, or null for a line that is not one JSON object.
function decode(line: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(line)
    return typeof value === 'object' && value !== null && !Array.isArray(value) ? { ...value } : null
  } catch {
    return null
  }
}
