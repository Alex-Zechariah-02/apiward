// The browser tests lose no failure in silence: the audit reader skips only a
// record still being written and one that audit.recovered names, and the end of
// a run reports the scan's failure beside a failed close.

import { expect, test } from '@playwright/test'
import { parseAudit } from './audit'
import { ended } from './launch'

const first = '{"kind":"request.decided","subject":"zoë"}\n'
const last = '{"kind":"admin.rejected"}\n'
const torn = '{"kind":"request.dec\n'
// Offsets count bytes, and the first record holds a letter of two bytes.
const at = Buffer.byteLength(first)
const recovered = (offset: number, file = 'audit.log') => JSON.stringify({ kind: 'audit.recovered', file, offset }) + '\n'
const kinds = (text: string) => parseAudit(Buffer.from(text), 'audit.log').map((event) => event.kind)

test('a record still being written is skipped', () => {
  expect(kinds(first + last + '{"kind":"requ')).toEqual(['request.decided', 'admin.rejected'])
})

test('a broken line that audit.recovered names is skipped', () => {
  expect(kinds(first + torn + recovered(at) + last)).toEqual(['request.decided', 'audit.recovered', 'admin.rejected'])
  expect(kinds(torn + '{"kind":"audit.recovered","file":"audit.log"}\n')).toEqual(['audit.recovered'])
})

test('a broken line that nothing explains is an error', () => {
  const unexplained = `audit.log holds a line that is not one JSON record at byte ${at}`
  expect(() => kinds(first + torn + last)).toThrow(unexplained)
  expect(() => kinds(first + torn + recovered(at + 1))).toThrow(unexplained)
  expect(() => kinds(first + torn + recovered(at, 'other.log'))).toThrow(unexplained)
})

test('a failed close does not hide what the scan found', async () => {
  const leak = new Error('a leak')
  const stuck = new Error('a context stayed open')
  await expect(ended(Promise.reject(leak), () => [Promise.reject(stuck)])).rejects.toMatchObject({ errors: [leak, stuck] })
  await expect(ended(Promise.reject(leak), () => [Promise.resolve()])).rejects.toBe(leak)
  await expect(ended(Promise.resolve(), () => [Promise.reject(stuck)])).rejects.toBe(stuck)
})
