// The policy canonical form the Dashboard computes against the gateway's own:
// for each golden case in canonical-cases.json, canonicalPolicy of the input
// equals the canonical form the gateway wrote for it (internal/policy
// TestCanonicalCases), read through the Dashboard's policy decoder.

import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, test } from '@playwright/test'
import { canonical, canonicalPolicy } from '../src/shared/diff'
import { decodePolicy } from '../src/shared/decode-policy'
import { isRecord } from '../src/shared/decode'

const golden: unknown = JSON.parse(readFileSync(join('e2e', 'canonical-cases.json'), 'utf8'))
const cases = isRecord(golden) && Array.isArray(golden.cases) ? golden.cases.filter(isRecord) : []

test('the golden file holds cases', () => {
  expect(cases.length).toBeGreaterThan(0)
})

for (const golden of cases) {
  test(`canonical form: ${String(golden.name)}`, () => {
    const input = decodePolicy(golden.input)
    const gateway = decodePolicy(golden.canonical)
    expect(input.ok, 'the input decodes').toBe(true)
    expect(gateway.ok, "the gateway's canonical form decodes").toBe(true)
    if (!input.ok || !gateway.ok) return
    expect(canonical(canonicalPolicy(input.value))).toBe(canonical(gateway.value))
  })
}
