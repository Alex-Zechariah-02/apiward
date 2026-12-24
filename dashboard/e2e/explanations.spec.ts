import { expect, test } from '@playwright/test'
import { committedMessage, explain, message } from '../src/shared/messages'
import { uncheckedWords } from '../src/shared/checks'
import { errorCodes, refusalReasons, unchecked } from '../src/shared/contract'
import { keyText } from '../src/shared/rate'

// Every error code and refusal reason the Admin API can send comes from the
// generated contract, which TestDashboardContract keeps equal to the gateway's
// source, so a new code without a plain title fails here. Blocked-account and
// key changes send the reasons in lower case.

// The checks an Access Checker answer can list as not made come from the
// generated contract (compile.Unchecked), which TestDashboardContract keeps
// equal to the gateway's own list.

const fallback = message('a_code_no_gateway_sends')

test('every code the Admin API can send has its own plain title and next step, and an unknown code still gets one', () => {
  expect(fallback.action).toContain('no description')
  // The contract still holds the codes the gateway has long sent.
  expect(errorCodes).toEqual(expect.arrayContaining(['bad_request', 'forbidden', 'unauthenticated', 'too_many_attempts', 'stream_limit']))
  expect(refusalReasons).toEqual(expect.arrayContaining(['STALE', 'ALREADY_RESOLVED', 'DUPLICATE_ID', 'UNSUPPORTED_FEATURE']))
  const codes = [...errorCodes, ...refusalReasons, ...refusalReasons.map((code) => code.toLowerCase())]
  const missing = codes.filter((code) => {
    const words = message(code)
    return (words.title === fallback.title && words.action === fallback.action) || !words.title || !words.action
  })
  expect(missing).toEqual([])
  // A lost answer is never described as "nothing changed".
  for (const code of ['gateway_unavailable', 'STORE_ERROR', 'store_error']) expect(explain(code)).not.toMatch(/nothing (was )?changed/i)
  // A committed change whose answer reports a problem is always titled as applied.
  for (const code of ['OUTCOME_AUDIT_PENDING', 'PUBLICATION_FAILED', 'STORE_ERROR', 'unavailable']) expect(committedMessage(code).title).toMatch(/^Applied, but/)
})

test('every check an Access Checker answer can list as not made has its own words', () => {
  expect(unchecked).toEqual(expect.arrayContaining(['address', 'token', 'rate', 'body']))
  expect([...new Set(unchecked)].filter((name) => !uncheckedWords[name])).toEqual([])
})

test('a rate key without words of its own shows as the policy writes it, never as an account', () => {
  expect(keyText('subject')).toBe('account')
  expect(keyText('api_token')).toBe('api_token')
  expect(keyText('constructor')).toBe('constructor')
})
