// What the policy pages keep after the gateway or the page moves on: a
// Connect an API request left before the Policy page was ready, the draft
// list behind Advice after Refresh, the temporary rules beside a role on
// Versions, a role chosen on Versions after a role link, a copy the browser
// refuses, JSON typed and not applied when the page is left or Connect an API
// is asked for, and a search for a rule or a version.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { flow, node } from './designer'
import { bump, dialogButton, go, versionsPart } from './pages'
import { admin, adminCall, finish, open, ready } from './setup'

interface Permit {
  role: string
  operation: string
}

// addRule adds a temporary rule through the Admin API, as another administrator would.
async function addRule(): Promise<number> {
  const rules = await adminCall('GET', '/admin/overrides')
  const body = { type: 'containment', control: 'permit', operation: 'inventory.stock.adjust', role: 'OPERATIONS', expires_in_seconds: 120 }
  const reply = await adminCall('POST', '/admin/overrides', body, { 'If-Match': rules.etag, 'Idempotency-Key': crypto.randomUUID() })
  expect(reply.status).toBe(201)
  return (reply.body as { override: number }).override
}

async function revokeRule(id: number) {
  const rules = await adminCall('GET', '/admin/overrides')
  const reply = await adminCall('DELETE', `/admin/overrides/${id}`, undefined, { 'If-Match': rules.etag, 'Idempotency-Key': crypto.randomUUID() })
  expect(reply.status).toBe(200)
}

test.describe.serial('policy state', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterEach(async () => {
    await admin.unrouteAll({ behavior: 'ignoreErrors' })
  })

  test.afterAll(finish)

  test('a Connect an API request left before the Policy page is ready does not open the flow on a later visit', async () => {
    await go(admin, 'APIs')
    await admin.route(/\/admin\/policy$/, () => new Promise<void>(() => {}))
    await admin.getByRole('main').getByRole('button', { name: 'Connect an API', exact: true }).click()
    await expect(admin).toHaveURL(/#\/policy$/)
    await go(admin, 'Overview')
    await admin.unrouteAll({ behavior: 'ignoreErrors' })
    const read = admin.waitForResponse(/\/admin\/policy$/)
    await go(admin, 'Policy')
    await read
    // The flow would open together with the draft and its editing bar. An open dialog hides both from roles, not from CSS.
    await expect(node('role:CUSTOMER', admin)).toBeVisible()
    await expect(admin.locator('.designer-bar button', { hasText: 'Connect an API' })).toBeVisible()
    await expect(flow(admin)).toHaveCount(0)
  })

  test('Copy on the JSON tab says when the browser refuses it or has no clipboard', async () => {
    await go(admin, 'Policy')
    await admin.getByRole('tab', { name: 'JSON', exact: true }).click()
    const editor = admin.getByLabel('Complete Policy Document (JSON)', { exact: true })
    const original = await editor.inputValue()
    const failed = admin.getByRole('button', { name: 'Copy Failed', exact: true })
    try {
      for (const offered of [true, false]) {
        await admin.evaluate((present) => {
          const value = present ? { writeText: () => Promise.reject(new Error('refused')) } : undefined
          Object.defineProperty(navigator, 'clipboard', { configurable: true, value })
        }, offered)
        // A new text clears the result of the copy before it.
        await editor.fill(`${original}${offered ? '\n' : '\n\n'}`)
        await expect(failed).toHaveCount(0)
        await admin.getByRole('button', { name: 'Copy', exact: true }).click()
        await expect(failed).toBeVisible()
      }
    } finally {
      await admin.evaluate(() => Reflect.deleteProperty(navigator, 'clipboard'))
    }
    await editor.fill(original)
  })

  test('JSON typed and not applied outlives leaving the page and is applied before Connect an API opens', async () => {
    const editor = admin.getByLabel('Complete Policy Document (JSON)', { exact: true })
    const connect = () => admin.getByRole('main').getByRole('button', { name: 'Connect an API', exact: true }).click()
    const close = async () => {
      await flow(admin).getByRole('button', { name: 'Close', exact: true }).click()
      await expect(flow(admin)).toHaveCount(0)
    }
    await go(admin, 'Policy')
    await admin.getByRole('tab', { name: 'JSON', exact: true }).click()
    const original = await editor.inputValue()
    // Another layout than the page's own shows whether the text was applied.
    const typed = `${bump(original, 1)}\n`
    await editor.fill(typed)
    await go(admin, 'Overview')
    await go(admin, 'Policy')
    await expect(editor).toHaveValue(typed)
    // A link to one box does not take the page off the text either.
    await admin.evaluate(
      () =>
        new Promise<void>((done) => {
          addEventListener('hashchange', () => requestAnimationFrame(() => done()), { once: true })
          location.hash = '#/policy?select=role%3ACUSTOMER'
        }),
    )
    await expect(editor).toHaveValue(typed)
    await connect()
    await expect(flow(admin)).toBeVisible()
    await close()
    await expect(editor).toHaveValue(typed.trimEnd())

    // Text that cannot be applied stays, whichever page asks for the flow.
    await editor.fill('{ "roles": ')
    await connect()
    await expect(admin.locator('#designer-json-document-error')).toContainText('$:')
    await expect(flow(admin)).toHaveCount(0)
    await go(admin, 'APIs')
    await connect()
    await expect(editor).toHaveValue('{ "roles": ')
    await expect(admin.getByText('Connect an API opens once it is applied or discarded.', { exact: false })).toBeVisible()
    await expect(flow(admin)).toHaveCount(0)
    await admin.getByRole('button', { name: 'Discard', exact: true }).click()
    await dialogButton(admin, 'Discard Draft').click()
    await expect(flow(admin)).toBeVisible()
    await close()
    await expect(editor).toHaveValue(original)
    await admin.getByRole('tab', { name: 'Canvas', exact: true }).click()
  })

  test('a search for a rule or a version opens its page on that item', async () => {
    const rule = await addRule()
    const search = admin.getByRole('searchbox', { name: 'Search', exact: true })
    try {
      await go(admin, 'Overview')
      await search.fill(`rule ${rule}`)
      await search.press('Enter')
      await expect(admin.getByRole('heading', { level: 1, name: 'Temporary Rules', exact: true })).toBeVisible()
      await expect(admin.locator('[data-target="true"] td').first()).toHaveText(String(rule))
      await search.fill('version 1')
      await search.press('Enter')
      await expect(admin.getByRole('heading', { level: 1, name: 'Versions', exact: true })).toBeVisible()
      await expect(admin.getByRole('button', { name: 'Inspect version 1', exact: true })).toHaveAttribute('aria-pressed', 'true')
      await search.fill('version 99999999999999999999')
      await search.press('Enter')
      await expect(admin.getByText('No version has a number that large.')).toBeVisible()
    } finally {
      await revokeRule(rule)
    }
  })

  test("Advice's Refresh reads the draft changes again", async () => {
    await go(admin, 'Advice')
    const choice = admin.getByRole('main').getByLabel('Policy', { exact: true })
    await expect(choice.locator('option')).not.toHaveCount(0)
    const policy = await adminCall('GET', '/admin/policy')
    const document = policy.body.document as { permits: Permit[] }
    const permits = [...document.permits, { role: 'CUSTOMER', operation: 'reports.sales' }]
    const saved = await adminCall('POST', '/admin/candidates', { policy: { ...document, permits } }, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })
    expect(saved.status).toBe(201)
    const id = (saved.body as { candidate: { id: number } }).candidate.id
    await expect(choice.locator(`option[value="${id}"]`)).toHaveCount(0)
    await admin.getByRole('main').getByRole('button', { name: 'Refresh', exact: true }).click()
    await expect(choice.locator(`option[value="${id}"]`)).toHaveCount(1)
    // A chosen draft withdrawn elsewhere is dropped from the choice at the next Refresh.
    await choice.selectOption(String(id))
    const withdrawn = await adminCall('DELETE', `/admin/candidates/${id}`, undefined, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })
    expect(withdrawn.status).toBeLessThan(300)
    await admin.getByRole('main').getByRole('button', { name: 'Refresh', exact: true }).click()
    await expect(choice.locator(`option[value="${id}"]`)).toHaveCount(0)
    await expect(admin.getByRole('main').getByText(/^Checked with rule set [^,]+\.$/)).toBeVisible()
  })

  test('Versions lists a temporary rule that starts and drops one that ends while the page is open', async () => {
    await go(admin, 'Versions')
    const main = admin.getByRole('main')
    await main.getByRole('tab', { name: /^OPERATIONS \d+$/ }).click()
    const panel = main.getByRole('tabpanel', { name: 'Roles', exact: true }).getByRole('tabpanel')
    const id = await addRule()
    await expect(panel).toContainText(`Rule ${id}: OPERATIONS may not call inventory.stock.adjust, until`)
    await revokeRule(id)
    await expect(panel).not.toContainText(`Rule ${id}:`)
  })

  test('a role chosen on Versions after a role link stays chosen across the Versions tabs', async () => {
    await admin.evaluate(() => {
      location.hash = '#/versions?role=OPERATIONS'
    })
    const main = admin.getByRole('main')
    await expect(main.getByRole('tab', { name: /^OPERATIONS \d+$/ })).toHaveAttribute('aria-selected', 'true')
    await main.getByRole('tab', { name: /^CUSTOMER \d+$/ }).click()
    await versionsPart(admin, 'Endpoints')
    await versionsPart(admin, 'Roles')
    await expect(main.getByRole('tab', { name: /^CUSTOMER \d+$/ })).toHaveAttribute('aria-selected', 'true')
  })
})
