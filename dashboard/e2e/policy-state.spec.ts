// What the policy pages keep after the gateway or the page moves on: a
// Connect an API request left before the Policy page was ready, the draft
// list behind Advice after Refresh, the temporary rules beside a role on
// Versions, and a role chosen on Versions after a role link.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { flow, node } from './designer'
import { go, versionsPart } from './pages'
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
