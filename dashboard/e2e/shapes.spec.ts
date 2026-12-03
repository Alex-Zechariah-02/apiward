// Policy documents in the shapes the gateway writes: omitted lists come back
// as null, endpoints may carry members of compiled-in modules, and lists
// whose order carries no meaning may come back reordered.

import { expect, test } from '@playwright/test'
import type { Policy } from '../src/shared/api'
import { applyJson, baseline, designer, discard, finish, open, page, ready } from './designer'
import { dialogButton } from './pages'

// served answers GET /admin/policy with the gateway's own answer, its
// document changed by edit.
async function served(edit: (document: Record<string, unknown>) => void) {
  await page.route('**/admin/policy', async (route) => {
    if (route.request().method() !== 'GET') return route.continue()
    const response = await route.fetch()
    const answer = await response.json()
    edit(answer.document)
    await route.fulfill({ response, json: answer })
  })
  await page.reload()
  await designer()
}

function summary(document: Record<string, unknown>): Record<string, unknown> {
  const operations = document.operations
  if (!Array.isArray(operations)) throw new Error('expected operations in the policy')
  const found = operations.find((operation) => operation?.id === 'reports.summary')
  if (!found) throw new Error('expected reports.summary in the policy')
  return found
}

test.describe.serial('Policy document shapes', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterEach(async () => {
    await page.unroute('**/admin/policy')
  })

  test.afterAll(finish)

  test('a policy whose omitted lists come back as null opens in the Designer', async () => {
    await served((document) => {
      document.permits = null
    })
    await expect(page.getByText(/unexpected answer shape/)).toHaveCount(0)
    await page.getByRole('tab', { name: 'JSON', exact: true }).click()
    await expect(page.getByLabel('Complete Policy Document (JSON)', { exact: true })).toHaveValue(/"permits": \[\]/)
  })

  test('an endpoint keeps the members of a compiled-in module', async () => {
    await served((document) => {
      summary(document).example_module = { units: 2 }
    })
    await page.getByRole('tab', { name: 'JSON', exact: true }).click()
    await expect(page.getByLabel('Complete Policy Document (JSON)', { exact: true })).toHaveValue(/"example_module": \{\s*"units": 2\s*\}/)
  })

  test('reordered hosts are not listed as a change', async () => {
    await served((document) => {
      summary(document).when = { hosts: ['a.example.test', 'b.example.test'] }
    })
    const document: Policy = structuredClone(baseline)
    const operation = document.operations.find((item) => item.id === 'reports.summary')
    if (!operation) throw new Error('expected reports.summary in baseline')
    operation.when = { hosts: ['b.example.test', 'a.example.test'] }
    // A real change on another endpoint opens the dialog; the reordered one must not be listed.
    const other = document.operations.find((item) => item.id !== 'reports.summary' && item.rate)
    if (!other?.rate) throw new Error('expected another endpoint with a rate rule in baseline')
    other.rate.count += 1
    await applyJson(document)
    await page.getByRole('button', { name: 'Save Changes', exact: true }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog.locator('li')).toHaveCount(1)
    await expect(dialog.locator('li code')).toHaveText(other.id)
    await page.keyboard.press('Escape')
    await expect(dialogButton(page, 'Save Draft Change')).toHaveCount(0)
    await discard()
  })
})
