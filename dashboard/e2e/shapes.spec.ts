// Policy documents in the shapes the gateway writes: omitted lists come back
// as null, endpoints may carry members of compiled-in modules, and lists
// whose order carries no meaning may come back reordered. Also the documents
// the page and the gateway must judge alike: nesting, schema keywords, wildcards,
// and a browser method no endpoint uses.

import { expect, test } from '@playwright/test'
import type { Policy } from '../src/shared/api'
import { maxNesting, schemaKeywords } from '../src/shared/contract'
import { api, applyJson, baseline, designer, discard, finish, formItem, open, page, ready, stagedDraft, vary } from './designer'
import { dialogButton } from './pages'

// The gateway's own answer is reused, so it differs only by the edit.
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

// bodySchema gives reports.summary a body rule with this schema and opens its editor.
async function bodySchema(schema: unknown) {
  const document: Policy = structuredClone(baseline)
  const operation = document.operations.find((item) => item.id === 'reports.summary')
  if (!operation) throw new Error('expected reports.summary in baseline')
  operation.body = { max_bytes: 1024, schema }
  await applyJson(document)
  await page.getByRole('tab', { name: 'Form', exact: true }).click()
  await formItem('Endpoint reports.summary')
  return page.getByLabel('Body Schema (JSON)', { exact: true })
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
      // The second name is a legal module ID that every object also inherits.
      Object.assign(summary(document), { example_module: { units: 2 }, constructor: { units: 3 } })
    })
    await page.getByRole('tab', { name: 'JSON', exact: true }).click()
    await expect(page.getByLabel('Complete Policy Document (JSON)', { exact: true })).toHaveValue(/"example_module": \{\s*"units": 2\s*\}/)
    // The document with an edit still applies, and its save carries the member; this gateway, without the module, refuses it.
    const document: Policy = JSON.parse(await page.getByLabel('Complete Policy Document (JSON)', { exact: true }).inputValue())
    vary(document)
    await applyJson(document)
    await page.getByRole('button', { name: 'Save Changes', exact: true }).click()
    const sent = page.waitForRequest((request) => request.method() === 'POST' && request.url().endsWith('/admin/candidates'))
    await dialogButton(page, 'Save Draft Change').click()
    expect(summary((await sent).postDataJSON().policy)).toMatchObject({ example_module: { units: 2 }, constructor: { units: 3 } })
    // Discard waits for the save's answer, and discard() skips a button that is off.
    await expect(page.getByRole('button', { name: 'Discard', exact: true })).toBeEnabled()
    await discard()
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

  test('a schema nested deeper than any policy is refused before the page walks it', async () => {
    const editor = await bodySchema({ type: 'object', properties: {}, additionalProperties: false })
    await editor.fill('{"properties":'.repeat(2000) + '{}' + '}'.repeat(2000))
    await expect(page.getByText(`The JSON is nested more than ${maxNesting} levels deep, more than any policy may be.`, { exact: true })).toBeVisible()
    await discard()
  })

  test('the rules in words state every schema keyword', async () => {
    const schema = {
      type: 'object', additionalProperties: false, required: ['name'],
      properties: {
        name: { type: 'string', minLength: 2, maxLength: 9, enum: ['ab', 'cd'] },
        units: { type: 'integer', minimum: 1, maximum: 5 },
        tags: { type: 'array', minItems: 1, maxItems: 3, items: { type: 'object', properties: {}, additionalProperties: false } },
      },
    }
    for (const keyword of schemaKeywords) expect(JSON.stringify(schema)).toContain(`"${keyword}":`)
    await bodySchema(schema)
    await page.getByText('These Rules in Words', { exact: true }).click()
    const rows = page.getByRole('region', { name: 'Request rules of reports.summary' }).locator('tbody tr')
    const cells = await rows.evaluateAll((list) => list.map((row) => [...row.querySelectorAll('td')].map((cell) => cell.textContent)))
    expect(cells).toEqual([
      ['name', 'body', 'string', 'required', 'one of "ab", "cd"; 2 to 9 characters'],
      ['units', 'body', 'integer', 'optional', '1 to 5'],
      ['tags', 'body', 'array', 'optional', '1 to 3 items'],
      ['tags[]', 'body', 'object', 'every element', 'no other members'],
    ])
    await discard()
  })

  test('a browser method that no endpoint uses any more is an issue until it is cleared', async () => {
    const document: Policy = structuredClone(baseline)
    const last = document.operations.find(({ id }) => id === 'inventory.stock.adjust')
    const entry = document.apis.find(({ id }) => id === last?.api)
    if (!last || !entry) throw new Error('expected inventory.stock.adjust in baseline')
    entry.cors = { origins: ['https://shop.example.com'], methods: ['GET', last.method] }
    document.operations = document.operations.filter(({ id, api: owner, method }) => id === last.id || owner !== last.api || method !== last.method)
    document.permits = document.permits.filter((permit) => document.operations.some(({ id }) => id === permit.operation))
    await applyJson(document)
    await page.getByRole('tab', { name: 'Form', exact: true }).click()
    const issue = page.getByRole('region', { name: 'Issues' }).getByText(`No endpoint of this API uses ${last.method} any more`, { exact: false })
    await formItem(`Endpoint ${last.id}`)
    await expect(issue).toHaveCount(0)
    await page.getByRole('button', { name: 'Delete endpoint', exact: true }).click()
    await dialogButton(page, 'Delete Box').click()
    await expect(issue).toBeVisible()
    await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeDisabled()
    await formItem(`API ${entry.id}`)
    const method = page.getByRole('checkbox', { name: `${last.method} (no endpoint uses it)`, exact: true })
    await expect(method).toBeChecked()
    await method.click()
    await expect(method).toHaveCount(0)
    await expect(issue).toHaveCount(0)
    await stagedDraft()
    await discard()
  })

  test('Any Origin is offered exactly where the gateway accepts it', async () => {
    const { etag } = await api('GET', '/admin/policy')
    for (const auth of ['none', 'required'])
      for (const credentials of [false, true]) {
        const document: Policy = structuredClone(baseline)
        const reports = document.operations.filter((operation) => operation.api === 'reports')
        for (const operation of reports) {
          operation.auth = auth
          if (operation.rate) operation.rate.key = 'client_address'
        }
        if (auth === 'none') document.permits = document.permits.filter((permit) => !reports.some(({ id }) => id === permit.operation))
        const entry = document.apis.find(({ id }) => id === 'reports')
        if (!entry) throw new Error('expected the reports API in baseline')
        entry.cors = { origins: ['https://shop.example.com'], methods: ['GET'], ...(credentials ? { credentials } : {}) }
        await applyJson(document)
        await page.getByRole('tab', { name: 'Form', exact: true }).click()
        await formItem('API reports')
        const offered = await page.getByLabel('Any Origin (*)', { exact: true }).isEnabled()
        entry.cors.origins = ['*']
        const reply = await api('POST', '/admin/candidates', { policy: document }, { 'If-Match': etag, 'Idempotency-Key': crypto.randomUUID() })
        if (!offered) expect(JSON.stringify(reply.body)).toContain('CORS_WILDCARD_NOT_ALLOWED')
        expect(reply.status === 201, `${auth}, credentials ${credentials}`).toBe(offered)
      }
    await discard()
  })
})
