// A draft save with a lost answer is shared by both editors: the same document
// on the same version, opened in the other editor, is offered only as the
// identical request again, so no second draft change is stored. The Designer
// matches a Changes save in any formatting (formatted text, as Start from
// Version gives); the Changes editor matches the exact text it holds.
// Each file starts its own gateway; designer.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { applyJson, baseline, candidates, designer, discard, finish, open, page, ready, setSummaryRate } from './designer'
import { advanced, dialogButton, go } from './pages'

// lose stores the first draft save and loses its answer; later saves are answered. History cannot be read, so the
// lost answer stays unknown. keys collects each save's request key.
async function lose(keys: string[]) {
  await page.route('**/admin/history/admin*', (route) => route.abort('connectionreset'))
  await page.route('**/admin/candidates', async (route) => {
    if (route.request().method() !== 'POST') return route.continue()
    keys.push(route.request().headers()['idempotency-key'] ?? '')
    if (keys.length > 1) return route.continue()
    await route.fetch()
    return route.abort('failed')
  })
}

async function restore() {
  await page.unroute('**/admin/candidates')
  await page.unroute('**/admin/history/admin*')
}

// paste puts text in the Changes editor, started on the active version.
async function paste(text: string) {
  await go(page, 'Changes')
  await advanced(page)
  const editor = page.getByLabel('Complete Policy Document (JSON)')
  await editor.fill('')
  await editor.fill(text)
}

test.describe.serial('Saves with lost answers across editors', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('a lost save from the Changes page is offered again in the Designer, not saved anew', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 11)
    const before = (await candidates()).length
    const keys: string[] = []
    await lose(keys)
    try {
      await paste(JSON.stringify(document, null, 2))
      await page.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
      await expect(page.getByRole('main').getByText('No answer from the gateway: outcome unknown')).toBeVisible()
      await designer()
      await applyJson(document)
      await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeDisabled()
      const notice = page.getByRole('status').filter({ hasText: 'A save of this document sent earlier has an unknown outcome.' })
      await notice.getByRole('button', { name: 'Send the Identical Request Again', exact: true }).click()
      await expect(page.getByText('Saved as a draft change', { exact: true })).toBeVisible()
    } finally {
      await restore()
    }
    expect(keys).toHaveLength(2)
    expect(keys[1]).toBe(keys[0])
    expect((await candidates()).length).toBe(before + 1)
    await discard()
  })

  test('a lost save from the Designer is offered again on the Changes page, not saved anew', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 12)
    const before = (await candidates()).length
    const keys: string[] = []
    await lose(keys)
    try {
      await designer()
      await applyJson(document)
      await page.getByRole('button', { name: 'Save Changes', exact: true }).click()
      await dialogButton(page, 'Save Draft Change').click()
      await expect(page.getByText(/the draft may or may not have been saved/)).toBeVisible()
      await paste(JSON.stringify(document))
      const form = page.getByRole('region', { name: 'Save a Draft Change' })
      await expect(form.getByRole('button', { name: 'Save Draft and Check', exact: true })).toBeDisabled()
      await form.getByRole('button', { name: 'Send the Identical Request Again', exact: true }).click()
      await expect(form.getByText(/^The gateway checked it: saved as draft change \d+/)).toBeVisible()
    } finally {
      await restore()
    }
    expect(keys).toHaveLength(2)
    expect(keys[1]).toBe(keys[0])
    expect((await candidates()).length).toBe(before + 1)
    await designer()
    await discard()
  })
})
