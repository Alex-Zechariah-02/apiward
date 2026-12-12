// The saved state of the Policy page follows the gateway: a change withdrawn
// elsewhere no longer blocks saving, and a change stored without its audit
// record still counts as saved so no duplicate is sent.

import { expect, test } from '@playwright/test'
import { api, applyJson, baseline, candidates, currentPolicy, designer, discard, finish, formItem, open, page, ready, restoreBaseline, stagedDraft } from './designer'
import { activate, dialogButton, resolve, stage } from './pages'

function setSummaryRate(document: typeof baseline, count: number) {
  const op = document.operations.find((operation) => operation.id === 'reports.summary')
  if (!op?.rate) throw new Error('expected reports.summary rate rule in baseline')
  op.rate.count = count
}

test.describe.serial('Saved draft changes', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('a withdrawn draft change no longer marks the draft as saved', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 4)
    await applyJson(document)
    const candidate = await stagedDraft()
    await page.getByRole('link', { name: 'Access Checker', exact: true }).click()
    expect((await api('DELETE', `/admin/candidates/${candidate}`, undefined, { 'Idempotency-Key': crypto.randomUUID() })).status).toBe(200)
    await designer()
    await expect(page.getByText('Saved as a draft change', { exact: true })).toHaveCount(0)
    await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeEnabled()
    await discard()
  })

  test('a draft change stored without its record still counts as saved', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 5)
    await applyJson(document)
    const before = (await candidates()).length
    let posts = 0
    await page.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      posts++
      const raw: unknown = await (await route.fetch()).json()
      const stored = typeof raw === 'object' && raw !== null ? (raw as Record<string, unknown>) : null
      const receipt = stored && typeof stored.receipt === 'object' && stored.receipt !== null ? (stored.receipt as Record<string, unknown>) : null
      const candidate = stored && typeof stored.candidate === 'object' && stored.candidate !== null ? (stored.candidate as Record<string, unknown>) : null
      if (typeof receipt?.transition_id !== 'string' || typeof candidate?.id !== 'number') throw new Error('unexpected candidate response shape')
      await route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ transition_id: receipt.transition_id, outcome: 'committed', reason: 'OUTCOME_AUDIT_PENDING', candidate: candidate.id }),
      })
    })
    try {
      await page.getByRole('button', { name: 'Save Changes', exact: true }).click()
      await dialogButton(page, 'Save Draft Change').click()
      await expect(page.getByText('Saved as a draft change', { exact: true })).toBeVisible()
      await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeDisabled()
      expect(posts).toBe(1)
      expect((await candidates()).length).toBe(before + 1)
    } finally {
      await page.unroute('**/admin/candidates')
    }
    await discard()
  })

  test('a saved draft rebased onto a newer version can be saved again', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 6)
    await applyJson(document)
    const first = await stagedDraft()
    // Another change becomes the active version; the first draft change still stands.
    const other = structuredClone(baseline)
    other.operations.find((operation) => operation.id === 'orders.all')!.access = 'deny'
    await stage(page, { text: JSON.stringify(other) })
    await activate(page, 300)
    await resolve(page, 'confirm')
    const newRevision = (await currentPolicy()).id
    await designer()
    await page.getByRole('button', { name: `Keep My Draft and Base It on Version ${newRevision}`, exact: true }).click()
    await expect(page.getByText('Saved as a draft change', { exact: true })).toHaveCount(0)
    const second = await stagedDraft()
    expect(second).not.toBe(first)
    expect((await api('GET', `/admin/candidates/${second}`)).body.document).toEqual(document)
    await restoreBaseline()
  })

  test('an issue shown from the Form view opens its box there', async () => {
    const document = structuredClone(baseline)
    const upstream = document.upstreams[0]
    upstream.dial = ''
    delete upstream.url
    await applyJson(document)
    await page.getByRole('tab', { name: 'Form', exact: true }).click()
    await formItem('Role CUSTOMER')
    await page.getByRole('region', { name: 'Issues', exact: true }).getByRole('button', { name: 'Show', exact: true }).click()
    await expect(page.getByRole('region', { name: `Service address ${upstream.id}`, exact: true })).toBeVisible()
    await page.getByRole('tab', { name: 'Canvas', exact: true }).click()
    await discard()
  })
})
