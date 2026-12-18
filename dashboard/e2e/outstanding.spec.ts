// A draft save with a lost answer is shared by both editors: the same document
// on the same version, opened in the other editor, is offered only as the
// identical request again, so no second draft change is stored. The Designer
// matches a Changes save in any formatting (formatted text, as Start from
// Version gives); the Changes editor matches the exact text it holds. A Changes
// save settled from the list of unknown outcomes, by a resend or through
// History, leaves the matching draft saved, also when it settles while the
// Policy page is closed and its outcome is dismissed, and another document the
// draft saved meanwhile stays saved. A learned change read as withdrawn is
// never learned again, also by a new draft whose reads of it fail.
// Each file starts its own gateway; designer.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { api, applyJson, baseline, candidates, designer, discard, finish, open, page, ready, setSummaryRate, stagedDraft } from './designer'
import { advanced, dialogButton, go } from './pages'
import type { Policy } from '../src/shared/api'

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

// listed is the list of unknown outcomes at the top of the page.
function listed() {
  return page.getByRole('region', { name: /^(A change has an unknown outcome|Outcome found)$/ })
}

// offered is the Policy page's offer to send a matching earlier save again.
function offered() {
  return page.getByRole('status').filter({ hasText: 'A save of this document sent earlier has an unknown outcome.' })
}

// settledAway saves document from the Changes page with its answer lost while the draft holds it, has History settle
// it, and dismisses the outcome, all away from the Policy page.
async function settledAway(document: Policy, keys: string[]) {
  await designer()
  await applyJson(document)
  try {
    await lose(keys)
    await paste(JSON.stringify(document, null, 2))
    await page.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
    await expect(page.getByRole('main').getByText('No answer from the gateway: outcome unknown')).toBeVisible()
    await expect(listed()).toContainText('It could not be looked up')
    await page.unroute('**/admin/history/admin*')
    await listed().getByRole('button', { name: /^Check Its Outcome/ }).click()
    await expect(listed()).toContainText('Applied')
  } finally {
    await restore()
  }
  await dismiss()
}

// lostChange saves document from the Changes page with its answer lost, then puts the same document in the draft,
// which offers only the earlier save.
async function lostChange(document: Policy, keys: string[]) {
  await lose(keys)
  await paste(JSON.stringify(document, null, 2))
  await page.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
  await expect(page.getByRole('main').getByText('No answer from the gateway: outcome unknown')).toBeVisible()
  // The lookup made when the save is listed fails, so the save stays unresolved.
  await expect(listed()).toContainText('It could not be looked up')
  await designer()
  await applyJson(document)
  await expect(offered()).toBeVisible()
}

// dismiss dismisses the found outcome.
async function dismiss() {
  await listed().getByRole('button', { name: /^Dismiss/ }).click()
  await expect(listed()).toHaveCount(0)
}

// expectSaved dismisses the found outcome and checks that the draft stays saved, with count draft changes in all.
async function expectSaved(count: number) {
  await dismiss()
  await expectDraftSaved(count)
}

// expectDraftSaved checks that the Policy page shows the draft saved, with count draft changes in all.
async function expectDraftSaved(count: number) {
  await expect(page.getByText('Saved as a draft change', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeDisabled()
  expect((await candidates()).length).toBe(count)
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

  test('a lost Changes save that a resend from the list settles leaves the same draft saved', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 13)
    const before = (await candidates()).length
    const keys: string[] = []
    try {
      await lostChange(document, keys)
      await listed().getByRole('button', { name: /^Send the Identical Request Again/ }).click()
      await expect(listed()).toContainText('Applied: saved as draft change')
    } finally {
      await restore()
    }
    await expectSaved(before + 1)
    expect(keys).toHaveLength(2)
    expect(keys[1]).toBe(keys[0])
    await discard()
  })

  test('a lost Changes save that History settles leaves the same draft saved', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 14)
    const before = (await candidates()).length
    const keys: string[] = []
    try {
      await lostChange(document, keys)
      await page.unroute('**/admin/history/admin*')
      await listed().getByRole('button', { name: /^Check Its Outcome/ }).click()
      await expect(listed()).toContainText('Applied')
    } finally {
      await restore()
    }
    await expectSaved(before + 1)
    expect(keys).toHaveLength(1)
    await discard()
  })

  test('a lost Changes save that History settles while the Policy page is closed leaves the same draft saved after a dismissal', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 17)
    const before = (await candidates()).length
    const keys: string[] = []
    await settledAway(document, keys)
    await designer()
    await expectDraftSaved(before + 1)
    expect(keys).toHaveLength(1)
    await discard()
  })

  test('a learned draft change read as withdrawn is not learned again by a new draft whose reads of it fail', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 18)
    const keys: string[] = []
    await settledAway(document, keys)
    const candidate = Math.max(...(await candidates()).map((item) => item.id))
    expect((await api('DELETE', `/admin/candidates/${candidate}`, undefined, { 'Idempotency-Key': crypto.randomUUID() })).status).toBe(200)
    await designer()
    await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeEnabled()
    await discard()
    const read = `**/admin/candidates/${candidate}`
    await page.route(read, (route) => route.abort('connectionreset'))
    try {
      await applyJson(document)
      await expect(page.getByText(/^\d+ unsaved changes?$/)).toBeVisible()
      await expect(page.getByText('Saved as a draft change', { exact: true })).toHaveCount(0)
      await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeEnabled()
    } finally {
      await page.unroute(read)
    }
    await discard()
  })

  test('a watched save that settles after the draft saved another document leaves that document saved', async () => {
    const lost = structuredClone(baseline)
    setSummaryRate(lost, 15)
    const other = structuredClone(baseline)
    setSummaryRate(other, 16)
    const before = (await candidates()).length
    const keys: string[] = []
    try {
      await lostChange(lost, keys)
      await applyJson(other)
      await stagedDraft()
      await applyJson(lost)
      await expect(offered()).toBeVisible()
      await applyJson(other)
      await expect(page.getByText('Saved as a draft change', { exact: true })).toBeVisible()
      await page.unroute('**/admin/history/admin*')
      await listed().getByRole('button', { name: /^Check Its Outcome/ }).click()
      await expect(listed()).toContainText('Applied')
    } finally {
      await restore()
    }
    await expectSaved(before + 2)
    expect(keys).toHaveLength(2)
    await discard()
  })
})
