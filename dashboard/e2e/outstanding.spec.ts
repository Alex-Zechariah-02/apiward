// A draft save with a lost answer is shared by both editors: the same document
// on the same version, opened in the other editor, is offered only as the
// identical request again, so no second draft change is stored. The Designer
// matches a Changes save in any formatting (formatted text, as Start from
// Version gives); the Changes editor matches the exact text it holds. A Changes
// save settled from the list of unknown outcomes, by a resend or through
// History, leaves the matching draft saved, also when it settles while the
// Policy page is closed and its outcome is dismissed, and another document the
// draft saved meanwhile stays saved. A learned change read as withdrawn is
// never learned again, also by a new draft whose reads of it fail. A save the
// Changes page saw answered counts for the matching draft too, until the trial
// of its draft change has ended.
// Each file starts its own gateway; designer.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { api, applyJson, baseline, candidates, designer, discard, finish, open, page, ready, stagedDraft, vary } from './designer'
import { lose, restore } from './held'
import { activate, advanced, dialogButton, go, resolve, stage } from './pages'
import type { Policy } from '../src/shared/api'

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
    await lose(page, keys)
    await paste(JSON.stringify(document, null, 2))
    await page.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
    await expect(page.getByRole('main').getByText('No answer from the gateway: outcome unknown')).toBeVisible()
    await expect(listed()).toContainText('It could not be looked up')
    await page.unroute('**/admin/history/admin*')
    await listed().getByRole('button', { name: /^Check Its Outcome/ }).click()
    await expect(listed()).toContainText('Applied')
  } finally {
    await restore(page)
  }
  await dismiss()
}

// lostChange saves document from the Changes page with its answer lost, then puts the same document in the draft,
// which offers only the earlier save.
async function lostChange(document: Policy, keys: string[]) {
  await lose(page, keys)
  await paste(JSON.stringify(document, null, 2))
  await page.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
  await expect(page.getByRole('main').getByText('No answer from the gateway: outcome unknown')).toBeVisible()
  // The lookup made when the save is listed fails, so the save stays unresolved.
  await expect(listed()).toContainText('It could not be looked up')
  await designer()
  await applyJson(document)
  await expect(offered()).toBeVisible()
}

async function dismiss() {
  await listed().getByRole('button', { name: /^Dismiss/ }).click()
  await expect(listed()).toHaveCount(0)
}

async function expectSaved(count: number) {
  await dismiss()
  await expectDraftSaved(count)
}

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
    vary(document)
    const before = (await candidates()).length
    const keys: string[] = []
    await lose(page, keys)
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
      await restore(page)
    }
    expect(keys).toHaveLength(2)
    expect(keys[1]).toBe(keys[0])
    expect((await candidates()).length).toBe(before + 1)
    await discard()
  })

  test('a lost save from the Designer is offered again on the Changes page, not saved anew', async () => {
    const document = structuredClone(baseline)
    vary(document)
    const before = (await candidates()).length
    const keys: string[] = []
    await lose(page, keys)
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
      await restore(page)
    }
    expect(keys).toHaveLength(2)
    expect(keys[1]).toBe(keys[0])
    expect((await candidates()).length).toBe(before + 1)
    await designer()
    await discard()
  })

  test('a lost Changes save that a resend from the list settles leaves the same draft saved', async () => {
    const document = structuredClone(baseline)
    vary(document)
    const before = (await candidates()).length
    const keys: string[] = []
    try {
      await lostChange(document, keys)
      await listed().getByRole('button', { name: /^Send the Identical Request Again/ }).click()
      await expect(listed()).toContainText('Applied: saved as draft change')
    } finally {
      await restore(page)
    }
    await expectSaved(before + 1)
    expect(keys).toHaveLength(2)
    expect(keys[1]).toBe(keys[0])
    await discard()
  })

  test('a lost Changes save that History settles leaves the same draft saved', async () => {
    const document = structuredClone(baseline)
    vary(document)
    const before = (await candidates()).length
    const keys: string[] = []
    try {
      await lostChange(document, keys)
      await page.unroute('**/admin/history/admin*')
      await listed().getByRole('button', { name: /^Check Its Outcome/ }).click()
      await expect(listed()).toContainText('Applied')
    } finally {
      await restore(page)
    }
    await expectSaved(before + 1)
    expect(keys).toHaveLength(1)
    await discard()
  })

  test('a lost Changes save that History settles while the Policy page is closed leaves the same draft saved after a dismissal', async () => {
    const document = structuredClone(baseline)
    vary(document)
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
    vary(document)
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

  test('a save the Changes page saw answered leaves the same draft saved, also after a discard', async () => {
    const document = structuredClone(baseline)
    vary(document)
    const before = (await candidates()).length
    await stage(page, { text: JSON.stringify(document, null, 2) })
    await designer()
    for (let round = 0; round < 2; round++) {
      await applyJson(document)
      await expectDraftSaved(before + 1)
      await discard()
    }
  })

  test('a draft change withdrawn on the Changes page is not saved while reads of it fail', async () => {
    const document = structuredClone(baseline)
    vary(document)
    const id = await stage(page, { text: JSON.stringify(document, null, 2) })
    await page.getByRole('button', { name: 'Withdraw', exact: true }).click()
    await dialogButton(page, 'Withdraw Change').click()
    await expect(page.getByText(`Withdrawn: change ${id} can no longer be put on trial.`)).toBeVisible()
    const read = `**/admin/candidates/${id}`
    await page.route(read, (route) => route.abort('connectionreset'))
    try {
      await designer()
      await applyJson(document)
      await expect(page.getByText(/^\d+ unsaved changes?$/)).toBeVisible()
      await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeEnabled()
    } finally {
      await page.unroute(read)
    }
    await discard()
  })

  test('a saved draft whose trial was undone can be saved again', async () => {
    const document = structuredClone(baseline)
    vary(document)
    const before = (await candidates()).length
    await stage(page, { text: JSON.stringify(document, null, 2) })
    await activate(page, 300)
    await designer()
    await applyJson(document)
    // On trial the draft change still stands.
    await expectDraftSaved(before + 1)
    await resolve(page, 'rollback')
    await designer()
    await applyJson(document)
    await stagedDraft()
    expect((await candidates()).length).toBe(before + 2)
    await discard()
  })

  test('a watched save that settles after the draft saved another document leaves that document saved', async () => {
    const lost = structuredClone(baseline)
    vary(lost)
    const other = structuredClone(baseline)
    vary(other)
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
      await restore(page)
    }
    await expectSaved(before + 2)
    expect(keys).toHaveLength(2)
    await discard()
  })
})
