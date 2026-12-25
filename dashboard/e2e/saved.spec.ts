// The Changes page never stores the same document twice on one version: a
// document an answered save stored is shown as saved, in any formatting and
// from either editor, until its draft change is withdrawn or its trial undone.
// Each file starts its own gateway; designer.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { api, applyJson, baseline, candidates, designer, discard, finish, open, page, ready, stagedDraft, vary } from './designer'
import { activate, advanced, dialogButton, go, resolve, stage } from './pages'

const form = () => page.getByRole('region', { name: 'Save a Draft Change' })
const save = () => form().getByRole('button', { name: 'Save Draft and Check', exact: true })
const notice = (id: number) => form().getByText(`This document is already saved as draft change ${id}.`)

function fresh() {
  const document = structuredClone(baseline)
  vary(document)
  return document
}

// paste puts text in the Changes editor, started on the active version.
async function paste(text: string) {
  await go(page, 'Changes')
  await advanced(page)
  const editor = page.getByLabel('Complete Policy Document (JSON)')
  await editor.fill('')
  await editor.fill(text)
}

test.describe.serial('A document saved once', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('an answered save on the Changes page is not sent again, also reformatted and after the page was left', async () => {
    const document = fresh()
    const before = (await candidates()).length
    const id = await stage(page, { text: JSON.stringify(document, null, 2) })
    await expect(notice(id)).toBeVisible()
    await expect(save()).toBeDisabled()
    await go(page, 'Policy')
    for (const text of [JSON.stringify(document, null, 2), JSON.stringify(document)]) {
      await paste(text)
      await expect(notice(id)).toBeVisible()
      await expect(save()).toBeDisabled()
    }
    await form().getByRole('button', { name: `Review Change ${id}`, exact: true }).click()
    await expect(page.getByRole('heading', { name: `Change ${id}`, exact: true })).toBeVisible()
    expect((await candidates()).length).toBe(before + 1)
    await paste(JSON.stringify(fresh()))
    await expect(notice(id)).toHaveCount(0)
    await expect(save()).toBeEnabled()
  })

  test('a save answered on the Policy page counts on the Changes page', async () => {
    const document = fresh()
    await designer()
    await applyJson(document)
    const id = await stagedDraft()
    await discard()
    await paste(JSON.stringify(document, null, 2))
    await expect(notice(id)).toBeVisible()
    await expect(save()).toBeDisabled()
  })

  test('a document with a number the browser rounds is matched by its exact text only', async () => {
    const document = fresh()
    const operation = document.operations.find((item) => item.body !== undefined)
    if (!operation?.body) throw new Error('the policy has no endpoint with a request body')
    const schema = operation.body.schema as { properties?: Record<string, unknown> }
    operation.body.schema = { ...schema, properties: { ...schema.properties, probe: { type: 'number', minimum: 0, maximum: 0.4375 } } }
    // JSON.stringify cannot write the long bounds, so each replaces a placeholder in the text.
    const bounded = (bound: string) => JSON.stringify(document).replace('"maximum":0.4375', `"maximum":${bound}`)
    const id = await stage(page, { text: bounded('0.99999999999999999') })
    await expect(notice(id)).toBeVisible()
    await expect(save()).toBeDisabled()
    await paste(bounded('0.99999999999999998'))
    await expect(save()).toBeEnabled()
    await expect(notice(id)).toHaveCount(0)
  })

  test('a document whose draft change was withdrawn, here or elsewhere, can be saved again', async () => {
    const document = fresh()
    const text = JSON.stringify(document, null, 2)
    const before = (await candidates()).length
    const first = await stage(page, { text })
    await expect(save()).toBeDisabled()
    await page.getByRole('button', { name: 'Withdraw', exact: true }).click()
    await dialogButton(page, 'Withdraw Change').click()
    await expect(page.getByText(`Withdrawn: change ${first} can no longer be put on trial.`)).toBeVisible()
    await expect(save()).toBeEnabled()
    const second = await stage(page, { text })
    expect(second).not.toBe(first)
    expect((await api('DELETE', `/admin/candidates/${second}`, undefined, { 'Idempotency-Key': crypto.randomUUID() })).status).toBe(200)
    await page.getByRole('button', { name: 'Refresh', exact: true }).first().click()
    await expect(save()).toBeEnabled()
    await stage(page, { text })
    expect((await candidates()).length).toBe(before + 3)
  })

  test('a document on trial is saved, and can be saved again once the trial is undone', async () => {
    const text = JSON.stringify(fresh(), null, 2)
    const id = await stage(page, { text })
    await activate(page, 300)
    await expect(notice(id)).toBeVisible()
    await expect(save()).toBeDisabled()
    await resolve(page, 'rollback')
    await expect(save()).toBeEnabled()
    expect(await stage(page, { text })).not.toBe(id)
  })
})
