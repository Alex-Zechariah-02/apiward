// What the Designer keeps when its draft moves under it: the check after a
// lost save answer, a lost save History or a resend from Changes settles as saved, a linked box the draft gains, a selection or trace role
// the document drops, the group of an endpoint whose API appears, a typed ID
// after Discard, unapplied input when the tab closes, the template note after
// a save, Copy after an edit, and TLS profiles still being read; and the
// canvas's least height, a choice made while the cards open, the check list's focus and look, and a new body rule.
// Each file starts its own gateway; designer.ts holds the shared steps.

import { expect, test } from '@playwright/test'
import type { Policy } from '../src/shared/api'
import { startBody } from '../src/policy/designer/model'
import { held, lookups, lose } from './held'
import { advanced, dialogButton, go } from './pages'
import { applyJson, baseline, designer, discard, finish, flow, formItem, next, node, open, page, ready, selected, stagedDraft, zoom } from './designer'

function without(role: string): Policy {
  const document = structuredClone(baseline)
  document.roles = document.roles.filter((item) => item.id !== role)
  document.permits = document.permits.filter((permit) => permit.role !== role)
  return document
}

// conflict types an ID another role has into RIDER's form, which the draft does not take.
async function conflict() {
  await page.getByRole('tab', { name: 'Form', exact: true }).click()
  await formItem('Role RIDER')
  const field = page.getByRole('region', { name: 'Role RIDER', exact: true }).getByLabel('Role ID', { exact: true })
  await field.fill('CUSTOMER')
  await expect(page.getByText(/^Another role already uses the ID CUSTOMER\. The draft keeps the ID RIDER/)).toBeVisible()
  return field
}

test.describe.serial('Designer state', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterEach(async () => {
    await page.unrouteAll({ behavior: 'ignoreErrors' })
    await discard()
    await designer()
  })

  test.afterAll(finish)

  test('a lost save History confirms counts as saved after its result is dismissed, and a later edit saves', async () => {
    await applyJson(without('RIDER'))
    // History answers only after the unknown outcome is shown, so the look-up cannot settle it first.
    const release = await lookups(page)
    await page.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      await route.fetch()
      await route.abort('failed')
    })
    const unknown = page.getByText('No answer from the gateway: the draft may or may not have been saved.', { exact: true })
    const save = page.getByRole('button', { name: 'Save Changes', exact: true })
    try {
      await save.click()
      await dialogButton(page, 'Save Draft Change').click()
      await expect(unknown).toBeVisible()
    } finally {
      release()
      await page.unroute('**/admin/candidates')
    }
    const found = page.getByRole('region', { name: 'Outcome found' })
    await page.unroute('**/admin/history/admin*')
    await expect(found).toContainText('Applied: the gateway recorded it')
    await found.getByRole('button', { name: /^Dismiss/ }).click()
    await page.getByRole('link', { name: 'Access Checker', exact: true }).click()
    await designer()
    await expect(page.getByText('Saved as a draft change', { exact: true })).toBeVisible()
    await expect(unknown).toHaveCount(0)
    await expect(save).toBeDisabled()
    await applyJson(without('CUSTOMER'))
    await expect(save).toBeEnabled()
    await discard()
  })

  test('a lost save a resend from Changes settles counts as saved', async () => {
    const document = structuredClone(baseline)
    document.permits.push({ role: 'RIDER', operation: 'reports.sales' })
    await applyJson(document)
    // The gateway stores the change, the answer never arrives, and History cannot be read.
    await lose(page)
    const saved = page.waitForRequest((request) => request.method() === 'POST' && request.url().endsWith('/admin/candidates'))
    try {
      await page.getByRole('button', { name: 'Save Changes', exact: true }).click()
      await dialogButton(page, 'Save Draft Change').click()
      await expect(page.getByText('No answer from the gateway: the draft may or may not have been saved.', { exact: true })).toBeVisible()
    } finally {
      await page.unroute('**/admin/candidates')
    }
    const sent = (await saved).postData() ?? ''
    // The same document on the same version, pasted in Changes, is the same request.
    await go(page, 'Changes')
    await advanced(page)
    const main = page.getByRole('main')
    const editor = main.getByLabel('Complete Policy Document (JSON)')
    await editor.fill('')
    await editor.fill(sent.slice('{"policy":'.length, -1))
    await main.getByRole('button', { name: 'Send the Identical Request Again', exact: true }).click()
    await expect(main.getByText(/^The gateway checked it: saved as draft change \d+/)).toBeVisible()
    await designer()
    await expect(page.getByText('Saved as a draft change', { exact: true })).toBeVisible()
  })

  test('a second Check after a lost save answer aborts the first read', async () => {
    const document = structuredClone(baseline)
    document.permits.push({ role: 'CUSTOMER', operation: 'reports.sales' })
    await applyJson(document)
    // History cannot be read, so the outcome stays unknown and the Designer's own Check is what remains.
    await lose(page)
    await page.getByRole('button', { name: 'Save Changes', exact: true }).click()
    await dialogButton(page, 'Save Draft Change').click()
    await expect(page.getByText('No answer from the gateway: the draft may or may not have been saved.')).toBeVisible()
    const aborted = await held(page, /\/admin\/candidates$/, () => page.getByRole('button', { name: 'Check', exact: true }).click())
    await page.getByRole('button', { name: 'Check', exact: true }).click()
    await aborted()
    await page.unroute('**/admin/history/admin*')
  })

  test('a linked box the draft lacks is selected once the draft gains it', async () => {
    await page.evaluate(() => {
      location.hash = '#/policy?select=role%3AAUDITOR'
    })
    await expect(page.getByRole('heading', { level: 1, name: 'Policy' })).toBeVisible()
    await expect(selected()).toHaveCount(0)
    const document = structuredClone(baseline)
    document.roles.push({ id: 'AUDITOR' })
    await applyJson(document)
    await expect(selected()).toContainText('AUDITOR')
  })

  test('a selected role the document drops selects nothing', async () => {
    await node('role:CUSTOMER').click()
    await expect(selected()).toBeVisible()
    await applyJson(without('CUSTOMER'))
    await page.getByRole('tab', { name: 'Canvas', exact: true }).click()
    await expect(selected()).toHaveCount(0)
  })

  test('a trace role the document drops traces no token', async () => {
    await page.getByRole('button', { name: 'Trace', exact: true }).click()
    await page.getByLabel('What', { exact: true }).selectOption('orders.all')
    await page.getByLabel('Who', { exact: true }).selectOption('role:SUPPORT')
    await applyJson(without('SUPPORT'))
    await page.getByRole('tab', { name: 'Canvas', exact: true }).click()
    await expect(page.getByRole('complementary', { name: 'Trace policy document' })).toContainText('401: a valid token is required')
    await page.getByRole('button', { name: 'Trace', exact: true }).click()
  })

  test('a selected endpoint whose API is connected shows in that API group, open', async () => {
    const document = structuredClone(baseline)
    for (const operation of document.operations) if (operation.id === 'reports.summary') operation.api = 'missing'
    await applyJson(document)
    await page.getByRole('tab', { name: 'Form', exact: true }).click()
    await formItem('Endpoint reports.summary')
    await page.getByRole('tab', { name: 'Canvas', exact: true }).click()
    await expect(node('operation:reports.summary')).toBeVisible()
    await page.locator('.designer-bar').getByRole('button', { name: 'Connect an API', exact: true }).click()
    await flow().getByLabel('Service Address', { exact: true }).selectOption('reports-svc')
    await next().click()
    await flow().getByLabel('API ID', { exact: true }).fill('missing')
    await next().click()
    await flow().getByLabel('Path', { exact: true }).first().fill('/reports/daily')
    await next().click()
    await flow().getByRole('group', { name: /^missing\.daily/ }).getByLabel('OPERATIONS', { exact: true }).check()
    await next().click()
    await next().click()
    await next().click()
    await next().click()
    await flow().getByRole('button', { name: 'Add to the Draft', exact: true }).click()
    await expect(flow()).toHaveCount(0)
    await expect(node('operation:reports.summary')).toBeVisible()
  })

  test('Discard resets an ID the draft never took', async () => {
    const field = await conflict()
    await discard()
    await expect(field).toHaveValue('RIDER')
    await page.getByRole('tab', { name: 'Canvas', exact: true }).click()
  })

  test('closing the tab warns about an ID the draft has not taken', async () => {
    await conflict()
    const warned = await page.evaluate(() => {
      const event = new Event('beforeunload', { cancelable: true })
      window.dispatchEvent(event)
      return event.defaultPrevented
    })
    expect(warned).toBe(true)
  })

  test('the template note leaves once the draft is saved', async () => {
    await page.getByText('Templates', { exact: true }).click()
    await page.getByRole('button', { name: 'Apply: limit sign-in attempts', exact: true }).click()
    const note = page.getByText(/^Template applied to the draft: .* Nothing is saved/)
    await expect(note).toBeVisible()
    await stagedDraft()
    await expect(note).toHaveCount(0)
  })

  test('Copy says Copied only for the text that was copied', async () => {
    await page.getByRole('tab', { name: 'JSON', exact: true }).click()
    await page.evaluate(() => {
      navigator.clipboard.writeText = () => new Promise<void>((done) => document.addEventListener('release-copy', () => done(), { once: true }))
    })
    try {
      await page.getByRole('button', { name: 'Copy', exact: true }).click()
      const editor = page.getByLabel('Complete Policy Document (JSON)', { exact: true })
      await editor.fill((await editor.inputValue()) + '\n')
      await page.evaluate(() => document.dispatchEvent(new Event('release-copy')))
      await expect(page.getByRole('button', { name: 'Copied', exact: true })).toHaveCount(0)
      await expect(page.getByRole('button', { name: 'Copy', exact: true })).toBeVisible()
    } finally {
      await page.evaluate(() => Reflect.deleteProperty(navigator.clipboard, 'writeText'))
    }
    expect(await page.evaluate(() => navigator.clipboard.writeText.toString())).toContain('[native code]')
  })

  test('TLS profiles still being read are not offered as none', async () => {
    await page.route('**/admin/tls-profiles', () => new Promise<void>(() => {}))
    await go(page, 'Overview')
    await designer()
    await page.locator('.designer-bar').getByRole('button', { name: 'Connect an API', exact: true }).click()
    await flow().getByLabel('Service Address ID', { exact: true }).fill('billing-svc')
    await flow().getByLabel('Address', { exact: true }).fill('https://billing.internal:8443')
    await expect(flow().getByLabel('TLS Profile', { exact: true })).toBeDisabled()
    await expect(flow().getByText(/profiles are still being read/)).toBeVisible()
    await flow().getByRole('button', { name: 'Close', exact: true }).click()
    await dialogButton(page, 'Discard Input').click()
  })

  test('a short window gives the canvas the same least height on wide and narrow screens', async () => {
    const height = async (width: number) => {
      await page.setViewportSize({ width, height: 500 })
      // Two frames: the canvas measures itself after the resize.
      await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))))
      return (await page.locator('.designer-canvas').boundingBox())?.height
    }
    const wide = await height(1280)
    const narrow = await height(767)
    await page.setViewportSize({ width: 1440, height: 900 })
    expect(wide).toBeGreaterThan(0)
    expect(narrow).toBe(wide)
  })

  test('an endpoint chosen while Expand All opens the cards comes into view at a readable size, even wider than the canvas', async () => {
    await designer()
    const original = page.viewportSize()
    if (!original) throw new Error('expected page viewport size')
    await page.setViewportSize({ width: 320, height: 900 })
    try {
      // Both clicks in one task: the choice comes before the cards have opened.
      await page.getByRole('button', { name: 'Expand All', exact: true }).evaluate((button: HTMLElement) => {
        button.click()
        document.querySelector<HTMLElement>('[data-box="operation:inventory.stock.read"]')?.click()
      })
      await expect(selected()).toBeVisible()
      // The cards open in a fraction of a second; a fit that came late would show by then.
      await page.waitForTimeout(1_500)
      expect(await zoom()).toBe(0.85)
      await selected().getByRole('button', { name: 'Close', exact: true }).press('Enter')
      await expect(selected()).toHaveCount(0)
      const back = await zoom()
      await page.getByRole('button', { name: 'Fit', exact: true }).press('Enter')
      expect(await zoom()).toBe(back)
    } finally {
      await page.setViewportSize(original)
    }
  })

  test('an endpoint\'s check rows lead to their controls, and a new body rule starts at the shared size', async () => {
    await page.getByRole('tab', { name: 'Form', exact: true }).click()
    await formItem('Endpoint reports.summary')
    const row = page.locator('.designer-check').filter({ hasText: 'Sign-In' })
    await expect(row).toHaveCSS('display', 'grid')
    await expect(row).toHaveCSS('border-top-width', '0px')
    await row.click()
    await expect(page.getByRole('radio', { name: 'Required', exact: true })).toBeFocused()
    await page.getByLabel('Body rule', { exact: true }).check()
    await expect(page.getByLabel('Maximum body bytes', { exact: true })).toHaveValue(String(startBody))
  })
})
