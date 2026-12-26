// Answers that arrive after their page was left, or that History finds while
// the page still shows the change as unknown: a committed block answered
// late, a draft save answered late, a lost save History confirms, and one
// whose security log receipt is missing.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { object, text } from '../../../fetch/e2e/json'
import { gate } from './held'
import { go, startDraft } from './pages'
import { admin, finish, listAll, open, ready, status } from './setup'

const unresolved = () => admin.getByRole('region', { name: /^(A change has an unknown outcome|Outcome found|A change was refused after you left its page)$/ })

test.describe.serial('late and found answers', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('a committed block answered after its page was left is listed as applied, never as refused', async () => {
    await go(admin, 'Blocking')
    const main = admin.getByRole('main')
    const held = gate()
    // The gateway commits the block, cannot record its outcome, and the answer arrives after the page is left.
    await admin.route('**/admin/blocked-accounts/cust-007', async (route) => {
      if (route.request().method() !== 'PUT') return route.continue()
      await held.wait
      return route.fulfill({ status: 503, json: { error: 'outcome_audit_pending', outcome: 'committed' } })
    })
    try {
      await main.getByRole('button', { name: 'Block an Account' }).click()
      await admin.getByLabel('Account ID').fill('cust-007')
      await admin.getByLabel('Reason').fill('late answer test')
      const sent = admin.waitForRequest((r) => r.url().endsWith('/admin/blocked-accounts/cust-007') && r.method() === 'PUT')
      await admin.getByRole('button', { name: 'Block Now' }).click()
      await sent
      await go(admin, 'Overview')
      const answered = admin.waitForResponse((r) => r.url().endsWith('/admin/blocked-accounts/cust-007') && r.status() === 503)
      held.open()
      await answered
      await expect(unresolved().getByRole('heading')).toHaveText('Outcome found')
      await expect(unresolved()).toContainText('Applied, but the security log could not record it')
    } finally {
      held.open()
      await admin.unroute('**/admin/blocked-accounts/cust-007')
    }
    await unresolved().getByRole('button', { name: /^Dismiss/ }).click()
  })

  test('a draft save answered after Changes was left is listed with its receipt', async () => {
    await startDraft(admin, 1)
    const main = admin.getByRole('main')
    const before = (await listAll<{ id: number }>('/admin/candidates')).length
    const held = gate()
    // The gateway's answer to the save is held until the page has been left.
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      await held.wait
      await route.continue()
    })
    try {
      const sent = admin.waitForRequest((r) => r.url().endsWith('/admin/candidates') && r.method() === 'POST')
      await main.getByRole('button', { name: 'Save Draft and Check', exact: true }).click()
      await sent
      await go(admin, 'Overview')
      const answered = admin.waitForResponse((r) => r.url().endsWith('/admin/candidates') && r.status() === 201)
      held.open()
      await answered
      await expect(unresolved().getByRole('heading')).toHaveText('Outcome found')
      await expect(unresolved()).toContainText(/Applied: saved as draft change \d+\./)
    } finally {
      held.open()
      await admin.unroute('**/admin/candidates')
    }
    expect((await listAll<{ id: number }>('/admin/candidates')).length).toBe(before + 1)
    await unresolved().getByRole('button', { name: /^Dismiss/ }).click()
  })

  test('a lost save History confirms is shown as found on Changes too, also after the list entry is dismissed', async () => {
    await startDraft(admin, 2)
    const main = admin.getByRole('main')
    let posts = 0
    // The gateway stores the change; the answer never reaches the browser. History is readable.
    await admin.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      posts++
      await route.fetch()
      await route.abort('failed')
    })
    const save = main.getByRole('button', { name: 'Save Draft and Check', exact: true })
    const result = main.locator('.mutation-result')
    try {
      await save.click()
      await expect(unresolved()).toContainText('Applied: the gateway recorded it')
      await expect(result).toContainText('Outcome found: Applied: the gateway recorded it')
      await expect(main.getByText('change the document to save it as a new draft', { exact: false })).toHaveCount(0)
      await unresolved().getByRole('button', { name: /^Dismiss/ }).click()
      await expect(unresolved()).toHaveCount(0)
      await expect(result).toContainText('Outcome found: Applied: the gateway recorded it')
      await expect(save).toBeDisabled()
    } finally {
      await admin.unroute('**/admin/candidates')
    }
    expect(posts).toBe(1)
  })

  test('a lost block without its security log receipt is applied and says nothing about other requests', async () => {
    await go(admin, 'Blocking')
    await admin.route('**/admin/blocked-accounts/cust-008', async (route) => {
      if (route.request().method() !== 'PUT') return route.continue()
      await route.fetch()
      await route.abort('failed')
    })
    await admin.route('**/admin/history/admin*', async (route) => {
      const response = await route.fetch()
      const entry = object(await response.json())
      text(entry, 'audited_at')
      await route.fulfill({ response, json: { ...entry, audited_at: undefined } })
    })
    try {
      await admin.getByRole('main').getByRole('button', { name: 'Block an Account' }).click()
      await admin.getByLabel('Account ID').fill('cust-008')
      await admin.getByLabel('Reason').fill('missing receipt test')
      await admin.getByRole('button', { name: 'Block Now' }).click()
      await expect(unresolved()).toContainText(/Applied at .+\. The gateway has not yet confirmed that the security log holds its record\./)
      await expect(unresolved()).not.toContainText('refuses')
    } finally {
      await admin.unroute('**/admin/blocked-accounts/cust-008')
      await admin.unroute('**/admin/history/admin*')
    }
    expect(await status()).toMatchObject({ admission: 'ready' })
    await unresolved().getByRole('button', { name: /^Dismiss/ }).click()
  })
})
