// What the change and temporary-rule pages keep when something else moves:
// a policy file read that finishes around an edit, a temporary rule dialog
// whose policy drops the role it showed, an Add button that waits for the policy
// read of a kept version, the fields a refused rule and a later check mark, and
// a dialog open when a trial starts.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import type { Policy } from '../src/shared/api'
import { endTrial, keepChange, startTrial } from './elsewhere'
import { gate } from './held'
import { advanced, go, moreDetail } from './pages'
import { admin, adminCall, finish, open, ready } from './setup'

declare global {
  interface Window {
    release?: () => void
  }
}

async function activePolicy(): Promise<Policy> {
  return (await adminCall('GET', '/admin/policy')).body.document as Policy
}

test.describe.serial('deploy state', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('a document put in the editor after a file was chosen is never silently replaced by that file', async () => {
    await go(admin, 'Changes')
    await advanced(admin)
    // Each file read waits until the test releases it.
    const restore = await admin.evaluateHandle(() => {
      const text = Blob.prototype.text
      Blob.prototype.text = function (this: Blob) {
        const read = text.call(this)
        return new Promise<string>((resolve) => {
          void read.then((value) => {
            window.release = () => resolve(value)
          })
        })
      }
      return () => {
        Blob.prototype.text = text
      }
    })
    try {
      const active = JSON.stringify((await adminCall('GET', '/admin/policy')).body.document, null, 2)
      const editor = admin.getByLabel('Complete Policy Document (JSON)')
      const asked = admin.getByRole('dialog', { name: 'Replace the document being edited?' })
      // The active version is chosen at each microtask step after the read is
      // released, so one choice falls between the click and React applying it.
      for (let step = 0; step < 6; step++) {
        await editor.fill('')
        await admin.getByLabel('Load a Policy Document from a File (Optional)').setInputFiles({
          name: `policy-${step}.json`,
          mimeType: 'application/json',
          buffer: Buffer.from(JSON.stringify({ file: step })),
        })
        await admin.waitForFunction(() => window.release !== undefined)
        await admin.evaluate((depth) => {
          const start = [...document.querySelectorAll('button')].find((button) => button.textContent?.startsWith('Start from Version'))
          if (!start) throw new Error('expected Start from Version')
          const later = (left: number) => (left === 0 ? start.click() : queueMicrotask(() => later(left - 1)))
          const release = window.release
          window.release = undefined
          release?.()
          later(depth)
        }, step)
        await admin.evaluate(() => new Promise((done) => requestAnimationFrame(done)))
        // A file read that finished first leaves text in the editor, so the page asks before replacing it.
        if ((await asked.count()) > 0) {
          await asked.getByRole('button', { name: 'Cancel', exact: true }).click()
          continue
        }
        expect(await editor.inputValue(), `choice at microtask step ${step}`).toBe(active)
      }
    } finally {
      await restore.evaluate((run) => run())
    }
    expect(await admin.evaluate(() => Blob.prototype.text.toString())).toContain('[native code]')
  })

  test('a temporary rule dialog offers only the roles of the policy kept while the page was open', async () => {
    await go(admin, 'Temporary Rules')
    const before = await activePolicy()
    const dropped = before.roles[0].id
    const document = structuredClone(before)
    document.roles = document.roles.filter((role) => role.id !== dropped)
    document.permits = document.permits.filter((permit) => permit.role !== dropped)
    const kept = await startTrial((active) => Object.assign(active, document))
    await endTrial('confirm')
    const main = admin.getByRole('main')
    // A trial kept between two status reads is seen only as a new version; a dialog opened before then starts again.
    await expect(main.getByText(`On version ${kept}`, { exact: true })).toBeVisible()
    const add = main.getByRole('button', { name: 'Add a Temporary Rule', exact: true })
    await expect(add).toBeEnabled()
    await add.click()
    const wizard = admin.getByRole('dialog', { name: 'Add a Temporary Rule' })
    await wizard.getByRole('radio', { name: 'Allow Temporarily: Let a Role Call an Endpoint', exact: true }).check()
    await wizard.getByRole('button', { name: 'Next', exact: true }).click()
    // An endpoint the role now shown first may not call, so allowing it changes something.
    const first = document.roles[0].id
    const closed = document.operations.find((operation) => !document.permits.some((permit) => permit.role === first && permit.operation === operation.id))
    if (!closed) throw new Error(`expected an endpoint ${first} may not call`)
    await wizard.getByLabel('Endpoint', { exact: true }).selectOption(closed.id)
    const offered = wizard.getByLabel('Role', { exact: true }).locator('option')
    expect(await offered.evaluateAll((options) => options.map((option) => option.getAttribute('value')))).toEqual(document.roles.map((role) => role.id))
    await wizard.getByRole('button', { name: 'Next', exact: true }).click()
    await wizard.getByRole('button', { name: 'Next', exact: true }).click()
    const facts = wizard.locator('.review-facts')
    await expect(facts.getByText(first, { exact: true })).toBeVisible()
    await expect(facts.getByText(dropped, { exact: true })).toHaveCount(0)
    await admin.keyboard.press('Escape')
    await expect(wizard).toHaveCount(0)
  })

  test('a temporary rule dialog opens only once the policy read matches the kept version', async () => {
    await go(admin, 'Temporary Rules')
    const main = admin.getByRole('main')
    const add = main.getByRole('button', { name: 'Add a Temporary Rule', exact: true })
    await expect(add).toBeEnabled()
    // Policy reads wait for release, so the page shows the kept version's rules beside the policy before it.
    const held = gate()
    await admin.route('**/admin/policy', async (route) => {
      if (route.request().method() === 'GET') await held.wait
      await route.continue()
    })
    const kept = await startTrial()
    await endTrial('confirm')
    await expect(main.getByText(`On version ${kept}`, { exact: true })).toBeVisible()
    await expect(add).toBeDisabled()
    held.open()
    // The held reads end first: a route removed under one is continued by Playwright itself.
    await admin.unrouteAll({ behavior: 'wait' })
    await expect(add).toBeEnabled()
  })

  test('a refused temporary rule marks its field until the choice changes, and a later check marks its own', async () => {
    const unlimited = 'reports.summary'
    const kept = await keepChange((document) => {
      for (const operation of document.operations) if (operation.id === unlimited) delete operation.rate
    })
    await go(admin, 'Temporary Rules')
    const main = admin.getByRole('main')
    await expect(main.getByText(`On version ${kept}`, { exact: true })).toBeVisible()
    const add = main.getByRole('button', { name: 'Add a Temporary Rule', exact: true })
    await add.click()
    const wizard = admin.getByRole('dialog', { name: 'Add a Temporary Rule' })
    const next = wizard.getByRole('button', { name: 'Next', exact: true })
    const endpoint = wizard.getByLabel('Endpoint', { exact: true })
    const count = wizard.getByLabel('Temporary Request Count per Window')
    await wizard.getByRole('radio', { name: 'Allow Temporarily: Raise an Endpoint’s Rate Limit', exact: true }).check()
    await next.click()
    // One request raises no limit, so the gateway refuses the count.
    await endpoint.selectOption('orders.create')
    await count.fill('1')
    await next.click()
    await next.click()
    await wizard.getByRole('button', { name: 'Add Rule', exact: true }).click()
    await expect(wizard).toHaveCount(0)
    await expect(moreDetail(main.getByRole('alert'), 'Error code')).toHaveText('INVALID_VALUE')
    await add.click()
    await next.click()
    await expect(count).toHaveAttribute('aria-invalid', 'true')
    // An endpoint with no rate limit is refused for the endpoint, not the count.
    await endpoint.selectOption(unlimited)
    await expect(count).not.toHaveAttribute('aria-invalid')
    await next.click()
    await next.click()
    await wizard.getByRole('button', { name: 'Check with the Gateway' }).click()
    await expect(moreDetail(wizard.getByRole('alert'), 'Error code')).toHaveText('INVALID_VALUE')
    await wizard.getByRole('button', { name: 'Change Choices' }).click()
    await next.click()
    await expect(endpoint).toHaveAttribute('aria-invalid', 'true')
    await expect(count).not.toHaveAttribute('aria-invalid')
    await admin.keyboard.press('Escape')
    await expect(wizard).toHaveCount(0)
  })

  test('a trial starting closes an open temporary rule dialog', async () => {
    await go(admin, 'Temporary Rules')
    await admin.getByRole('main').getByRole('button', { name: 'Add a Temporary Rule', exact: true }).click()
    const wizard = admin.getByRole('dialog', { name: 'Add a Temporary Rule' })
    await expect(wizard).toBeVisible()
    await startTrial()
    await expect(wizard).toHaveCount(0)
    await endTrial('rollback')
  })
})
