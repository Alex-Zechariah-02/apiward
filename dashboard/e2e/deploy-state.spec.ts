// What the change and temporary-rule pages keep when something else moves:
// a policy file read that finishes around an edit, a temporary rule dialog
// whose policy drops the role it showed, an Add button that waits for the policy
// read of a kept version, and a dialog open when a trial starts.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import type { Policy } from '../src/shared/api'
import { advanced, go } from './pages'
import { admin, adminCall, finish, open, ready } from './setup'

declare global {
  interface Window {
    release?: () => void
  }
}

// startTrial saves document as a draft change and puts it on trial through
// the Admin API, as another administrator would.
async function startTrial(document: Policy) {
  const policy = await adminCall('GET', '/admin/policy')
  const saved = await adminCall('POST', '/admin/candidates', { policy: document }, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })
  expect(saved.status).toBe(201)
  const candidate = (saved.body as { candidate: { id: number; checksum: string } }).candidate
  const body = { candidate: candidate.id, checksum: candidate.checksum, confirm_within_seconds: 600 }
  const started = await adminCall('POST', '/admin/provisional', body, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })
  expect(started.status).toBeLessThan(300)
}

// resolveTrial keeps or undoes the trial and returns its version.
async function resolveTrial(action: 'confirm' | 'rollback'): Promise<number> {
  const trial = await adminCall('GET', '/admin/provisional')
  const revision = (trial.body as { activation: { revision: number } }).activation.revision
  const reply = await adminCall('POST', `/admin/provisional/${action}`, { revision }, { 'If-Match': trial.etag, 'Idempotency-Key': crypto.randomUUID() })
  expect(reply.status).toBeLessThan(300)
  return revision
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
    await admin.evaluate(() => {
      const text = Blob.prototype.text
      Blob.prototype.text = function (this: Blob) {
        const read = text.call(this)
        return new Promise<string>((resolve) => {
          void read.then((value) => {
            window.release = () => resolve(value)
          })
        })
      }
    })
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
  })

  test('a temporary rule dialog offers only the roles of the policy kept while the page was open', async () => {
    await go(admin, 'Temporary Rules')
    const before = await activePolicy()
    const dropped = before.roles[0].id
    const document = structuredClone(before)
    document.roles = document.roles.filter((role) => role.id !== dropped)
    document.permits = document.permits.filter((permit) => permit.role !== dropped)
    await startTrial(document)
    const kept = await resolveTrial('confirm')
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
    const document = await activePolicy()
    document.permits = document.permits.filter((permit) => permit !== document.permits[0])
    // Policy reads wait for release, so the page shows the kept version's rules beside the policy before it.
    let release = () => {}
    const held = new Promise<void>((done) => {
      release = done
    })
    await admin.route('**/admin/policy', async (route) => {
      if (route.request().method() === 'GET') await held
      // A read the page abandoned while held has no request left to continue.
      await route.continue().catch(() => undefined)
    })
    await startTrial(document)
    const kept = await resolveTrial('confirm')
    await expect(main.getByText(`On version ${kept}`, { exact: true })).toBeVisible()
    await expect(add).toBeDisabled()
    release()
    await admin.unroute('**/admin/policy')
    await expect(add).toBeEnabled()
  })

  test('a trial starting closes an open temporary rule dialog', async () => {
    await go(admin, 'Temporary Rules')
    await admin.getByRole('main').getByRole('button', { name: 'Add a Temporary Rule', exact: true }).click()
    const wizard = admin.getByRole('dialog', { name: 'Add a Temporary Rule' })
    await expect(wizard).toBeVisible()
    const document = await activePolicy()
    document.permits = document.permits.filter((permit) => permit !== document.permits[0])
    await startTrial(document)
    await expect(wizard).toHaveCount(0)
    await resolveTrial('rollback')
  })
})
