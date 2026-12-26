// Notices while the gateway answers its status without a policy or without its
// stored authority: neither says that a temporary rule or a trial ended.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { object } from '../../../fetch/e2e/json'
import { endTrial, startTrial } from './elsewhere'
import { createOverride, go, revokeOverride } from './pages'
import { admin, finish, open, ready, status } from './setup'

type Facts = Record<string, string | undefined>

// answer replaces facts of each status answer, undefined leaving one out. The
// function it returns takes the next facts, with no true answer in between;
// without facts it ends the replacement.
async function answer(first: Facts): Promise<(next?: Facts) => Promise<void>> {
  let facts = first
  await admin.route('**/admin/status', async (route) => {
    const response = await route.fetch()
    await route.fulfill({ response, json: { ...object(await response.json()), ...facts } })
  })
  return async (next) => {
    if (next === undefined) await admin.unroute('**/admin/status')
    else facts = next
  }
}

// next waits until the page has read the status twice more, so it has shown the first.
async function next() {
  for (let read = 0; read < 2; read++) await admin.waitForResponse((r) => r.url().endsWith('/admin/status'))
}

const notices = () => admin.locator('.notices')

// absent checks the notices at this moment: a waiting check passes once a wrong notice fades.
async function absent(text: string) {
  expect(await notices().innerText()).not.toContain(text)
}

test.describe.serial('notices during an outage', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('a temporary rule is not said to end while no policy is served, and the log alone does not open the gateway', async () => {
    const id = await createOverride(admin, { action: 'Restrict Temporarily: Stop a Role Calling an Endpoint', operation: 'inventory.stock.adjust', role: 'OPERATIONS', seconds: 300 })
    await go(admin, 'Overview')
    await next()
    const outage = { admission: 'unavailable', revision: undefined, generation: undefined, profile: undefined, overrides: undefined, not_after: undefined }
    const turn = await answer({ ...outage, state: 'audit_reconcile_failed' })
    await expect(notices()).toContainText('The security log cannot be written')
    await absent(`Temporary rule ${id}`)
    // A database that fails next proves nothing about the log.
    await turn({ ...outage, state: 'store_unavailable' })
    await next()
    await absent('The security log is written again')
    await expect(notices()).toContainText('The security log cannot be written')
    await turn({ admission: 'generation_expired' })
    await expect(notices()).toContainText('The security log is written again.')
    await absent('protected requests are accepted')
    await expect(notices()).not.toContainText('The security log cannot be written')
    await turn()
    await next()
    await absent(`Temporary rule ${id}`)
    expect(await status()).toMatchObject({ overrides: [id] })
    await revokeOverride(admin, id)
    await expect(notices()).toContainText(`Temporary rule ${id} ended.`)
  })

  test('a trial is not announced again after its stored policy could not be read', async () => {
    await go(admin, 'Overview')
    await startTrial()
    await expect(notices()).toContainText('is on trial')
    await admin.locator('.notice', { hasText: 'is on trial' }).getByRole('button').click()
    await expect(notices()).not.toContainText('is on trial')
    const unreadable = await answer({ confirmed: undefined, provisional: undefined, deadline: undefined, stored_authority: 'unreadable' })
    await next()
    await unreadable()
    await next()
    await absent('trial')
    await endTrial('rollback')
    await expect(notices()).toContainText(/The trial of version \d+ ended/)
  })
})
