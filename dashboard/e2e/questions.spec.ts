// Read-only questions to the gateway end with what asked them: an Access
// Checker question when its form changes, a temporary-rule validation and an
// impact preview when the page is left, and the keep dialog's check when it is
// cancelled. Each is held before it reaches the gateway, so only the page can
// end it.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { activate, dialogButton, go, trial } from './pages'
import { admin, finish, open, propose, ready } from './setup'

// held keeps every request matching pattern from reaching the gateway and
// marks the page when the page itself aborts one, then has the page send one.
async function held(pattern: RegExp, send: () => Promise<void>) {
  await admin.route(pattern, () => new Promise<void>(() => {}))
  await admin.evaluate((source) => {
    const match = new RegExp(source)
    const fetch = window.fetch
    document.documentElement.removeAttribute('data-aborted')
    window.fetch = (input, init) => {
      if (match.test(String(input))) init?.signal?.addEventListener('abort', () => document.documentElement.setAttribute('data-aborted', String(input)))
      return fetch(input, init)
    }
  }, pattern.source)
  const sent = admin.waitForEvent('request', (request) => pattern.test(request.url()))
  await send()
  await sent
}

// aborted waits for the page to abort the held request.
const aborted = () => expect(admin.locator('html')).toHaveAttribute('data-aborted', /.+/, { timeout: 10_000 })

test.describe.serial('questions', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterEach(async () => {
    await admin.unrouteAll({ behavior: 'ignoreErrors' })
  })

  test.afterAll(finish)

  test('changing the Access Checker form aborts the question still on its way', async () => {
    await go(admin, 'Access Checker')
    await admin.getByLabel('Role', { exact: true }).selectOption('CUSTOMER')
    await admin.getByLabel('Endpoint', { exact: true }).selectOption('reports.summary')
    await held(/\/admin\/access-check$/, () => admin.getByRole('button', { name: 'Check Access' }).click())
    await admin.getByLabel('Role', { exact: true }).selectOption('OPERATIONS')
    await aborted()
  })

  test('leaving the page aborts a temporary-rule validation still on its way', async () => {
    await go(admin, 'Temporary Rules')
    await admin.getByRole('main').getByRole('button', { name: 'Add a Temporary Rule', exact: true }).click()
    const wizard = admin.getByRole('dialog', { name: 'Add a Temporary Rule' })
    await wizard.getByRole('radio', { name: 'Restrict Temporarily: Stop a Role Calling an Endpoint', exact: true }).check()
    await wizard.getByRole('button', { name: 'Next', exact: true }).click()
    await wizard.getByLabel('Endpoint', { exact: true }).selectOption('inventory.stock.adjust')
    await wizard.getByLabel('Role', { exact: true }).selectOption('OPERATIONS')
    await wizard.getByRole('button', { name: 'Next', exact: true }).click()
    await wizard.getByLabel('Lifetime (Seconds)').fill('120')
    await wizard.getByRole('button', { name: 'Next', exact: true }).click()
    await held(/\/admin\/overrides\/validate$/, () => wizard.getByRole('button', { name: 'Check with the Gateway' }).click())
    // The open dialog makes the sidebar inert, so the page is left by its address.
    await admin.evaluate(() => {
      location.hash = '#/overview'
    })
    await aborted()
    await expect(wizard).toHaveCount(0)
  })

  test('leaving the page aborts an impact preview still on its way', async () => {
    await propose(admin, { role: 'CUSTOMER', operation: 'reports.sales' })
    const main = admin.getByRole('main')
    await main.getByRole('button', { name: 'Next: Preview Impact', exact: true }).click()
    const impact = main.getByRole('region', { name: 'Impact on Recent Traffic' })
    await held(/\/admin\/candidates\/\d+\/impact$/, () => impact.getByRole('button', { name: 'Preview Impact' }).click())
    await go(admin, 'Overview')
    await aborted()
  })

  test("cancelling the keep dialog aborts its check's reads", async () => {
    await propose(admin, { role: 'CUSTOMER', operation: 'reports.summary' })
    await activate(admin, 600)
    await held(/\/admin\/provisional$/, () => trial(admin).getByRole('button', { name: 'Keep Change', exact: true }).click())
    await dialogButton(admin, 'Cancel').click()
    await aborted()
  })
})
