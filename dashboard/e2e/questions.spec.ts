// Read-only questions to the gateway: an Access Checker question asks about
// the path typed for a prefix endpoint, which works by keyboard and on a
// narrow screen, and its answer leaves once the status cannot be read. Each question ends with what asked
// it: an Access Checker question when its form changes, a temporary-rule validation and an
// impact preview when the page is left, and the keep dialog's check when it is
// cancelled. Each is held before it reaches the gateway, so only the page can
// end it.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { violations } from './axe'
import { held } from './held'
import { activate, dialogButton, go, trial } from './pages'
import { admin, finish, open, propose, ready } from './setup'

test.describe.serial('questions', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterEach(async () => {
    await admin.unrouteAll({ behavior: 'ignoreErrors' })
    // Each test leaves the page with the browser's own fetch, so no later one sees its wrapper.
    expect(await admin.evaluate(() => window.fetch.toString())).toContain('[native code]')
  })

  test.afterAll(finish)

  test('changing the Access Checker form aborts the question still on its way', async () => {
    await go(admin, 'Access Checker')
    await admin.getByLabel('Role', { exact: true }).selectOption('CUSTOMER')
    await admin.getByLabel('Endpoint', { exact: true }).selectOption('reports.summary')
    const aborted = await held(admin, /\/admin\/access-check$/, () => admin.getByRole('button', { name: 'Check Access' }).click())
    await admin.getByLabel('Role', { exact: true }).selectOption('OPERATIONS')
    await aborted()
  })

  test('an Access Checker answer leaves when the gateway status can no longer be read', async () => {
    await go(admin, 'Access Checker')
    await admin.getByLabel('Role', { exact: true }).selectOption('OPERATIONS')
    await admin.getByLabel('Endpoint', { exact: true }).selectOption('reports.summary')
    await admin.getByRole('button', { name: 'Check Access' }).click()
    const allowed = admin.getByRole('region', { name: /^Allowed/ })
    await expect(allowed).toBeVisible()
    const warning = admin.getByText("The gateway's status could not be read, so this page cannot tell when an answer goes out of date.", { exact: false })
    await expect(warning).toHaveCount(0)
    await admin.route('**/admin/status', (route) => route.abort())
    await expect(warning).toBeVisible()
    await expect(allowed).toHaveCount(0)
    await admin.unroute('**/admin/status')
    await expect(warning).toHaveCount(0)
  })

  test('the Access Checker checks the path typed for a prefix endpoint, and names the endpoint another path reaches', async () => {
    await go(admin, 'Access Checker')
    await admin.getByLabel('Endpoint', { exact: true }).selectOption('inventory.item')
    const path = admin.getByLabel('Path', { exact: true })
    await expect(path).toHaveValue('/inventory/items/example')
    await path.fill('/inventory/items/ITM-001')
    await admin.getByRole('button', { name: 'Check Access' }).click()
    await expect(admin.getByRole('region', { name: /^Allowed/ })).toContainText('A public endpoint: anyone may call it.')
    await path.fill('/inventory/merchants/MER-001')
    await admin.getByRole('button', { name: 'Check Access' }).click()
    await expect(admin.getByText('This path reaches endpoint inventory.merchant first. Type a path that only the chosen endpoint matches.')).toBeVisible()
  })

  test('the Path field works by keyboard at 360 px, and its refusals are the gateway\'s own, tied to the field', async () => {
    const original = admin.viewportSize()
    if (!original) throw new Error('expected a page viewport size')
    await go(admin, 'Access Checker')
    await admin.setViewportSize({ width: 360, height: 800 })
    try {
      const endpoint = admin.getByLabel('Endpoint', { exact: true })
      await endpoint.selectOption('inventory.item')
      const path = admin.getByLabel('Path', { exact: true })
      const ask = async (typed: string) => {
        await path.press('ControlOrMeta+A')
        await admin.keyboard.press('Delete')
        await admin.keyboard.type(typed)
        const sent = admin.waitForRequest((request) => new URL(request.url()).pathname === '/admin/access-check')
        await admin.keyboard.press('Enter')
        expect((await sent).postDataJSON()).toMatchObject({ path: typed, operation: 'inventory.item' })
      }
      await endpoint.focus()
      await admin.keyboard.press('Tab')
      await expect(path).toBeFocused()
      // An empty path is sent too: the page judges no path itself.
      for (const typed of ['', 'inventory/items/ITM-001']) {
        await ask(typed)
        await expect(path).toHaveAccessibleDescription(/The gateway does not accept this path\./)
        await expect(path).toHaveAttribute('aria-invalid', 'true')
      }
      await ask('/inventory/merchants/MER-001')
      await expect(path).toHaveAccessibleDescription(/This path reaches endpoint inventory\.merchant first\./)
      expect(await violations(admin, { more: ['best-practice'] })).toEqual([])
      expect(await admin.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
      await ask('/inventory/items/ITM-001')
      await expect(admin.getByRole('region', { name: /^Allowed/ })).toBeVisible()
      await expect(path).not.toHaveAttribute('aria-invalid')
    } finally {
      await admin.setViewportSize(original)
    }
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
    const aborted = await held(admin, /\/admin\/overrides\/validate$/, () => wizard.getByRole('button', { name: 'Check with the Gateway' }).click())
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
    const aborted = await held(admin, /\/admin\/candidates\/\d+\/impact$/, () => impact.getByRole('button', { name: 'Preview Impact' }).click())
    await go(admin, 'Overview')
    await aborted()
  })

  test("cancelling the keep dialog aborts its check's reads", async () => {
    await propose(admin, { role: 'CUSTOMER', operation: 'reports.summary' })
    await activate(admin, 600)
    const aborted = await held(admin, /\/admin\/provisional$/, () => trial(admin).getByRole('button', { name: 'Keep Change', exact: true }).click())
    await dialogButton(admin, 'Cancel').click()
    await aborted()
  })
})
