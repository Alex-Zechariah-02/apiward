// What the Dashboard says about a trial: which requests count as decided under
// it, how far back its figures reach, how long is left when the browser's clock is wrong, and which version
// decides requests meanwhile.
// Each file starts its own gateway; setup.ts builds the state the tests read.

import { expect, test } from '@playwright/test'
import { administrator } from './env'
import { dialogButton, go, trial, versionsPart } from './pages'
import { admin, adminCall, finish, open, ready, status } from './setup'
import { endTrial, startTrial } from './elsewhere'

const secondMs = 1_000
const minuteMs = 60_000

test.describe.serial('the evidence for a trial', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('requests of the second a trial started in are not counted, and figures that miss part of it ask for a review', async () => {
    await startTrial()
    const started = Date.parse((await adminCall('GET', '/admin/provisional')).body.activation.activated_at)
    const second = Math.floor(started / secondMs) * secondMs
    const at = (ms: number) => new Date(ms).toISOString()
    // The first second holds requests decided before the trial too, which the gateway's per-second counts cannot tell apart.
    let per_second = [{ at: at(second), allowed: 3, refused: 0 }]
    let covers_from = at(started - minuteMs)
    await admin.route('**/admin/traffic?*', (route) =>
      route.fulfill({
        json: { window_seconds: 300, total: 3, allowed: 3, refused: 0, by_api: [], refusal_reasons: [], per_second, covers_from, complete: Date.parse(covers_from) < started },
      }),
    )
    const dialog = admin.getByRole('dialog')
    const reviewed = dialog.getByLabel('I have reviewed the current facts above')
    const ask = async () => {
      await trial(admin).getByRole('button', { name: 'Keep Change', exact: true }).click()
      await expect(dialog.getByText(/^Read again at /)).toBeVisible()
    }
    const untested = 'No request is known to have been decided since the trial started'
    try {
      await go(admin, 'Changes')
      await expect(trial(admin)).toContainText(untested)
      await ask()
      await expect(dialog).toContainText(untested)
      await expect(dialogButton(admin, 'Keep Change')).toBeDisabled()
      await dialogButton(admin, 'Cancel').click()

      per_second = [...per_second, { at: at(second + secondMs), allowed: 2, refused: 1 }]
      await expect(trial(admin)).toContainText('3 decided · 2 allowed · 1 refused')
      await expect(trial(admin)).not.toContainText('Counted from')
      await ask()
      await expect(reviewed).toHaveCount(0)
      await expect(dialogButton(admin, 'Keep Change')).toBeEnabled()
      await dialogButton(admin, 'Cancel').click()

      covers_from = at(second + minuteMs)
      per_second = [{ at: covers_from, allowed: 5, refused: 0 }]
      await expect(trial(admin)).toContainText('5 decided · 5 allowed · 0 refused')
      await expect(trial(admin)).toContainText('Counted from')
      await ask()
      await expect(dialog).toContainText('5 decided: 5 allowed, 0 refused, counted from')
      await expect(dialog).toContainText('The traffic figures do not cover the whole trial.')
      await expect(dialogButton(admin, 'Keep Change')).toBeDisabled()
      await reviewed.check()
      await expect(dialogButton(admin, 'Keep Change')).toBeEnabled()
      await dialogButton(admin, 'Cancel').click()
    } finally {
      await admin.unroute('**/admin/traffic?*')
      await endTrial('rollback')
    }
  })

  test('the traffic window reaches back past the start of a trial that is nearly as old as the window', async () => {
    // 58.5 s old when the page reads it: the one-minute window, cut a moment later by a clock the page knows to the second, may miss its start.
    const age = minuteMs - 1.5 * secondMs
    await admin.route('**/admin/provisional', (route) => {
      const activated = Date.now() - age
      const activation = { revision: 9, candidate: 9, rollback_target: 2, deadline: new Date(activated + 10 * minuteMs).toISOString(), activated_at: new Date(activated).toISOString(), actor: administrator }
      return route.fulfill({ json: { activation, changes: [] } })
    })
    try {
      // Team reads no traffic, so the first read is the trial's.
      await go(admin, 'Team')
      const read = admin.waitForRequest(/\/admin\/traffic\?/)
      await go(admin, 'Changes')
      expect(new URL((await read).url()).searchParams.get('window')).toBe('300')
    } finally {
      await admin.unroute('**/admin/provisional')
    }
  })

  test("a trial's countdown and bar follow the gateway's clock, not the browser's", async () => {
    // The browser's clock runs two minutes fast; the trial lasts ten.
    const clock = await admin.evaluateHandle((ahead) => {
      const now = Date.now
      Date.now = () => now() + ahead
      return () => {
        Date.now = now
      }
    }, 2 * minuteMs)
    try {
      await startTrial()
      await go(admin, 'Changes')
      const shown = trial(admin).locator('.countdown')
      await expect(shown).toHaveText(/^(09|10):\d\d$/)
      const width = await trial(admin).locator('.deadline-bar rect').getAttribute('width')
      expect(parseFloat(width ?? '')).toBeLessThan(10)
    } finally {
      await clock.evaluate((restore) => restore())
      await endTrial('rollback')
    }
  })

  test('the kept version is not called active while another version is on trial', async () => {
    const kept = (await status()).confirmed
    const version = admin.getByRole('combobox', { name: 'Viewing', exact: true }).locator('option[value="confirmed"]')
    const row = admin.getByRole('region', { name: 'Policy versions' }).getByRole('row').filter({ has: admin.getByRole('button', { name: `Inspect version ${kept}`, exact: true }) })
    await startTrial()
    try {
      await go(admin, 'Policy')
      await expect(version).toHaveText(`Kept · Version ${kept}`)
      await go(admin, 'Versions')
      await versionsPart(admin, 'Version History')
      await expect(row.getByText('Kept', { exact: true })).toBeVisible()
      await expect(row.getByText('Active', { exact: true })).toHaveCount(0)
    } finally {
      await endTrial('rollback')
    }
    await expect(row.getByText('Active', { exact: true })).toBeVisible({ timeout: 10_000 })
    await go(admin, 'Policy')
    await expect(version).toHaveText(`Active · Version ${kept}`)
  })
})
