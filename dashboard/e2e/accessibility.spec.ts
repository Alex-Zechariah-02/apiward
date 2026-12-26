import { expect, test, type Page } from '@playwright/test'
import { violations } from './axe'
import { administrator, adminURL } from './env'
import { createOverride, dialogButton, go, nav, record, revisions, shot, trial, trialStep, versionsPart, widths } from './pages'
import { admin, adminCall, finish, newContext, open, password, propose, ready, status } from './setup'

// Automated accessibility rules, keyboard use and narrow screens.
// Each file starts its own gateway; setup.ts builds the state the tests read.

test.describe.serial('dashboard', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('the main screens pass the automated accessibility rules, work by keyboard and fit narrow screens', async ({ browser }) => {
    const results: Record<string, string[]> = {}
    const scan = async (page: Page, name: string) => {
      // The best practices too: each region needs a name of its own.
      results[name] = await violations(page, { more: ['best-practice'] })
      expect(results[name], name).toEqual([])
    }
    const tabTo = async (page: Page, target: ReturnType<Page['getByLabel']>) => {
      for (let i = 0; i < 20; i++) {
        await page.keyboard.press('Tab')
        if (await target.evaluate((el) => el === document.activeElement)) return
      }
      throw new Error('keyboard focus never reached the field')
    }

    const context = await newContext(browser)
    const page = await context.newPage()
    await page.goto(adminURL + '/')
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
    await scan(page, 'sign-in')

    // Field errors are text, linked to their field.
    await page.getByRole('button', { name: 'First Sign-In with an Enrolment Secret' }).click()
    const newPassword = page.getByLabel('New Password', { exact: true })
    await newPassword.fill('short')
    await expect(page.getByText('Use at least 15 characters.')).toBeVisible()
    expect(await newPassword.getAttribute('aria-describedby')).toContain('-error')
    // The gateway counts characters, not bytes: ten characters are too few
    // even when they take 30 bytes.
    await newPassword.fill('パスワードパスワード')
    await expect(page.getByText('Use at least 15 characters.')).toBeVisible()
    await scan(page, 'first sign-in with an error')
    await shot(page, '24-enrol-error')
    await page.getByRole('button', { name: 'Password', exact: true }).click()

    // Sign in with the keyboard only; focus is visible on each control.
    const name = page.getByLabel('Administrator Name')
    await tabTo(page, name)
    expect(await name.evaluate((el) => getComputedStyle(el).outlineStyle)).not.toBe('none')
    await page.keyboard.type(administrator)
    await page.keyboard.press('Tab')
    await page.keyboard.type(password)
    await page.keyboard.press('Enter')
    await expect(page.getByText(`Signed in as ${administrator}`)).toBeAttached()

    // Moving between views by keyboard puts focus on the new view's heading.
    await nav(page, 'Changes').focus()
    await page.keyboard.press('Enter')
    await expect(page.getByRole('heading', { level: 1, name: 'Changes' })).toBeFocused()

    // Every view in the navigation.
    const views = ['Overview', 'Live Traffic', 'APIs', 'Policy', 'Versions', 'Changes', 'Temporary Rules', 'Blocking', 'History', 'Team', 'My Account']
    for (const view of views) {
      await go(page, view)
      await scan(page, view)
    }
    // Each page says in one line what it is for, under its title.
    await go(page, 'Changes')
    await expect(page.getByText('Review draft changes, preview their impact and activate one through a timed trial.')).toBeVisible()
    // The review panels: an inspected revision, and the history filtered.
    await revisions(page)
    for (const part of ['Roles', 'Endpoints', 'Service Addresses'] as const) {
      await versionsPart(page, part)
      await scan(page, `Versions, ${part}`)
    }
    await versionsPart(page, 'Version History')
    await page.getByRole('button', { name: 'Inspect version 1', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'Version 1', exact: true })).toBeFocused()
    await scan(page, 'revision detail')
    await go(page, 'History')
    await page.getByLabel('Area').selectOption('policy')
    await page.getByLabel('Newest First').check()
    await scan(page, 'history filtered')
    // Clearing the last filter while that read is refused keeps the filters, so the choice can be changed back.
    await page.route('**/admin/history**', (route) => route.fulfill({ status: 503, contentType: 'application/json', body: '{"error":"gateway_unavailable"}' }))
    await page.getByLabel('Area').selectOption('all')
    await expect(page.getByLabel('Area')).toBeVisible()
    await expect(page.getByLabel('Newest First')).toBeVisible()
    await page.unroute('**/admin/history**')
    await go(page, 'My Account')
    await shot(page, '25-account')

    // A confirmation dialog takes focus and Escape cancels it without acting.
    const before = await status()
    expect((await adminCall('PUT', '/admin/blocked-accounts/cust-002', { reason: 'Keyboard check' }, { 'Idempotency-Key': crypto.randomUUID() })).status).toBe(200)
    await go(page, 'Blocking')
    await scan(page, 'Blocking with a blocked account')
    await page.getByRole('button', { name: 'Unblock cust-002' }).click()
    await expect(page.getByRole('dialog')).toBeVisible()
    await scan(page, 'confirmation dialog')
    await shot(page, '26-unblock-dialog')
    expect(await page.evaluate(() => document.activeElement?.textContent)).toBe('Cancel')
    await page.keyboard.press('Escape')
    await expect(page.getByRole('dialog')).toHaveCount(0)
    // The block moved only the status's change marker; the cancelled dialog changed nothing.
    const after = await status()
    expect({ ...after, changes: before.changes }).toEqual(before)
    expect(after.changes).not.toBe(before.changes)
    expect((await adminCall('GET', '/admin/blocked-accounts')).body.items).toEqual([expect.objectContaining({ subject: 'cust-002' })])
    expect((await adminCall('DELETE', '/admin/blocked-accounts/cust-002', undefined, { 'Idempotency-Key': crypto.randomUUID() })).status).toBe(200)

    // No view is wider than the window at phone, tablet and desktop widths;
    // wide tables scroll inside their own region. On a narrow screen the
    // views are behind a menu button.
    const overflow: Record<string, number> = {}
    const heights: Record<(typeof widths)[number], number> = { 1440: 900, 768: 1024, 375: 812 }
    for (const width of widths) {
      await page.setViewportSize({ width, height: heights[width] })
      const narrow = width <= 960
      for (const view of views) {
        if (narrow) {
          const menu = page.getByRole('button', { name: 'Menu' })
          await expect(menu).toHaveAttribute('aria-expanded', 'false')
          await expect(nav(page, view)).toBeHidden()
          await menu.click()
          await expect(menu).toHaveAttribute('aria-expanded', 'true')
        }
        await go(page, view)
        if (narrow) await expect(page.getByRole('button', { name: 'Menu' })).toHaveAttribute('aria-expanded', 'false')
        const { extra, offenders } = await page.evaluate(() => {
          // Elements that reach past the window, outside the regions that
          // scroll on their own.
          const offenders = [...document.querySelectorAll('body *')]
            .filter((el) => !el.parentElement?.closest('.table-scroll, pre') && el.getBoundingClientRect().right > window.innerWidth + 0.5)
            .slice(0, 5)
            .map((el) => `${el.tagName.toLowerCase()}.${el.className} ${Math.round(el.getBoundingClientRect().right)}px`)
          return { extra: document.documentElement.scrollWidth - window.innerWidth, offenders }
        })
        overflow[`${width} ${view}`] = extra
        expect(extra, `${width}px ${view}: ${offenders.join('; ')}`).toBeLessThanOrEqual(0)
        await shot(page, `27-${width}-${view.toLowerCase().replace(/ /g, '-')}`)
      }
      if (narrow) {
        await scan(page, `My Account at ${width}px`)
        await page.getByRole('button', { name: 'Menu' }).click()
        await shot(page, `28-${width}-menu-open`)
        await scan(page, `menu open at ${width}px`)
        await page.getByRole('button', { name: 'Menu' }).click()
      }
    }
    await context.close()
    record('accessibility', { results, overflow })
  })

  test('Skip to Content moves the focus to the page and keeps its address', async () => {
    await go(admin, 'Policy')
    await admin.getByRole('link', { name: 'Skip to Content', exact: true }).focus()
    await admin.keyboard.press('Enter')
    await expect(admin.getByRole('main')).toBeFocused()
    await expect(admin).toHaveURL(/#\/policy$/)
    await expect(admin.getByRole('heading', { level: 1, name: 'Policy', exact: true })).toBeVisible()
  })

  test('keyboard alone puts a change on trial and rolls it back and revokes a rule, while timers move neither focus nor the screen reader', async () => {
    await propose(admin, { role: 'CUSTOMER', operation: 'reports.summary' })
    await trialStep(admin)
    await admin.getByLabel('Trial Length (Seconds)').focus()
    await admin.keyboard.press('Control+A')
    await admin.keyboard.type('600')
    await admin.keyboard.press('Enter')
    await expect(dialogButton(admin, 'Cancel')).toBeFocused()
    // Escape cancels and changes nothing.
    await admin.keyboard.press('Escape')
    await expect(admin.getByRole('dialog')).toHaveCount(0)
    expect((await status()).provisional).toBeUndefined()
    await trialStep(admin)
    await admin.getByLabel('Trial Length (Seconds)').focus()
    await admin.keyboard.press('Enter')
    await admin.keyboard.press('Tab')
    await expect(dialogButton(admin, 'Put on Trial')).toBeFocused()
    await admin.keyboard.press('Enter')
    await expect(admin.getByText(/^Version \d+ is on trial and active/)).toBeVisible()

    // With the trial active the page rereads and counts down every second;
    // focus stays put and nothing is announced.
    const confirmButton = trial(admin).getByRole('button', { name: 'Keep Change', exact: true })
    await confirmButton.focus()
    await admin.evaluate(() => {
      const page = window as unknown as { announced: string[] }
      page.announced = []
      new MutationObserver((records) => {
        for (const change of records) {
          const node = change.target instanceof Element ? change.target : change.target.parentElement
          const region = node?.closest('[aria-live]:not([aria-live="off"]), [role="status"], [role="alert"], [role="log"]')
          if (region) page.announced.push(region.textContent ?? '')
        }
      }).observe(document.body, { subtree: true, childList: true, characterData: true })
    })
    // Six distinct countdown values: five ticks, each with the page's reread.
    const countdown = trial(admin).locator('.tile-countdown')
    const shown = new Set<string>()
    await expect
      .poll(async () => shown.add(await countdown.innerText()).size, { timeout: 15_000 })
      .toBeGreaterThanOrEqual(6)
    await expect(confirmButton).toBeFocused()
    const announced = await admin.evaluate(() => (window as unknown as { announced: string[] }).announced)
    expect(announced).toEqual([])

    const rollback = trial(admin).getByRole('button', { name: 'Undo Change', exact: true })
    await rollback.focus()
    await admin.keyboard.press('Enter')
    await expect(dialogButton(admin, 'Cancel')).toBeFocused()
    await admin.keyboard.press('Tab')
    await admin.keyboard.press('Enter')
    await expect(admin.getByText(/^Undone: version \d+ is active again\.$/)).toBeVisible()

    const id = await createOverride(admin, { action: 'Restrict Temporarily: Stop a Role Calling an Endpoint', operation: 'inventory.stock.adjust', role: 'OPERATIONS', seconds: 300 })
    await admin.getByRole('main').getByRole('button', { name: `Revoke rule ${id}` }).focus()
    await admin.keyboard.press('Enter')
    await expect(dialogButton(admin, 'Cancel')).toBeFocused()
    await admin.keyboard.press('Tab')
    await admin.keyboard.press('Enter')
    await expect(admin.getByText(`Rule ${id} revoked. It no longer applies.`)).toBeVisible()
    expect(await status()).toMatchObject({ overrides: [] })
    record('keyboard-urgent-actions', { announcedWhileWaiting: announced.length, override: id })
  })
})
