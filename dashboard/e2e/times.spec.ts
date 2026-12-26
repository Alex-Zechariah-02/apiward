// Time display and timezone selection across the Dashboard in 24-hour format.
// Runs in Asia/Kuching with a 12-hour locale so browser defaults would show.

import { expect, test, type Browser, type BrowserContext, type Page } from '@playwright/test'
import { violations } from './axe'
import { administrator, adminURL } from './env'
import { launch, type Launch } from './launch'
import { dialogButton, enrol, go, signIn, stage } from './pages'
import { expectLayoutOnlyStorage } from './storage'
import { compact, full } from './times'

const password = 'correct horse battery staple 42'
const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
const pages = [
  'overview',
  'live-traffic',
  'security-log',
  'access-checker',
  'limits',
  'advice',
  'apis',
  'policy',
  'versions',
  'changes',
  'temporary-rules',
  'blocking',
  'history',
  'team',
  'my-account',
]

let run: Launch
let page: Page
const pageErrors: string[] = []

// shown is how an instant must read at a fixed offset from UTC, in minutes.
function shown(iso: string, offset: number): string {
  const d = new Date(Date.parse(iso) + offset * 60_000)
  const pad = (n: number) => String(n).padStart(2, '0')
  const sign = offset < 0 ? '-' : '+'
  const zone = `UTC${sign}${pad(Math.floor(Math.abs(offset) / 60))}:${pad(Math.abs(offset) % 60)}`
  return `${d.getUTCDate()} ${months[d.getUTCMonth()]} ${d.getUTCFullYear()}, ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} ${zone}`
}

async function newPage(browser: Browser, init?: () => void): Promise<{ context: BrowserContext; page: Page }> {
  const opened = await run.context(browser, { viewport: { width: 1280, height: 860 }, timezoneId: 'Asia/Kuching', locale: 'en-US' })
  if (init) await opened.addInitScript(init)
  const tab = await opened.newPage()
  tab.on('pageerror', (error) => pageErrors.push(error.message))
  return { context: opened, page: tab }
}

async function open(target: Page, view: string) {
  await target.evaluate((hash) => (window.location.hash = hash), `#/${view}`)
  await expect(target.getByText(/^Reading/)).toHaveCount(0)
}

function zoneSelect(target: Page) {
  return target.getByLabel('Time Zone', { exact: true })
}

// sessionEnd is the My Account time whose zone the setting changes.
function sessionEnd(target: Page) {
  return target.getByRole('main').locator('dd time').first()
}

test.describe.serial('One time format and the Time Zone setting', () => {
  test.beforeAll(async ({ browser }) => {
    run = await launch(password)
    page = (await newPage(browser)).page
    await page.goto(adminURL + '/')
    await enrol(page, administrator, run.enrolment, password)
    await signIn(page, administrator, password)
    // A first policy gives the Versions and History tables their rows.
    await stage(page, { file: run.demo.path('deny-all.json') })
    await page.getByRole('button', { name: 'Establish as the First Policy' }).click()
    await page.getByRole('dialog').getByLabel('Type deny all to confirm').fill('deny all')
    await dialogButton(page, 'Establish').click()
    await expect(page.getByText(/^Established: version 1 is the active policy\.$/)).toBeVisible()
  })

  // Each test answers for its own page errors.
  test.afterEach(() => expect(pageErrors.splice(0)).toEqual([]))

  test.afterAll(async () => {
    await run?.end(page)
    expect(pageErrors).toEqual([])
  })

  test('headers and table rows show 24-hour, day first, with the zone; no page shows AM or PM', async () => {
    await go(page, 'Overview')
    const stamp = page.locator('.read-stamp time').first()
    await expect(stamp).toHaveText(full)
    expect(await stamp.textContent()).toBe(shown((await stamp.getAttribute('datetime'))!, 480))
    await go(page, 'History')
    const row = page.getByRole('main').locator('tbody tr time').first()
    await expect(row).toHaveText(full)
    expect(await row.textContent()).toBe(shown((await row.getAttribute('datetime'))!, 480))
    for (const view of pages) {
      await open(page, view)
      expect(await page.getByRole('main').innerText(), view).not.toMatch(/\b\d{1,2}:\d{2}(:\d{2})?\s?(AM|PM|am|pm)\b/)
      for (const time of await page.getByRole('main').locator('time:not(.compact)').all()) {
        await expect(time, view).toHaveText(full)
      }
      for (const time of await page.getByRole('main').locator('time.compact').all()) {
        await expect(time, view).toHaveText(compact)
        const column = await time.evaluate((e) => {
          const cell = e.closest('td')!
          return cell.closest('table')!.querySelectorAll('thead th')[cell.cellIndex].textContent
        })
        expect(column, view).toMatch(/\(UTC[+-]\d{2}:\d{2}\)$/)
      }
    }
  })

  test('pointing at or focusing a time shows the same moment in UTC', async () => {
    await go(page, 'History')
    const time = page.getByRole('main').locator('tbody tr time').first()
    const utc = shown((await time.getAttribute('datetime'))!, 0)
    await time.hover()
    await expect(page.locator('.tooltip')).toHaveText(utc)
    await page.mouse.move(0, 0)
    await page.locator('body').click({ position: { x: 1, y: 1 } })
    await expect(page.locator('.tooltip')).toHaveCount(0)
    // Keyboard focus shows the same tip.
    for (let i = 0; i < 80 && !(await time.evaluate((e) => e === document.activeElement)); i++) await page.keyboard.press('Tab')
    await expect(time).toBeFocused()
    await expect(page.locator('.tooltip')).toHaveText(utc)
  })

  test('the Time Zone setting offers Automatic, UTC or a chosen zone and changes every time at once', async () => {
    await go(page, 'My Account')
    const select = zoneSelect(page)
    await expect(select).toHaveValue('auto')
    await expect(select.locator('option[value="auto"]')).toHaveText('Automatic: Asia/Kuching (UTC+08:00)')
    await expect(select.locator('option[value="UTC"]')).toHaveText('UTC')
    await expect(select.locator('option[value="Australia/Darwin"]')).toHaveText('Australia/Darwin (UTC+09:30)')
    const end = sessionEnd(page)
    const iso = (await end.getAttribute('datetime'))!
    await expect(end).toHaveText(shown(iso, 480))
    // No reload: a marker set on the page survives each change.
    await page.evaluate(() => ((window as unknown as { marker: number }).marker = 1))
    await select.selectOption('UTC')
    await expect(end).toHaveText(shown(iso, 0))
    await select.selectOption('Australia/Darwin')
    await expect(end).toHaveText(shown(iso, 570))
    await go(page, 'Overview')
    await expect(page.locator('.read-stamp time').first()).toHaveText(/ UTC\+09:30$/)
    await go(page, 'History')
    await expect(page.getByRole('main').locator('tbody tr time').first()).toHaveText(/ UTC\+09:30$/)
    expect(await page.evaluate(() => (window as unknown as { marker?: number }).marker)).toBe(1)
    await expectLayoutOnlyStorage(page, [password])
  })

  test('the choice survives a reload; Automatic removes it', async () => {
    await go(page, 'My Account')
    await zoneSelect(page).selectOption('Australia/Darwin')
    await page.reload()
    await expect(page.getByText(`Signed in as ${administrator}`)).toBeAttached()
    expect(await page.evaluate(() => localStorage.getItem('gateway.timezone'))).toBe('Australia/Darwin')
    await go(page, 'My Account')
    await expect(zoneSelect(page)).toHaveValue('Australia/Darwin')
    const end = sessionEnd(page)
    const iso = await end.getAttribute('datetime')
    if (!iso) throw new Error('expected datetime on session end')
    await expect(end).toHaveText(shown(iso, 570))
    await zoneSelect(page).selectOption('auto')
    await expect(end).toHaveText(shown(iso, 480))
    expect(await page.evaluate(() => localStorage.getItem('gateway.timezone'))).toBeNull()
  })

  test('a bad stored value falls back to Automatic without an error', async () => {
    await page.evaluate(() => localStorage.setItem('gateway.timezone', 'Not/A_Zone'))
    await page.reload()
    await expect(page.getByText(`Signed in as ${administrator}`)).toBeAttached()
    await go(page, 'My Account')
    await expect(zoneSelect(page)).toHaveValue('auto')
    const end = sessionEnd(page)
    await expect(end).toHaveText(shown((await end.getAttribute('datetime'))!, 480))
    await page.evaluate(() => localStorage.removeItem('gateway.timezone'))
  })

  test('with browser storage blocked the page works and the choice lasts for the page', async ({ browser }) => {
    const blocked = await newPage(browser, () => {
      Object.defineProperty(window, 'localStorage', {
        get() {
          throw new DOMException('Storage is blocked', 'SecurityError')
        },
      })
    })
    try {
      await blocked.page.goto(adminURL + '/')
      await signIn(blocked.page, administrator, password)
      await go(blocked.page, 'My Account')
      await expect(zoneSelect(blocked.page)).toHaveValue('auto')
      await zoneSelect(blocked.page).selectOption('UTC')
      const end = sessionEnd(blocked.page)
      await expect(end).toHaveText(shown((await end.getAttribute('datetime'))!, 0))
    } finally {
      await blocked.context.close()
    }
  })

  test('Security Log times are entered in the chosen zone', async () => {
    await go(page, 'My Account')
    await zoneSelect(page).selectOption('UTC')
    await go(page, 'Security Log')
    await expect(page.getByText('Times are in UTC+00:00, the zone set on My Account.')).toBeVisible()
    await page.getByLabel('From', { exact: true }).fill('2026-11-03T10:00')
    const search = page.waitForRequest((r) => r.url().includes('/admin/security-log?'))
    await page.getByRole('button', { name: 'Search', exact: true }).click()
    expect(new URL((await search).url()).searchParams.get('from')).toBe('2026-11-03T10:00:00.000Z')
    await go(page, 'My Account')
    await zoneSelect(page).selectOption('Australia/Darwin')
    await go(page, 'Security Log')
    await page.getByLabel('From', { exact: true }).fill('2026-11-03T10:00')
    const again = page.waitForRequest((r) => r.url().includes('/admin/security-log?'))
    await page.getByRole('button', { name: 'Search', exact: true }).click()
    expect(new URL((await again).url()).searchParams.get('from')).toBe('2026-11-03T00:30:00.000Z')
    await go(page, 'My Account')
    await zoneSelect(page).selectOption('auto')
  })

  test('a Security Log search keeps its instants when the zone changes', async () => {
    await go(page, 'My Account')
    await zoneSelect(page).selectOption('UTC')
    await go(page, 'Security Log')
    const from = page.getByLabel('From', { exact: true })
    const until = page.getByLabel('Until', { exact: true })
    await from.fill('2026-11-03T10:00')
    await until.fill('2026-11-03T11:00')
    const search = page.getByRole('button', { name: 'Search', exact: true })
    await search.click()
    await go(page, 'My Account')
    await zoneSelect(page).selectOption('Australia/Darwin')
    await go(page, 'Security Log')
    await expect(from).toHaveValue('2026-11-03T19:30')
    await expect(until).toHaveValue('2026-11-03T20:30')
    // The search that ran again on returning ends first, so the next one is the button's.
    await expect(search).toBeEnabled()
    const again = page.waitForRequest((r) => r.url().includes('/admin/security-log?'))
    await search.click()
    const asked = new URL((await again).url()).searchParams
    expect([asked.get('from'), asked.get('to')]).toEqual(['2026-11-03T10:00:00.000Z', '2026-11-03T11:00:00.000Z'])
    await go(page, 'My Account')
    await zoneSelect(page).selectOption('auto')
  })

  test('My Account works by keyboard and passes the automated accessibility rules', async () => {
    await go(page, 'My Account')
    const select = zoneSelect(page)
    for (let i = 0; i < 60 && !(await select.evaluate((e) => e === document.activeElement)); i++) await page.keyboard.press('Tab')
    await expect(select).toBeFocused()
    await page.keyboard.press('ArrowDown')
    await expect(select).toHaveValue('UTC')
    await expect(sessionEnd(page)).toHaveText(/ UTC\+00:00$/)
    await page.keyboard.press('ArrowUp')
    await expect(select).toHaveValue('auto')
    expect(await violations(page)).toEqual([])
  })
})
