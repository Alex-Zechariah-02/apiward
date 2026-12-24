// Administrator permissions read the same on every page: one set of words,
// with the exact permission name beside or behind it.

import { expect, test, type Page } from '@playwright/test'
import { administrator } from './env'
import { go } from './pages'
import { ask } from './client'
import { admin, enrolled, finish, newContext, open } from './setup'

const permissions: readonly [string, string][] = [
  ['View Status', 'read'],
  ['View History', 'read_history'],
  ['Block Accounts', 'manage_subjects'],
  ['Change Policy', 'manage_policy'],
]

let page: Page

test.describe.serial('Permission words', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await enrolled()
    page = admin
  })

  test.afterAll(finish)

  test('My Account and Team name each permission with the same words', async () => {
    await go(page, 'My Account')
    const list = page.getByRole('region', { name: 'Session', exact: true }).getByRole('listitem')
    await expect(list).toHaveText(permissions.map(([label, id]) => `${label} ${id}`))
    await go(page, 'Team')
    const row = page.getByRole('row').filter({ has: page.getByText(administrator, { exact: true }) })
    const chips = row.getByRole('listitem')
    await expect(chips).toHaveText(permissions.map(([label]) => label))
    for (const [index, [, id]] of permissions.entries()) {
      await expect(chips.nth(index)).toHaveAttribute('title', id)
    }
  })

  test('a change sent beside the page without a session names the failed session read', async ({ browser }) => {
    const stranger = await newContext(browser)
    await expect(ask(stranger, 'POST', '/admin/keys/reload')).rejects.toThrow('session read failed with 401')
  })
})
