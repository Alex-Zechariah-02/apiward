// Development observations do not establish production content-policy or
// Admin API acceptance. This uses the actual Vite configuration and Gateway.

import { resolve } from 'node:path'
import { createServer, type ViteDevServer } from 'vite'
import { expect, test, type BrowserContext } from '@playwright/test'
import { administrator, adminURL, deployment, type Demo } from './env'
import { enrol, go, record, shot, signIn, stage } from './pages'

test.describe.serial('Dashboard development server observation', () => {
  let demo: Demo | undefined
  let vite: ViteDevServer | undefined
  let context: BrowserContext | undefined
  const password = 'controlled development observation 42'

  test.afterAll(async () => {
    const settled = await Promise.allSettled([context?.close(), vite?.close(), demo?.stop()])
    const failed = settled.find((entry) => entry.status === 'rejected')
    if (failed?.status === 'rejected') throw failed.reason
  })

  test('localhost sign-in keeps the Secure cookie and staging reaches the native Gateway', async ({ browser }) => {
    demo = deployment()
    const secret = demo.setup()
    await demo.start()
    const bootstrapContext = await browser.newContext()
    try {
      const bootstrap = await bootstrapContext.newPage()
      await bootstrap.goto(adminURL + '/')
      await enrol(bootstrap, administrator, secret, password)
    } finally {
      await bootstrapContext.close()
    }

    vite = await createServer({ configFile: resolve('vite.config.ts') })
    await vite.listen()
    const developmentURL = `http://localhost:${vite.config.server.port}`
    expect(vite.config.server.host).toBe('localhost')
    expect(vite.config.server.port).toBe(Number(process.env.E2E_DEV_PORT ?? 5173))
    expect(vite.config.server.strictPort).toBe(true)

    context = await browser.newContext({ viewport: { width: 1440, height: 900 } })
    const page = await context.newPage()
    await page.goto(developmentURL + '/')
    await signIn(page, administrator, password)
    const cookie = (await context.cookies(developmentURL)).find((entry) => entry.name === '__Host-gateway-admin')
    const attributes = cookie && { domain: cookie.domain, secure: cookie.secure, httpOnly: cookie.httpOnly, sameSite: cookie.sameSite, path: cookie.path }
    expect(attributes).toEqual({ domain: 'localhost', secure: true, httpOnly: true, sameSite: 'Strict', path: '/' })
    expect((await context.cookies(adminURL)).length).toBe(0)
    const candidate = await stage(page, { file: demo.path('deny-all.json') })
    const session = await context.request.get(developmentURL + '/admin/session')
    expect(session.status()).toBe(200)
    const stored = await context.request.get(`${developmentURL}/admin/candidates/${candidate}`)
    expect(stored.status()).toBe(200)
    expect((await stored.json()).id).toBe(candidate)
    await shot(page, 'dashboard-dev-staged-1440')
    // React replays each effect once in development: the last search still runs again on return.
    await go(page, 'Security Log')
    const form = page.getByRole('search', { name: 'Search the Security Log' })
    await form.getByLabel('Decision').selectOption('refused')
    await form.getByRole('button', { name: 'Search', exact: true }).click()
    const results = page.getByRole('heading', { level: 2, name: /^\d+ requests?$/ })
    await expect(results).toBeVisible()
    await go(page, 'Overview')
    await go(page, 'Security Log')
    await expect(results).toBeVisible()
    record('dashboard-development-only', {
      signIn: true,
      candidate,
      secureCookie: true,
      isolatedHost: true,
      productionAcceptance: false,
    })
  })
})
