// The Dashboard suite's own harness: a demonstration whose startup failed can
// still be stopped without waiting for an exit that already happened, and the
// development server reads EAT_PORT_OFFSET as every other program does.
import { resolve } from 'node:path'
import { expect, test } from '@playwright/test'
import { resolveConfig } from 'vite'
import { eachOffset } from '../../../fetch/e2e/offsets'
import { Demo, prepared } from './env'

// The Admin API's port before EAT_PORT_OFFSET, the base port of the shared values.
const adminPort = 9440

test('the development proxy accepts and refuses the shared port offsets', async () => {
  await eachOffset(async (value, base, port) => {
    expect(base).toBe(adminPort)
    const config = resolveConfig({ configFile: resolve('vite.config.ts') }, 'serve')
    if (port === undefined) await expect(config, `offset "${value}"`).rejects.toThrow('EAT_PORT_OFFSET')
    else expect((await config).server.proxy?.['/admin'], `offset "${value}"`).toMatchObject({ target: `http://127.0.0.1:${port}` })
  })
})

test('failed demo startup can still be cleaned up', async () => {
  const { bin } = prepared()
  // Deliberately omit setup: the owned demo exits before opening listeners.
  const demo = new Demo(bin, '')
  await expect(demo.start()).rejects.toThrow('demo run exited')
  const stopped = await Promise.race([
    demo.stop().then(() => true),
    new Promise<boolean>((done) => setTimeout(() => done(false), 1000)),
  ])
  expect.soft(stopped, 'dashboard teardown waited for an exit that already happened').toBe(true)
})
