// One fresh demonstration for a spec file: it is set up and started, its
// browser pages are watched, and when it ends every place it wrote to is
// searched for the secrets it handed out.

import { readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, join } from 'node:path'
import { gunzipSync } from 'node:zlib'
import { expect, type APIResponse, type Browser, type BrowserContext, type BrowserContextOptions, type Page, type Response } from '@playwright/test'
import { applicationDist, controls, deployment } from './env'
import { text } from '../../../fetch/e2e/json'
import { expectLayoutOnlyStorage } from './storage'

// The files that hold a secret by design: the first line of data of each is searched for everywhere else.
const holder = /(-key\.pem|\.key|service\.secret)$/

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => (statSync(join(dir, name)).isDirectory() ? walk(join(dir, name)) : [join(dir, name)]))
}

// read returns a file's text. The built files and the archived logs are gzip files: their packed bytes would hide a secret.
function read(file: string): string {
  return file.endsWith('.gz') ? gunzipSync(readFileSync(file)).toString('utf8') : readFileSync(file, 'utf8')
}

export class Launch {
  readonly demo = deployment()
  // The first administrator's enrolment secret.
  readonly enrolment = this.demo.setup()
  // Every request the pages made, every console line and whether a script dialog ever opened.
  readonly requests: { method: string; url: string }[] = []
  readonly lines: string[] = []
  dialogs = 0
  private readonly contexts: BrowserContext[] = []
  private readonly sessions: Promise<void>[] = []

  constructor(password: string) {
    this.demo.secrets.push(password)
  }

  // context opens a watched browser context, which end closes.
  async context(browser: Browser, options?: BrowserContextOptions): Promise<BrowserContext> {
    const context = await browser.newContext(options)
    this.contexts.push(context)
    context.on('request', (request) => this.requests.push({ method: request.method(), url: request.url() }))
    context.on('console', (message) => this.lines.push(message.text()))
    context.on('page', (page) =>
      page.on('dialog', (dialog) => {
        this.dialogs++
        dialog.dismiss()
      }),
    )
    context.on('response', (response) => {
      const signin = response.request().method() === 'POST' && new URL(response.url()).pathname === '/admin/session'
      if (!signin || response.status() !== 201) return
      const kept = this.keep(response)
      // scan reports a failed read; until then it must not end the run as an unhandled rejection.
      kept.catch(() => {})
      this.sessions.push(kept)
    })
    return context
  }

  // keep adds a sign-in's session cookie and CSRF token to the secrets. Sign-ins
  // on a watched page are kept already; one sent beside the pages is not.
  async keep(signin: Response | APIResponse): Promise<void> {
    const headers = await signin.headersArray()
    const cookie = headers.map(({ name, value }) => (name.toLowerCase() === 'set-cookie' ? /^__Host-gateway-admin=([^;]+)/.exec(value)?.[1] : undefined)).find(Boolean)
    if (!cookie) throw new Error('a sign-in answer without its session cookie')
    this.demo.secrets.push(cookie, text(await signin.json(), 'csrf_token'))
  }

  // violations are the console lines that report a broken content policy.
  violations(): string[] {
    return this.lines.filter((line) => /Content Security Policy|Refused to (load|execute|apply|connect)|violates.*directive/i.test(line))
  }

  // scan checks that no secret reached page's browser storage, URLs, console
  // output, built files, logs or evidence, that no content policy violation
  // occurred and that no script dialog opened. It stops the deployment first,
  // so every queued audit record is in the files it scans.
  async scan(page: Page) {
    await this.demo.stop()
    await Promise.all(this.sessions)
    const written = walk(this.demo.dir)
    const held = written.filter((file) => holder.test(file)).flatMap((file) => read(file).trim().split('\n').slice(0, 2).slice(-1))
    const secrets = [...this.demo.secrets, ...held]
    const leaks: string[] = []
    const check = (where: string, text: string) => {
      for (const secret of secrets) if (text.includes(secret)) leaks.push(where)
      if (/PRIVATE KEY/.test(text)) leaks.push(`${where}: private key marker`)
    }

    await expectLayoutOnlyStorage(page, secrets)
    // The path alone names a leaking request: its query may hold the secret.
    for (const { method, url } of this.requests) check(`request ${method} ${new URL(url).pathname}`, url)
    check('console', this.lines.join('\n'))
    const built = [...walk(applicationDist), ...walk(join(this.demo.web, 'admin'))]
    const scanned = written.filter((file) => !holder.test(file))
    for (const file of [...built, ...scanned]) check(file, read(file))
    // A log that a program no longer writes under its name would leave that program's output unread.
    const logs = ['audit', 'gateway', ...Object.keys(controls)].map((name) => `${name}.log`)
    expect(scanned.map((file) => basename(file))).toEqual(expect.arrayContaining(['gateway.json', ...logs]))
    if (process.env.E2E_EVIDENCE) check('evidence file', readFileSync(process.env.E2E_EVIDENCE, 'utf8'))

    expect(leaks).toEqual([])
    expect(this.violations()).toEqual([])
    expect(this.dialogs).toBe(0)
    const consoleMessages = [...new Set(this.lines.map((line) => line.replace(/\d+/g, 'N')))]
    return { secrets: secrets.length, built: built.length, consoleMessages }
  }

  // end runs the scan, then closes the contexts and stops the deployment.
  async end(page: Page): Promise<void> {
    await ended(this.scan(page), () => [...this.contexts.map((context) => context.close()), this.demo.stop()])
  }
}

// ended waits for scan, then for each closing step, and reports every failure of both.
export async function ended(scan: Promise<unknown>, close: () => Promise<unknown>[]): Promise<void> {
  const settled = [...(await Promise.allSettled([scan])), ...(await Promise.allSettled(close()))]
  const failed = [...new Set(settled.flatMap((entry) => (entry.status === 'rejected' ? [entry.reason] : [])))]
  if (failed.length === 1) throw failed[0]
  if (failed.length) throw new AggregateError(failed, failed.map(String).join('\n'))
}

// launch sets up and starts a fresh deployment. password is the one its administrators sign in with.
export async function launch(password: string): Promise<Launch> {
  const run = new Launch(password)
  await run.demo.start()
  return run
}
