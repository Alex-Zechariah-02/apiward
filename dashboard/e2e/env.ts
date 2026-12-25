// The browser suite's environment: the Dashboard build it serves, the demo
// deployment it drives and the shared Fetch helpers it reuses.

import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { join, resolve } from 'node:path'
// The shared helpers come from the Fetch repository checked out beside this one.
import { buildApplication, fetchRoot, prepared, temporaryDir, offsetPort } from '../../../fetch/e2e/backend'
import { Demo as SharedDemo, enrolmentSecret } from '../../../fetch/e2e/demo'
import { field, object, text } from '../../../fetch/e2e/json'
import topology from '../../../fetch/e2e/topology.json' with { type: 'json' }
export { administrator, type Receipt } from '../../../fetch/e2e/demo'
export { adminURL, controls, gatewayIdentity, prepared, siteURL } from '../../../fetch/e2e/backend'

export const applicationDist = resolve(process.env.E2E_APP_DIST ?? 'dist')

// The end-to-end tests drive the real programs as an operator would: the
// Fetch demo tool sets up and runs the gateway, the Fetch
// services and Fetch Accounts, issues test tokens and resets the services. The
// tests read the services' own receipts and the gateway's audit events as evidence
// independent of what the browser shows.

const exe = process.platform === 'win32' ? '.exe' : ''

// webRoot lays out the frontend directory the demo tool needs, with this
// repository's build as admin/ and a client build as demo/. The client build
// is WEBSITE_DIST when given, or else a fresh build of the Fetch
// repository's client folder.
export function webRoot(): string {
  const dashboard = applicationDist
  if (!existsSync(join(dashboard, 'index.html'))) throw new Error('build the dashboard first (npm run build)')
  if (process.env.E2E_APP_DIST === undefined && newestSource('src') > statSync(join(dashboard, 'index.html')).mtimeMs) {
    throw new Error('the dashboard build is older than src/: build it again (npm run build), or the suite tests old code')
  }
  const root = temporaryDir('dashboard-e2e-web-')
  cpSync(dashboard, join(root, 'admin'), { recursive: true })
  cpSync(process.env.WEBSITE_DIST ?? buildApplication(join(fetchRoot, 'client')), join(root, 'demo'), { recursive: true })
  return root
}

// newestSource is the latest change time of a file under folder. A given
// E2E_APP_DIST is a build of another revision, so only dist/ is compared.
function newestSource(folder: string): number {
  return readdirSync(folder, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .reduce((newest, entry) => Math.max(newest, statSync(join(entry.parentPath, entry.name)).mtimeMs), 0)
}

// deployment returns a new, not yet set up demonstration. The backend
// snapshot and the web root are built once per test run by the global setup
// (prepare.ts) and shared by every suite file; each file still
// gets its own directory, database and processes.
export function deployment(): Demo {
  const { bin, web } = prepared()
  return new Demo(bin, web)
}

export class Demo extends SharedDemo {
  // Every token and one-time secret handed out, for the final secret scan (launch.ts).
  readonly secrets: string[] = []

  setup(): string {
    return this.hand(super.setup())
  }

  token(subject: string): string {
    return this.hand(super.token(subject))
  }

  private hand(secret: string): string {
    this.secrets.push(secret)
    return secret
  }

  // configure changes settings of the gateway, which must be stopped, and has the demonstration accept them.
  configure(change: Record<string, unknown>): void {
    const settings: unknown = JSON.parse(this.file('gateway.json'))
    const gateway = { ...object(field(settings, 'gateway')), ...change }
    writeFileSync(this.path('gateway.json'), JSON.stringify({ ...object(settings), gateway }, null, 2))
    const bound = spawnSync(join(this.bin, 'demo' + exe), ['rebind', '-dir', this.dir], { encoding: 'utf8' })
    if (bound.status !== 0) throw new Error(`rebind failed: ${bound.stderr}`)
  }

  // enrol adds an administrator with the operator command, which needs the
  // gateway stopped, and returns the one-time secret.
  async enrol(name: string, permissions: string): Promise<string> {
    await this.stop()
    const result = spawnSync(
      join(this.bin, 'apiward' + exe),
      ['enrol', '--config', join(this.dir, 'gateway.json'), '--admin', name, '--permissions', permissions],
      { encoding: 'utf8' },
    )
    if (result.status !== 0) throw new Error(`enrol failed: ${result.stderr}`)
    // Kept before the start, which can fail.
    const secret = this.hand(enrolmentSecret(result.stdout))
    await this.start()
    return secret
  }
}

// beside is the address one port above one of the demonstration's own, where the second gateway listens.
function beside(address: string): string {
  const { hostname, port } = new URL(`http://${address}`)
  return `${hostname}:${offsetPort(Number(port) + 1)}`
}

// ShortSessions is a second, separately configured native deployment whose
// administrator sessions end after a few seconds: idle after idleSeconds and
// at the latest after lifetimeSeconds. The demonstration's configuration
// keeps the gateway defaults (15 minutes and 8 hours), which a browser test
// cannot wait for. It reuses the demonstration's token key, serves this
// repository's build and listens on its own addresses.
export class ShortSessions {
  static readonly url = `http://${beside(topology.admin)}`
  readonly dir = temporaryDir('dashboard-e2e-sessions-')
  private child: ChildProcess | null = null

  constructor(
    private readonly bin: string,
    private readonly demo: Demo,
    readonly idleSeconds: number,
    readonly lifetimeSeconds: number,
  ) {}

  private config(): string {
    return join(this.dir, 'gateway.json')
  }

  // install writes the configuration, creates the database and returns the
  // first administrator's enrolment secret.
  install(): string {
    const demoConfig: unknown = JSON.parse(this.demo.file('gateway.json'))
    mkdirSync(this.dir, { recursive: true })
    const config = {
      version: 1,
      gateway: {
        database: join(this.dir, 'state.db'),
        audit_log: join(this.dir, 'audit.log'),
        admin_listen: beside(topology.admin),
        metrics_listen: beside(topology.metrics),
        admin_ui: text(demoConfig, 'gateway', 'admin_ui'),
        admin_idle_timeout: `${this.idleSeconds}s`,
        admin_session_lifetime: `${this.lifetimeSeconds}s`,
        jwt: field(demoConfig, 'gateway', 'jwt'),
      },
      data: {
        listen: beside(topology.data),
        // Ordinary request limits: these tests exercise administrator sessions, not request handling.
        max_body_bytes: 16384,
        read_header_timeout: '5s',
        read_timeout: '10s',
        write_timeout: '30s',
      },
      upstream: { dial_timeout: '2s', response_header_timeout: '5s', read_idle_timeout: '5s' },
    }
    writeFileSync(this.config(), JSON.stringify(config, null, 2))
    const result = spawnSync(join(this.bin, 'apiward' + exe), ['install', '--config', this.config(), '--admin', 'admin'], { encoding: 'utf8' })
    if (result.status !== 0) throw new Error(`install failed: ${result.stderr}`)
    const secret = enrolmentSecret(result.stdout)
    this.demo.secrets.push(secret)
    return secret
  }

  async start(): Promise<void> {
    this.child = spawn(join(this.bin, 'apiward' + exe), ['run', '--config', this.config()], { stdio: 'ignore' })
    // Room for a cold start on a busy runner; a gateway that exits fails at once below.
    const deadline = Date.now() + 30_000
    for (;;) {
      try {
        if ((await raw('GET', ShortSessions.url + '/admin/health')).status === 200) return
      } catch {
        // not listening yet
      }
      if (this.child.exitCode !== null) throw new Error('the short-session gateway exited')
      if (Date.now() > deadline) throw new Error('the short-session gateway did not start')
      await new Promise((r) => setTimeout(r, 100))
    }
  }

  // stop ends the process. This deployment holds nothing beyond its own
  // test database, so it is not stopped gracefully.
  async stop(): Promise<void> {
    const child = this.child
    if (!child || child.exitCode !== null) return
    this.child = null
    const exited = new Promise((r) => child.once('exit', r))
    child.kill()
    await exited
  }
}

// raw sends one HTTP request exactly as given, including a Host header, which
// fetch does not allow.
export function raw(
  method: string,
  url: string,
  headers: Record<string, string> = {},
  body?: string,
  localAddress?: string,
): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string }> {
  return new Promise((done, fail) => {
    const req = httpRequest(url, { method, headers, localAddress }, (res) => {
      let text = ''
      res.setEncoding('utf8')
      res.on('data', (chunk: string) => (text += chunk))
      res.on('end', () => done({ status: res.statusCode ?? 0, headers: res.headers, body: text }))
    })
    req.on('error', fail)
    if (body !== undefined) req.write(body)
    req.end()
  })
}
