// The saved state of the Policy page follows the gateway: a change withdrawn
// elsewhere no longer blocks saving, also after a failed reread, a change stored without its audit
// record still counts as saved so no duplicate is sent, a save with no answer
// offers only the same request after the page is left, a trial that ended
// between two status reads leaves the page, and a failed policy reread keeps
// unfinished text.

import { expect, test } from '@playwright/test'
import { api, applyJson, baseline, candidates, currentPolicy, designer, discard, finish, formItem, open, page, ready, restoreBaseline, setSummaryRate, stagedDraft } from './designer'
import { activate, dialogButton, resolve, stage } from './pages'

test.describe.serial('Saved draft changes', () => {
  test.beforeAll(async ({ browser }) => {
    await open(browser)
    await ready()
  })

  test.afterAll(finish)

  test('a withdrawn draft change no longer marks the draft as saved', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 4)
    await applyJson(document)
    const candidate = await stagedDraft()
    await page.getByRole('link', { name: 'Access Checker', exact: true }).click()
    expect((await api('DELETE', `/admin/candidates/${candidate}`, undefined, { 'Idempotency-Key': crypto.randomUUID() })).status).toBe(200)
    await designer()
    await expect(page.getByText('Saved as a draft change', { exact: true })).toHaveCount(0)
    await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeEnabled()
    await discard()
  })

  test('a failed reread after a withdrawal leaves the draft unsaved', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 10)
    await applyJson(document)
    const candidate = await stagedDraft()
    expect((await api('DELETE', `/admin/candidates/${candidate}`, undefined, { 'Idempotency-Key': crypto.randomUUID() })).status).toBe(200)
    const refresh = page.getByRole('button', { name: 'Refresh', exact: true })
    await refresh.click()
    await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeEnabled()
    // The next reads fail: the withdrawal read before still stands.
    const reads = ['**/admin/policy', `**/admin/candidates/${candidate}`]
    for (const url of reads) await page.route(url, (route) => route.abort('connectionreset'))
    try {
      await refresh.click()
      await expect(page.getByText('latest read failed', { exact: false })).toBeVisible()
      // Two frames: the saved change's failed read, sent after the policy read, has been rendered.
      await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))))
      await expect(page.getByText('Saved as a draft change', { exact: true })).toHaveCount(0)
    } finally {
      for (const url of reads) await page.unroute(url)
    }
    // Editing waits for a fresh policy read; then the draft can be saved again.
    await refresh.click()
    await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeEnabled()
    await discard()
  })

  test('a draft change stored without its record still counts as saved', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 5)
    await applyJson(document)
    const before = (await candidates()).length
    let posts = 0
    await page.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      posts++
      const raw: unknown = await (await route.fetch()).json()
      const stored = typeof raw === 'object' && raw !== null ? (raw as Record<string, unknown>) : null
      const receipt = stored && typeof stored.receipt === 'object' && stored.receipt !== null ? (stored.receipt as Record<string, unknown>) : null
      const candidate = stored && typeof stored.candidate === 'object' && stored.candidate !== null ? (stored.candidate as Record<string, unknown>) : null
      if (typeof receipt?.transition_id !== 'string' || typeof candidate?.id !== 'number') throw new Error('unexpected candidate response shape')
      await route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ transition_id: receipt.transition_id, outcome: 'committed', reason: 'OUTCOME_AUDIT_PENDING', candidate: candidate.id }),
      })
    })
    try {
      await page.getByRole('button', { name: 'Save Changes', exact: true }).click()
      await dialogButton(page, 'Save Draft Change').click()
      await expect(page.getByText('Saved as a draft change', { exact: true })).toBeVisible()
      await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeDisabled()
      expect(posts).toBe(1)
      expect((await candidates()).length).toBe(before + 1)
    } finally {
      await page.unroute('**/admin/candidates')
    }
    await discard()
  })

  test('a saved draft rebased onto a newer version can be saved again', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 6)
    await applyJson(document)
    const first = await stagedDraft()
    // Another change becomes the active version; the first draft change still stands.
    const other = structuredClone(baseline)
    other.operations.find((operation) => operation.id === 'orders.all')!.access = 'deny'
    await stage(page, { text: JSON.stringify(other) })
    await activate(page, 300)
    await resolve(page, 'confirm')
    const newRevision = (await currentPolicy()).id
    await designer()
    await page.getByRole('button', { name: `Keep My Draft and Base It on Version ${newRevision}`, exact: true }).click()
    await expect(page.getByText('Saved as a draft change', { exact: true })).toHaveCount(0)
    const second = await stagedDraft()
    expect(second).not.toBe(first)
    expect((await api('GET', `/admin/candidates/${second}`)).body.document).toEqual(document)
    await restoreBaseline()
  })

  test('a save with no answer offers only the same request after the page is left', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 7)
    await applyJson(document)
    const before = (await candidates()).length
    // The gateway stores the change; the answer never reaches the browser, and History cannot be read, so the outcome stays unknown.
    await page.route('**/admin/history/admin*', (route) => route.abort('connectionreset'))
    await page.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      await route.fetch()
      await route.abort('failed')
    })
    const unknown = page.getByText('No answer from the gateway: the draft may or may not have been saved.', { exact: true })
    try {
      await page.getByRole('button', { name: 'Save Changes', exact: true }).click()
      await dialogButton(page, 'Save Draft Change').click()
      await expect(unknown).toBeVisible()
    } finally {
      await page.unroute('**/admin/candidates')
    }
    await page.getByRole('link', { name: 'Access Checker', exact: true }).click()
    await designer()
    await expect(unknown).toBeVisible()
    await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeDisabled()
    await page.getByRole('button', { name: 'Send the Same Request Again', exact: true }).click()
    await expect(page.getByText(/^The gateway checked it: saved as draft change \d+\./)).toBeVisible()
    await page.unroute('**/admin/history/admin*')
    expect((await candidates()).length).toBe(before + 1)
    await discard()
  })

  test('the trial notice leaves once a trial that ended between two status reads is read again', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 8)
    const policy = await api('GET', '/admin/policy')
    const saved = await api('POST', '/admin/candidates', { policy: document }, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })
    expect(saved.status).toBe(201)
    const body = { candidate: saved.body.candidate.id, checksum: saved.body.candidate.checksum, confirm_within_seconds: 600 }
    expect((await api('POST', '/admin/provisional', body, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })).status).toBeLessThan(300)
    const trial = await api('GET', '/admin/provisional')
    const revision = trial.body.activation.revision
    const undone = await api('POST', '/admin/provisional/rollback', { revision }, { 'If-Match': trial.etag, 'Idempotency-Key': crypto.randomUUID() })
    expect(undone.status).toBeLessThan(300)
    // The page's own read of the trial ran before the undo: it gets the ended trial once.
    await page.route('**/admin/provisional', (route) => route.fulfill({ status: 200, json: trial.body }), { times: 1 })
    await page.getByRole('link', { name: 'Access Checker', exact: true }).click()
    await designer()
    const notice = page.getByText(`Version ${revision} is on trial until`, { exact: false })
    await expect(notice).toBeVisible()
    // A block elsewhere moves the gateway's change marker.
    expect((await api('PUT', '/admin/blocked-accounts/cust-002', { reason: 'Trial notice check' }, { 'Idempotency-Key': crypto.randomUUID() })).status).toBe(200)
    await expect(notice).toHaveCount(0, { timeout: 10_000 })
    expect((await api('DELETE', '/admin/blocked-accounts/cust-002', undefined, { 'Idempotency-Key': crypto.randomUUID() })).status).toBe(200)
  })

  test('a failed policy reread keeps unfinished schema text', async () => {
    await designer()
    await page.getByRole('tab', { name: 'Form', exact: true }).click()
    await formItem('Endpoint orders.create')
    const editor = page.getByLabel('Body Schema (JSON)', { exact: true })
    const typed = '{"type": "object",'
    await editor.fill(typed)
    await page.route('**/admin/policy', (route) => route.fulfill({ status: 503, json: { error: 'unavailable' } }), { times: 1 })
    const failed = page.waitForResponse((r) => r.url().endsWith('/admin/policy') && r.status() === 503)
    // A block elsewhere moves the gateway's change marker, so the page reads the policy again.
    expect((await api('PUT', '/admin/blocked-accounts/cust-002', { reason: 'Reread check' }, { 'Idempotency-Key': crypto.randomUUID() })).status).toBe(200)
    await failed
    await expect(editor).toHaveValue(typed)
    await page.getByRole('button', { name: 'Retry', exact: true }).click()
    await expect(editor).toHaveValue(typed)
    await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeDisabled()
    expect((await api('DELETE', '/admin/blocked-accounts/cust-002', undefined, { 'Idempotency-Key': crypto.randomUUID() })).status).toBe(200)
    await page.getByRole('tab', { name: 'Canvas', exact: true }).click()
    await discard()
  })

  test('a save still waiting for its answer blocks a second save after the page is left', async () => {
    const document = structuredClone(baseline)
    setSummaryRate(document, 9)
    await applyJson(document)
    const before = (await candidates()).length
    let release = () => {}
    const held = new Promise<void>((resolve) => {
      release = resolve
    })
    // The gateway's answer to the save is held until the page has been left and opened again.
    await page.route('**/admin/candidates', async (route) => {
      if (route.request().method() !== 'POST') return route.continue()
      await held
      await route.continue()
    })
    try {
      await page.getByRole('button', { name: 'Save Changes', exact: true }).click()
      await dialogButton(page, 'Save Draft Change').click()
      await page.getByRole('link', { name: 'Access Checker', exact: true }).click()
      await designer()
      await expect(page.getByRole('button', { name: 'Save Changes', exact: true })).toBeDisabled()
      await expect(page.getByText('Saving as a draft change…', { exact: true })).toBeVisible()
      release()
      await expect(page.getByText('Saved as a draft change', { exact: true })).toBeVisible()
    } finally {
      release()
      await page.unroute('**/admin/candidates')
    }
    expect((await candidates()).length).toBe(before + 1)
    await discard()
  })

  test('a Make Public confirmation closes when a newer version changes the endpoint', async () => {
    const target = baseline.permits[0].operation
    await designer()
    await page.getByRole('tab', { name: 'Form', exact: true }).click()
    await formItem(`Endpoint ${target}`)
    // The choice asks first, so the radio stays as it was until Make Public is confirmed.
    await page.getByLabel('Public (No Token)', { exact: true }).click()
    const dialog = page.getByRole('dialog').filter({ hasText: 'Make this endpoint public?' })
    await expect(dialog).toBeVisible()
    // Another administrator changes that endpoint and keeps the change while the confirmation is open.
    const other = structuredClone(baseline)
    const operation = other.operations.find((item) => item.id === target)!
    operation.access = operation.access === 'deny' ? 'allow' : 'deny'
    const policy = await api('GET', '/admin/policy')
    const saved = await api('POST', '/admin/candidates', { policy: other }, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })
    expect(saved.status).toBe(201)
    const body = { candidate: saved.body.candidate.id, checksum: saved.body.candidate.checksum, confirm_within_seconds: 600 }
    expect((await api('POST', '/admin/provisional', body, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })).status).toBeLessThan(300)
    const trial = await api('GET', '/admin/provisional')
    const kept = await api('POST', '/admin/provisional/confirm', { revision: trial.body.activation.revision }, { 'If-Match': trial.etag, 'Idempotency-Key': crypto.randomUUID() })
    expect(kept.status).toBeLessThan(300)
    await expect(dialog).toBeHidden({ timeout: 10_000 })
    await expect(page.getByText('This endpoint changed in a newer version while you were confirming', { exact: false })).toBeVisible()
    await page.getByRole('tab', { name: 'Canvas', exact: true }).click()
    await restoreBaseline()
  })

  test('a Delete confirmation closes when a newer version changes the policy', async () => {
    const target = baseline.permits[0].operation
    await designer()
    await page.getByRole('tab', { name: 'Form', exact: true }).click()
    await formItem(`Endpoint ${target}`)
    await page.getByRole('button', { name: 'Delete endpoint', exact: true }).click()
    const dialog = page.getByRole('dialog').filter({ hasText: 'Removes the box and its permissions' })
    await expect(dialog).toBeVisible()
    // Another administrator changes that endpoint and keeps the change while the confirmation is open.
    const other = structuredClone(baseline)
    const operation = other.operations.find((item) => item.id === target)!
    operation.access = operation.access === 'deny' ? 'allow' : 'deny'
    const policy = await api('GET', '/admin/policy')
    const saved = await api('POST', '/admin/candidates', { policy: other }, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })
    expect(saved.status).toBe(201)
    const body = { candidate: saved.body.candidate.id, checksum: saved.body.candidate.checksum, confirm_within_seconds: 600 }
    expect((await api('POST', '/admin/provisional', body, { 'If-Match': policy.etag, 'Idempotency-Key': crypto.randomUUID() })).status).toBeLessThan(300)
    const trial = await api('GET', '/admin/provisional')
    const kept = await api('POST', '/admin/provisional/confirm', { revision: trial.body.activation.revision }, { 'If-Match': trial.etag, 'Idempotency-Key': crypto.randomUUID() })
    expect(kept.status).toBeLessThan(300)
    await expect(dialog).toBeHidden({ timeout: 10_000 })
    await expect(page.getByText('so nothing was deleted', { exact: false })).toBeVisible()
    await page.getByRole('button', { name: 'Dismiss', exact: true }).click()
    await page.getByRole('tab', { name: 'Canvas', exact: true }).click()
    await restoreBaseline()
  })

  test('an issue shown from the Form view opens its box there', async () => {
    const document = structuredClone(baseline)
    const upstream = document.upstreams[0]
    upstream.dial = ''
    delete upstream.url
    await applyJson(document)
    await page.getByRole('tab', { name: 'Form', exact: true }).click()
    await formItem('Role CUSTOMER')
    await page.getByRole('region', { name: 'Issues', exact: true }).getByRole('button', { name: 'Show', exact: true }).click()
    await expect(page.getByRole('region', { name: `Service address ${upstream.id}`, exact: true })).toBeVisible()
    await page.getByRole('tab', { name: 'Canvas', exact: true }).click()
    await discard()
  })
})
