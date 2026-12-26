// The Dashboard's pages, the props each page gets, and links from one page to another.

import type { Admin } from '../shared/http'
import type { Permission } from '../shared/api'
import { memoryKey } from '../shared/memory'

export const viewTitles = {
  overview: 'Overview',
  'live-traffic': 'Live Traffic',
  'security-log': 'Security Log',
  'access-checker': 'Access Checker',
  limits: 'Limits',
  advice: 'Advice',
  apis: 'APIs',
  policy: 'Policy',
  versions: 'Versions',
  changes: 'Changes',
  'temporary-rules': 'Temporary Rules',
  blocking: 'Blocking',
  history: 'History',
  team: 'Team',
  'my-account': 'My Account',
} as const

export type View = keyof typeof viewTitles

// Former pages now part of another one, so an old bookmark still opens it.
export const movedViews: Readonly<Record<string, View>> = { provisional: 'changes', roles: 'versions', code: 'policy' }

// The views that reread on a timer, and the Access Checker, whose answer stands
// only while the status is reread; each says when auto-refresh pauses.
export const pollingViews: ReadonlySet<View> = new Set<View>(['overview', 'live-traffic', 'apis', 'access-checker'])

export function isView(id: string): id is View {
  return Object.hasOwn(viewTitles, id)
}

// Handoff is what another page hands to a view: a draft document with base,
// the ETag of the active version that page showed when it handed it over.
// Or it is the number of a draft change to select; never both.
export type Handoff = { draft: string; base?: string; candidate?: never } | { candidate: number; draft?: never; base?: never }

// Open opens a view. Only the Changes page takes a handoff.
export interface Open {
  (view: 'changes', handoff?: Handoff): void
  (view: View): void
}

// ViewProps is what every signed-in view receives. can() only decides which
// actions to offer; the server decides whether they are allowed.
export interface ViewProps {
  admin: Admin
  can: (permission: Permission) => boolean
  open: Open
}

// to is the address of a view opened on one item, such as
// #/policy?select=operation%3Aorders.create, so a link elsewhere can show
// exactly what it names and the back button returns to where it was.
export function to(view: View, focus?: Record<string, string | number>): string {
  const query = new URLSearchParams()
  for (const [name, value] of Object.entries(focus ?? {})) query.set(name, String(value))
  const text = query.toString()
  return text ? `#/${view}?${text}` : `#/${view}`
}

// A full Ref is the gateway's 32-hex-character request ID.
const fullRef = /^[0-9a-f]{32}$/i

export function parseFullRef(value: string): string | null {
  return fullRef.test(value) ? value.toLowerCase() : null
}

// refAddress is a page's address, the current one by default, with one
// request's drawer open over it (#/live-traffic?ref=8e72...) or, for null,
// with the drawer closed. Back closes a drawer opened from its page.
export function refAddress(ref: string | null, hash = window.location.hash): string {
  const [path, query = ''] = hash.split('?')
  const params = new URLSearchParams(query)
  if (ref) params.set('ref', ref)
  else params.delete('ref')
  const text = params.toString()
  const page = path || '#/overview'
  return text ? `${page}?${text}` : page
}

// focusParam reads one item a view was opened on from the address.
export function focusParam(name: string, hash = window.location.hash): string | null {
  return new URLSearchParams(hash.split('?')[1] ?? '').get(name)
}

// connectHandoff is the page memory's key another page sets to open the
// Policy page with Connect an API open; the Policy page clears it on use,
// and the shell when the view leaves the Policy page first.
export const connectHandoff = memoryKey<boolean>('policy.connect')
