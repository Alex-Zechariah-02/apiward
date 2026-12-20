// What the History page calls each recorded transition: the kind table with
// its words and areas, and the words and links for a transition's target.

import { XRef } from '../shared/links'
import { targetNouns, type TargetNoun, type TransitionKind } from '../shared/contract'

// targetWords names a history target in the Dashboard's words, in title
// case; the exact target stays beside it. An ID, such as an account, is
// shown as it is.
const targetNames: Record<string, string> = {
  candidate: 'Draft Change',
  revision: 'Version',
  'provisional revision': 'Version on Trial',
  override: 'Temporary Rule',
} satisfies Record<TargetNoun, string>
// targetForm reads a target the gateway builds (store.Target): a noun, then a number.
const targetForm = new RegExp(`^(${targetNouns.join('|')})(?: (\\d+))?$`)
export function targetWords(target: string): string {
  const match = targetForm.exec(target)
  if (match) return match[2] ? `${targetNames[match[1]]} ${match[2]}` : targetNames[match[1]]
  if (/^[a-z]+( [a-z]+)*( \d+)?$/.test(target)) return target.replace(/\b[a-z]/g, (letter) => letter.toUpperCase())
  return target
}

// TargetLink names a target and, when it is a numbered version, draft change
// or temporary rule, links to it on its own page.
export function TargetLink({ target }: { target: string }) {
  const match = targetForm.exec(target)
  const words = targetWords(target)
  if (!match?.[2]) return <>{words}</>
  const id = Number(match[2])
  if (match[1] === 'revision' || match[1] === 'provisional revision') return <XRef view="versions" focus={{ version: id }}>{words}</XRef>
  if (match[1] === 'candidate') return <XRef view="changes" focus={{ candidate: id }}>{words}</XRef>
  return <XRef view="temporary-rules" focus={{ rule: id }}>{words}</XRef>
}

export type Area = 'policy' | 'overrides' | 'accounts' | 'keys' | 'administrators' | 'operator'

// What each recorded kind of transition is, in words, and the area it
// belongs to. A kind not listed is shown by its code.
export const kinds: Record<string, { label: string; area: Area }> = {
  genesis: { label: 'First Policy Established', area: 'policy' },
  recovery_base: { label: 'Starting Policy After a Restore Established', area: 'policy' },
  'candidate.create': { label: 'Draft Change Saved', area: 'policy' },
  'candidate.withdraw': { label: 'Draft Change Withdrawn', area: 'policy' },
  'cpa.activate': { label: 'Trial Started', area: 'policy' },
  'cpa.confirm': { label: 'Change Kept (Confirmed)', area: 'policy' },
  'cpa.rollback': { label: 'Change Undone (Rolled Back)', area: 'policy' },
  'cpa.timeout': { label: 'Change Undone Automatically at the Deadline', area: 'policy' },
  publish: { label: 'Policy Activated', area: 'policy' },
  'tpo.create': { label: 'Temporary Rule Added', area: 'overrides' },
  'tpo.revoke': { label: 'Temporary Rule Revoked', area: 'overrides' },
  'tpo.expire': { label: 'Temporary Rule Ended', area: 'overrides' },
  'account.block': { label: 'Account Blocked', area: 'accounts' },
  'account.unblock': { label: 'Account Unblocked', area: 'accounts' },
  'address.block': { label: 'Address Blocked', area: 'accounts' },
  'address.unblock': { label: 'Address Unblocked', area: 'accounts' },
  'keys.reload': { label: 'Signing Keys Reloaded', area: 'keys' },
  'admin.enrol': { label: 'Administrator Enrolled', area: 'administrators' },
  'admin.password': { label: 'Password Changed', area: 'administrators' },
  'operator.install': { label: 'Installed by the Operator', area: 'operator' },
  'operator.enrol': { label: 'Enrolment Issued by the Operator', area: 'operator' },
  'operator.disable': { label: 'Administrator Disabled by the Operator', area: 'operator' },
  'operator.restore': { label: 'Restored from a Backup by the Operator', area: 'operator' },
  'operator.migrate': { label: 'Database Migrated by the Operator', area: 'operator' },
  'operator.clock_reset': { label: 'Clock Reset by the Operator', area: 'operator' },
} satisfies Record<TransitionKind, { label: string; area: Area }>

export function kindLabel(kind: string): string {
  return Object.hasOwn(kinds, kind) ? kinds[kind].label : kind
}
