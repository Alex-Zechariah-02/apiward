// Reads a page repeats every second: only paths that the gateway leaves out of
// its security log by default (quietReads), so a page never floods that log.

import type { Admin } from './http'
import type { Reply } from './api'
import type { quietReads } from './contract'
import type { Decoder } from './decode'
import { usePoll, useResource } from './hooks'

type QuietRead = (typeof quietReads)[number]

// LivePath is a quiet read with an optional query: another path does not compile.
export type LivePath = QuietRead | `${QuietRead}?${string}`

// liveMs is how often a visible page rereads what it shows: every second,
// so administrators never act on figures several seconds old. Each read is
// a small JSON answer from the admin listener; the 10-minute inactivity
// pause (usePoll) still stops them on an unattended page.
const liveMs = 1_000

// useLive is useResource for a read that useLivePoll repeats. path is asked
// at each read, and null reads nothing.
export function useLive<T>(admin: Admin, path: () => LivePath | null, decode: Decoder<T>, deps: unknown[]) {
  const resource = useResource<T>((signal) => {
    const target = path()
    return target ? admin.get(target, decode, signal) : Promise.resolve<Reply<T>>({ kind: 'aborted' })
  }, deps)
  return { ...resource, live: true as const }
}

// useLivePoll rereads live resources every second while active, by the rules of usePoll.
export function useLivePoll(resources: { poll: () => void; live: true }[], keepAwake: boolean, active = true) {
  usePoll(resources, active ? liveMs : null, keepAwake)
}
