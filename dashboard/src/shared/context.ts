// Signed-in context: the gateway's status as the shell reads it, and the
// navigation and permissions that parts of the page outside a view use.

import { createContext, useContext } from 'react'
import type { Permission, Status } from './api'
import type { Resource } from './hooks'
import type { Handoff, View } from '../app/views'

// Gateway is the gateway's status as read by the signed-in shell. It is
// reread on sign-in, on every change of view, after each change a view
// makes, when a deadline it shows passes, and every second (liveMs).
export interface Gateway extends Resource<Status> {
  // facts is the last status read successfully, kept while later reads fail.
  facts?: Status
  // version changes when the facts change or someone asks for a reread, so
  // reads that depend on the status run again then, not at every poll.
  version: number
  // critical says a trial or temporary rule is active, as last read.
  critical: boolean
}

export const GatewayState = createContext<Gateway | null>(null)

export function useGatewayState(): Gateway {
  const state = useContext(GatewayState)
  if (!state) throw new Error('useGatewayState outside the signed-in shell')
  return state
}

// Navigate opens a view from a part of the page that is not a view itself,
// such as the header's search.
export const Navigate = createContext<((view: View, handoff?: Handoff) => void) | null>(null)

// Can gives parts of the page that are not views, such as the header's search
// and account links, the signed-in administrator's permissions. Like a view's
// can(), it only decides what to offer; the server decides what is allowed.
export const Can = createContext<(permission: Permission) => boolean>(() => false)
