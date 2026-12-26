// Which version is kept, which is on trial and which one decides requests now.

import { useGatewayState } from '../shared/context'
import { Badge } from '../shared/ui'

// Standing marks the kept version and the one on trial. During a trial the kept
// version decides no request, so only the version the gateway serves is Active.
export function Standing({ id, kept }: { id: number; kept: number | undefined }) {
  const { facts } = useGatewayState()
  if (id === facts?.provisional) return <Badge tone="pending">On Trial</Badge>
  if (id !== kept) return null
  return id === facts?.revision ? <Badge tone="ok">Active</Badge> : <Badge tone="neutral">Kept</Badge>
}
