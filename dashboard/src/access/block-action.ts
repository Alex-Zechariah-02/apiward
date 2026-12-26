// Shared block/unblock mutation and confirmation state for accounts and
// client addresses, keeping each target's endpoint and expiry rules distinct.

import { useState } from 'react'
import { newKey, type Admin } from '../shared/http'
import type { Decoder } from '../shared/decode'
import { useMutation, type Mutation } from '../shared/hooks'

// 200 characters never pass the gateway's 800-byte reason limit.

// Reviewed is the entry an unblock confirmation shows: its target and the
// gateway's tag for it, kept from the moment the dialog opens, so the unblock
// is refused (412) when another administrator changed the entry meanwhile.
export type Reviewed = { target: string; etag: string }

// supersede drops a receipt that the opposite action, sent now, makes history.
// An unknown outcome or a refusal stays: the administrator still has to act on it.
function supersede<T>(receipt: Mutation<T>) {
  if (receipt.phase.state === 'replied' && receipt.phase.reply.kind === 'ok') receipt.clear()
}

export function useBlockAction<TBlock, TUnblock>(options: {
  admin: Admin
  endpoint: string
  decodeBlock: Decoder<TBlock>
  decodeUnblock: Decoder<TUnblock>
  onSettled: () => void
}) {
  const { admin, endpoint, decodeBlock, decodeUnblock, onSettled } = options
  const block = useMutation(admin, decodeBlock, onSettled)
  const unblock = useMutation(admin, decodeUnblock, onSettled)
  const [blocking, setBlocking] = useState(false)
  const [target, setTarget] = useState('')
  const [reason, setReason] = useState('')
  const [confirming, setConfirming] = useState<Reviewed | null>(null)

  const openBlock = (value = '') => {
    setTarget(value)
    setReason('')
    setBlocking(true)
  }

  const submitBlock = (resolvedTarget: string, extraBody?: Record<string, unknown>) => {
    const cleanTarget = resolvedTarget.trim()
    const cleanReason = reason.trim()
    if (!cleanTarget || !cleanReason) return false
    setBlocking(false)
    supersede(unblock)
    void block.run({
      method: 'PUT',
      path: `${endpoint}/${encodeURIComponent(cleanTarget)}`,
      body: { reason: cleanReason, ...extraBody },
      key: newKey(),
    })
    return true
  }

  const confirmUnblock = () => {
    if (confirming) {
      supersede(block)
      void unblock.run({
        method: 'DELETE',
        path: `${endpoint}/${encodeURIComponent(confirming.target)}`,
        ifMatch: confirming.etag,
        key: newKey(),
      })
    }
    setConfirming(null)
  }

  return {
    block,
    unblock,
    blocking,
    setBlocking,
    target,
    setTarget,
    reason,
    setReason,
    confirming,
    setConfirming,
    openBlock,
    submitBlock,
    confirmUnblock,
  }
}
