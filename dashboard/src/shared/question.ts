// useQuestion owns a view's read-only question to the gateway: asking again,
// reset and leaving the view abort the one in flight, so an answer never lands
// on a form or dialog that has moved on.

import { useCallback, useEffect, useRef } from 'react'

export function useQuestion() {
  const current = useRef<AbortController | null>(null)
  useEffect(() => () => current.current?.abort(), [])

  const reset = useCallback(() => {
    current.current?.abort()
    current.current = null
  }, [])

  // ask runs read with a fresh signal and resolves undefined when the question was aborted.
  async function ask<R>(read: (signal: AbortSignal) => Promise<R>): Promise<R | undefined> {
    reset()
    const controller = new AbortController()
    current.current = controller
    const answer = await read(controller.signal)
    if (controller.signal.aborted) return undefined
    current.current = null
    return answer
  }

  return { ask, reset }
}
