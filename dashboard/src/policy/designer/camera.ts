import { useEffect, useEffectEvent, useRef, useState, type RefObject } from 'react'
import { getViewportForBounds, type FitViewOptions, type ReactFlowInstance, type Viewport } from '@xyflow/react'

// The canvas view: its height in the window, fitting the whole diagram, or one card at a readable size.

// The top keeps room for the canvas toolbar, so no card sits under it; the
// sides keep 4% each, narrow enough for readable cards beside the open sidebar.
const toolbar = 64
const side = 0.04
const padding: NonNullable<FitViewOptions['padding']> = { top: `${toolbar}px`, x: `${side * 100}%`, bottom: '6%' }
// A card brought into focus is never shown smaller than this, so its text
// stays readable.
const readable = 0.85
// The view always changes at once: a travelling camera caused motion sickness.
// fitTo shows the whole diagram in the window, clear of the toolbar and of
// the side form when it is open, at most at full size. A diagram shorter
// than the window starts just under the toolbar, not centred far below it.
export function fitTo(flow: ReactFlowInstance, canvas: HTMLDivElement | null) {
  if (!canvas) return
  const panel = canvas.closest('.designer-workspace')?.querySelector('.designer-side-panel')
  const covered = panel && panel.getBoundingClientRect().top < canvas.getBoundingClientRect().bottom - 1
  const room: NonNullable<FitViewOptions['padding']> = covered ? { top: `${toolbar}px`, bottom: '24px', left: '24px', right: `${panel.getBoundingClientRect().width + 36}px` } : padding
  const bounds = flow.getNodesBounds(flow.getNodes())
  // Zoom 0.1 to 1: small enough to fit a large policy, never larger than full size.
  const view = getViewportForBounds(bounds, canvas.clientWidth, canvas.clientHeight, 0.1, 1, room)
  void flow.setViewport({ ...view, y: toolbar - bounds.y * view.zoom })
}
// focusOn brings one card or row (in the diagram's own coordinates) into
// the uncovered part of the canvas at a readable size: centred when it
// fits, its top just under the toolbar when it is taller than the window.
export function focusOn(flow: ReactFlowInstance, canvas: HTMLDivElement | null, box: { x: number; y: number; width: number; height: number }) {
  if (!canvas) return
  const panel = canvas.closest('.designer-workspace')?.querySelector('.designer-side-panel')
  const canvasBox = canvas.getBoundingClientRect()
  const covered = panel && panel.getBoundingClientRect().top < canvasBox.bottom - 1
  const left = 24
  const right = covered ? panel.getBoundingClientRect().width + 36 : 24
  const top = toolbar
  const bottom = 24
  const width = canvasBox.width - left - right
  const height = canvasBox.height - top - bottom
  const zoom = Math.max(readable, Math.min(1, width / box.width, height / box.height))
  const x = left + (width - box.width * zoom) / 2 - box.x * zoom
  const y = box.height * zoom <= height ? top + (height - box.height * zoom) / 2 - box.y * zoom : top - box.y * zoom
  void flow.setViewport({ x, y, zoom })
}

// The canvas takes the window's height left between the toolbar above it
// and what follows it, so the whole diagram shows without scrolling the
// page. Full screen and narrow screens keep their own fixed heights.
export function useCanvasHeight(area: RefObject<HTMLDivElement | null>, expanded: boolean): number | undefined {
  const [height, setHeight] = useState<number>()
  useEffect(() => {
    if (expanded) return
    const page = document.getElementById('content')
    const measure = () => {
      const canvas = area.current
      if (!canvas || !page || window.innerWidth < 768) {
        setHeight(undefined)
        return
      }
      const box = canvas.getBoundingClientRect()
      // The lowest element in the page's flow: closed dialogs and the fixed
      // notification bar take no room in it.
      const inFlow = [...page.children].filter(
        (child) => child.tagName !== 'DIALOG' && child.getClientRects().length && !['fixed', 'absolute'].includes(getComputedStyle(child).position),
      )
      const end = Math.max(box.bottom, ...inFlow.map((child) => child.getBoundingClientRect().bottom))
      const below = end - box.bottom + parseFloat(getComputedStyle(page).paddingBottom)
      // The stylesheet's floor wins on a short window; the page then scrolls.
      setHeight(Math.max(0, Math.floor(window.innerHeight - (box.top + window.scrollY) - below)))
    }
    measure()
    const observer = new ResizeObserver(measure)
    if (page) observer.observe(page)
    window.addEventListener('resize', measure)
    return () => {
      observer.disconnect()
      window.removeEventListener('resize', measure)
    }
  }, [expanded, area])
  return expanded ? undefined : height
}

// usePanelFocus brings the selected row into view beside the open side panel
// once the panel's opening animations end, so it is measured against the
// panel's final place, and puts the view back when the panel closes. It
// returns cancel, which drops a move still waiting, and again, which repeats
// after a new fit the move of a row selected since the last cancel.
export function usePanelFocus(flow: ReactFlowInstance, area: RefObject<HTMLDivElement | null>, open: boolean, key: string | null): { cancel: () => void; again: () => void } {
  const before = useRef<Viewport | null>(null)
  const pending = useRef<object>(undefined)
  const wanted = useRef(false)
  const [round, setRound] = useState(0)
  const restore = useEffectEvent(() => {
    if (before.current) void flow.setViewport(before.current)
    before.current = null
  })
  const focus = useEffectEvent((key: string) => {
    const canvas = area.current
    const row = canvas?.querySelector(`[data-box="${CSS.escape(key)}"]`) ?? canvas?.querySelector(`[data-box^="${CSS.escape(key.split(':')[0])}:"]`)
    const panel = canvas?.closest('.designer-workspace')?.querySelector('.designer-side-panel')
    if (!canvas || !row || !panel) return
    if (key.startsWith('operation:') && row.getAttribute('data-box') === key) {
      before.current ??= flow.getViewport()
      const box = row.getBoundingClientRect()
      const start = flow.screenToFlowPosition({ x: box.left, y: box.top })
      const end = flow.screenToFlowPosition({ x: box.right, y: box.bottom })
      focusOn(flow, area.current, { x: start.x, y: start.y, width: end.x - start.x, height: end.y - start.y })
      return
    }
    const rowBox = row.getBoundingClientRect()
    const panelBox = panel.getBoundingClientRect()
    const canvasBox = canvas.getBoundingClientRect()
    if (panelBox.top >= canvasBox.bottom - 1) return
    const room = 24
    const shift = panelBox.left - room - rowBox.right
    if (shift >= 0) return
    const viewport = flow.getViewport()
    before.current ??= viewport
    const limit = canvasBox.left + room - rowBox.left
    void flow.setViewport({ ...viewport, x: viewport.x + Math.max(shift, Math.min(0, limit)) })
  })
  useEffect(() => {
    wanted.current = open && key !== null
    if (!open) {
      restore()
      return
    }
    if (!key) return
    const token = {}
    pending.current = token
    const frame = requestAnimationFrame(() => {
      const panel = area.current?.closest('.designer-workspace')?.querySelector('.designer-side-panel')
      void Promise.allSettled((panel?.getAnimations() ?? []).map((animation) => animation.finished)).then(() => {
        if (pending.current !== token) return
        pending.current = undefined
        focus(key)
      })
    })
    return () => {
      cancelAnimationFrame(frame)
      if (pending.current === token) pending.current = undefined
    }
  }, [open, key, area, round])
  function cancel() {
    pending.current = undefined
    wanted.current = false
  }
  function again() {
    if (!wanted.current) return
    // Closing the panel then returns to the new fit, not to the view before it.
    before.current = null
    setRound((count) => count + 1)
  }
  return { cancel, again }
}
