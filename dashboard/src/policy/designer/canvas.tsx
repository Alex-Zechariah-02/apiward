import { useEffect, useEffectEvent, useMemo, useRef, useState } from 'react'
import {
  ReactFlow,
  ReactFlowProvider,
  Panel,
  useNodesInitialized,
  useNodesState,
  useReactFlow,
  type NodeChangeset,
  type Viewport,
} from '@xyflow/react'
import { CornersIn, CornersOut } from '@phosphor-icons/react'
import '@xyflow/react/dist/base.css'
import { deleteReason, splitKey, type BoxKind } from './model'
import { type CardNode, edgeTypes, nodeTypes } from './card'
import { buildGraph, type CanvasProps } from './graph'
import { useZone } from '../../shared/zone'
import { fitTo, focusOn, useCanvasHeight } from './camera'

// The Designer's canvas: the draft's boxes and links, moved and fitted to the window.

// Card widths and the space between columns are sized so the first fit
// beside the open sidebar stays readable at 1280 px; 24 px still leaves
// room for a connection's bend and arrowhead.
const kinds: BoxKind[] = ['role', 'operation', 'api', 'upstream']
const widths: Record<BoxKind, number> = { role: 200, operation: 360, api: 180, upstream: 200 }
const columnGap = 24
const columnX = Object.fromEntries(
  kinds.map((kind, index) => [kind, kinds.slice(0, index).reduce((x, before) => x + widths[before] + columnGap, 0)]),
) as Record<BoxKind, number>
const gap = 20

function CanvasGraph(props: CanvasProps) {
  const flow = useReactFlow()
  // message is why the latest Delete was refused; it goes away at the next
  // key on the canvas, selection or edit.
  const [refusal, setRefusal] = useState({ text: '', selection: props.selection, policy: props.policy })
  const message = refusal.selection === props.selection && refusal.policy === props.policy ? refusal.text : ''
  const setMessage = (text: string) => setRefusal({ text, selection: props.selection, policy: props.policy })
  const measured = useNodesInitialized()
  const placed = useRef(false)
  // refit is set by Expand All and Collapse All: once the cards have their
  // new sizes, every card is fitted again. Opening or closing one group
  // leaves the view where it is.
  const refit = useRef(false)
  const settle = useRef<ReturnType<typeof setTimeout>>(undefined)
  useEffect(() => () => clearTimeout(settle.current), [])
  // Which groups are open. Roles start open; endpoint lists start closed and
  // open on demand, or by themselves for the selected or traced endpoint.
  const [open, setOpen] = useState<Set<string>>(() => new Set(['roles']))
  const focusedOperation = props.selection?.startsWith('operation:') ? splitKey(props.selection)[1] : props.trace?.operation
  const focusedApi = props.policy.operations.find((operation) => operation.id === focusedOperation)?.api
  // The group follows the API list too: an endpoint whose API is added moves into that API's group.
  const focusedGroup = focusedApi === undefined ? undefined : props.policy.apis.some((api) => api.id === focusedApi) ? `api:${focusedApi}` : 'api:'
  const [focused, setFocused] = useState<{ group?: string; operation?: string }>({})
  if (focused.group !== focusedGroup || focused.operation !== focusedOperation) {
    setFocused({ group: focusedGroup, operation: focusedOperation })
    if (focusedGroup !== undefined && !open.has(focusedGroup)) setOpen(new Set(open).add(focusedGroup))
  }

  const { policy, selection, issues, overlays, provisional, refused, trace } = props
  const zone = useZone()
  const graph = useMemo(
    () => buildGraph({ policy, selection, issues, overlays, provisional, refused, trace }, zone),
    [policy, selection, issues, overlays, provisional, refused, trace, zone],
  )

  // Cards stand in four columns from one top line, so a group that opens or
  // closes moves only the cards below it in its own column.
  function laidOut(heights: Record<string, number>): CardNode[] {
    // 56 px, about a closed card, places a card until React Flow has measured it.
    const height = (id: string) => heights[id] ?? 56
    const columns = kinds.map((kind) => graph.cards.filter((card) => card.kind === kind))
    return columns.flatMap((list, index) => {
      let y = 0
      return list.map((card) => {
        const node: CardNode = {
          id: card.id,
          type: 'card',
          position: { x: columnX[kinds[index]], y },
          style: { width: widths[kinds[index]] },
          className: `designer-node-${kinds[index]}`,
          draggable: false,
          selectable: false,
          focusable: false,
          ariaRole: 'group',
          data: {
            ...card.data,
            open: !card.data.collapsible || open.has(card.id),
            actions: props.editable ? props.actions(card.kind, card.api) : [],
            selection: props.selection,
            onSelect: props.onSelect,
            onToggle: () => {
              setOpen((previous) => {
                const next = new Set(previous)
                if (next.has(card.id)) next.delete(card.id)
                else next.add(card.id)
                return next
              })
            },
          },
        }
        y += height(card.id) + gap
        return node
      })
    })
  }
  const heightsOf = (list: CardNode[]) =>
    Object.fromEntries(list.flatMap((node) => (node.measured?.height ? [[node.id, node.measured.height]] : [])))
  const keepMeasured = (laid: CardNode[], from: CardNode[]) =>
    laid.map((node) => ({ ...node, measured: from.find((old) => old.id === node.id)?.measured }))
  const [nodes, setNodes] = useNodesState<CardNode>(laidOut({}))
  const relayout = useEffectEvent(() => setNodes((previous) => keepMeasured(laidOut(heightsOf(previous)), previous)))
  useEffect(() => relayout(), [graph, open, props.editable])
  function onNodesChange(changes: NodeChangeset<CardNode>) {
    setNodes((previous) => {
      const updated = changes.applyTo(previous)
      if (changes.getByType('dimensions').length === 0) return updated
      // The view moves once the cards stop changing size, so it lands where
      // they end, not on a frame of their opening.
      if (refit.current) {
        clearTimeout(settle.current)
        settle.current = setTimeout(() => {
          if (!refit.current) return
          refit.current = false
          fitTo(flow, area.current)
        }, 80)
      }
      return keepMeasured(laidOut(heightsOf(updated)), updated)
    })
  }
  const area = useRef<HTMLDivElement>(null)
  const before = useRef<Viewport | null>(null)
  // pendingFocus is the timer that will bring the selection into view.
  const pendingFocus = useRef<ReturnType<typeof setTimeout>>(undefined)
  const height = useCanvasHeight(area, props.expanded)
  const fitView = useEffectEvent(() => fitTo(flow, area.current))
  const restoreViewport = useEffectEvent(() => {
    if (before.current) void flow.setViewport(before.current)
    before.current = null
  })
  const focusSelected = useEffectEvent((key: string) => {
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
    if (!measured || placed.current) return
    placed.current = true
    fitView()
  }, [measured])
  useEffect(() => {
    if (placed.current) fitView()
  }, [props.expanded])
  useEffect(() => {
    if (placed.current) fitView()
  }, [height])
  const traceOperation = props.trace?.operation
  useEffect(() => {
    if (!props.panelOpen) {
      restoreViewport()
      return
    }
    const key = props.selection ?? (traceOperation ? `operation:${traceOperation}` : null)
    if (!key) return
    const timer = setTimeout(() => {
      pendingFocus.current = undefined
      focusSelected(key)
    }, 120)
    pendingFocus.current = timer
    return () => clearTimeout(timer)
  }, [props.panelOpen, props.selection, traceOperation])

  // cancelMoves drops a selection still waiting to be brought into view and a
  // group still settling, so the fit the person asked for wins over both.
  function cancelMoves() {
    clearTimeout(pendingFocus.current)
    pendingFocus.current = undefined
    clearTimeout(settle.current)
    refit.current = false
  }

  function setAll(state: 'open' | 'closed') {
    cancelMoves()
    refit.current = true
    setOpen(state === 'open' ? new Set(graph.cards.filter((card) => card.data.collapsible).map((card) => card.id)) : new Set())
  }

  return (
    <>
      <div
        ref={area}
        className="designer-canvas"
        style={height ? { height } : undefined}
        role="region"
        aria-label="Policy canvas"
        tabIndex={0}
        onKeyDown={(event) => {
          if (event.target === event.currentTarget && ['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(event.key)) {
            event.preventDefault()
            const viewport = flow.getViewport()
            const x = event.key === 'ArrowLeft' ? 32 : event.key === 'ArrowRight' ? -32 : 0
            const y = event.key === 'ArrowUp' ? 32 : event.key === 'ArrowDown' ? -32 : 0
            void flow.setViewport({ ...viewport, x: viewport.x + x, y: viewport.y + y })
            return
          }
          if (event.key === 'Escape' && props.expanded) {
            props.onExpand()
            return
          }
          setMessage('')
          if (event.key !== 'Delete' || !props.editable || !props.selection) return
          if ((event.target as HTMLElement).closest('input,textarea,select')) return
          event.preventDefault()
          const reason = deleteReason(props.policy, props.selection)
          if (reason) setMessage(reason)
          else props.onDelete(props.selection)
        }}
      >
        <ReactFlow<CardNode>
          nodes={nodes}
          edges={graph.edges}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          forceColorMode="light"
          // The library's MIT licence allows its attribution to be hidden.
          proOptions={{ hideAttribution: true }}
          // Low enough that every group open still fits a short canvas.
          minZoom={0.1}
          // The wheel moves around the canvas like a page; pinch or Ctrl and
          // the wheel zoom.
          panOnScroll
          nodesDraggable={false}
          nodesConnectable={false}
          elementsSelectable={false}
          deleteKeyCode={null}
          onNodesChange={onNodesChange}
        >
          <Panel position="top-right" className="designer-viewport-controls">
            {props.tools ? <div className="designer-canvas-tools">{props.tools}</div> : null}
            <button className="btn btn-small" type="button" onClick={() => setAll('open')}>
              Expand All
            </button>
            <button className="btn btn-small" type="button" onClick={() => setAll('closed')}>
              Collapse All
            </button>
            <button
              className="btn btn-small"
              type="button"
              onClick={() => {
                cancelMoves()
                fitTo(flow, area.current)
              }}
            >
              Fit
            </button>
            <button className="btn btn-small" type="button" aria-pressed={props.expanded} onClick={props.onExpand}>
              {props.expanded ? <CornersIn size={16} aria-hidden="true" /> : <CornersOut size={16} aria-hidden="true" />}
              {props.expanded ? 'Exit Full Screen' : 'Full Screen'}
            </button>
          </Panel>
        </ReactFlow>
      </div>
      {message ? (
        <p role="status" className="hint">
          {message}
        </p>
      ) : null}
    </>
  )
}

export function DesignerCanvas(props: CanvasProps) {
  return (
    <ReactFlowProvider>
      <CanvasGraph {...props} />
    </ReactFlowProvider>
  )
}
