import { useEffect, useState } from 'react'
import type { Scenario, Template } from './model'

export interface EditorState {
  spec: Scenario
  name: string
  expert: boolean
  origin?: Template
  editTemplate?: boolean
}

// Never use browser storage for request bodies, credentials or packet bytes.
// Pending edits are kept in this tab until reload or explicit removal.
const drafts = new Map<string, EditorState>()
// Keep both edits if a user starts another session before resolving the recovery prompt.
const fallback = new Map<string, EditorState>()
export function discardTemporary(projectId: string) {
  drafts.delete(projectId)
  fallback.delete(projectId)
}
const maxProjects = 5
const maxChanges = 16

function append(list: EditorState[], item: EditorState) {
  return [...list.slice(1 - maxChanges), item]
}

export function useBuilderHistory(projectId: string, initial: () => EditorState) {
  const [history, setHistory] = useState(() => ({
    current: initial(),
    before: [] as EditorState[],
    after: [] as EditorState[],
    previous: drafts.get(projectId),
    alternate: fallback.get(projectId),
    dirty: false,
    group: '',
    time: 0,
  }))
  const { current, dirty, previous, before, after } = history
  useEffect(() => {
    if (!dirty) return
    if (previous) {
      fallback.set(projectId, { name: current.name, spec: current.spec, expert: current.expert })
      if (fallback.size > maxProjects) fallback.delete(fallback.keys().next().value!)
      return
    }
    drafts.delete(projectId)
    // A restored draft is a copy. Never point it at a stale template for updates.
    drafts.set(projectId, { name: current.name, spec: current.spec, expert: current.expert })
    if (drafts.size > maxProjects) discardTemporary(drafts.keys().next().value!)
  }, [current, dirty, previous, projectId])

  function change(patch: Partial<EditorState>, fields?: Partial<Scenario>, group = '') {
    const time = performance.now()
    setHistory((state) => {
      // Adjacent keystrokes in one field make one undo step. The snapshots share
      // unmodified fields instead of serializing entire request/response bodies.
      const merge = group && group === state.group && time - state.time < 700
      const next = { ...state.current, ...patch }
      if (fields) next.spec = { ...next.spec, ...fields }
      return {
        current: next,
        before: merge ? state.before : append(state.before, state.current),
        after: [],
        previous: state.previous,
        alternate: state.alternate,
        dirty: true,
        group,
        time,
      }
    })
  }

  function travel(direction: 'undo' | 'redo') {
    setHistory((state) => {
      const undo = direction === 'undo'
      const next = (undo ? state.before : state.after).at(-1)
      if (!next) return state
      return {
        ...state,
        current: next,
        before: undo ? state.before.slice(0, -1) : append(state.before, state.current),
        after: undo ? append(state.after, state.current) : state.after.slice(0, -1),
        group: '',
        dirty: true,
      }
    })
  }

  function clear() {
    discardTemporary(projectId)
    setHistory((state) => ({ ...state, dirty: false, previous: undefined, alternate: undefined, group: '' }))
  }

  return {
    current,
    previous,
    alternate: history.alternate,
    dirty,
    change,
    travel,
    clear,
    overwrite: () => {
      fallback.delete(projectId)
      setHistory((state) => ({ ...state, previous: undefined, alternate: undefined, dirty: true }))
    },
    canUndo: !!before.length,
    canRedo: !!after.length,
  }
}
