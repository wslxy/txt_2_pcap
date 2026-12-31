import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { request } from './api'
import { Failure, Modal } from './ui'
import type { Report } from './model'
import './batch-review.css'

export type BatchRecord = Record<string, unknown>
export type Corrections = Record<number, BatchRecord>
export interface Item {
  line: number
  index: number
  seed: number | null
  protocol: string | null
  error: string
  packet_count: number
  file?: string
  reused?: boolean
  status?: 'success' | 'failed' | 'skipped'
  checks?: Record<'passed' | 'warning' | 'failed' | 'skipped', number>
  wire_status?: Report['wire_status'] | null
  semantic_status?: Report['semantic_status'] | null
  issue?: { field: string; packet: number | null; message: string; suggestion: string }
  record?: BatchRecord
}
export interface Preview {
  total: number
  valid: number
  packet_count: number
  items: Item[]
  seed: number
  start_time: number
  fingerprint: string
}
interface Inspection {
  id: string
  status: 'running' | 'cancelling' | 'cancelled' | 'completed' | 'failed'
  completed: number
  total: number
  items: Item[]
  message?: string
  fingerprint?: string
}

export function Coverage({ row }: { row: Pick<Item, 'wire_status' | 'semantic_status'> }) {
  const name = (value?: string | null) =>
    value === 'partial' ? '部分检查' : value === 'failed' ? '失败' : value === 'passed' ? '通过' : '未记录'
  return (
    <span className="batch-coverage">
      <span>结构 {name(row.wire_status)}</span>
      <span className={row.semantic_status === 'partial' ? 'status warning' : ''}>
        语义 {name(row.semantic_status)}
      </span>
    </span>
  )
}

export function RowEditor({
  item,
  value,
  current,
  repair,
  save,
  close,
}: {
  item: Item
  value: BatchRecord
  current?: { scenario?: object | null; unresolved?: object | null }
  repair?: boolean
  save: (data: BatchRecord) => void
  close: () => void
}) {
  const [text, setText] = useState(() => JSON.stringify(value, null, 2))
  const [error, setError] = useState('')
  function submit() {
    let record: unknown
    try {
      record = JSON.parse(text)
    } catch {
      setError('请检查 JSON 的双引号、逗号和括号。')
      return
    }
    if (!record || typeof record !== 'object' || Array.isArray(record) || !Object.keys(record).length) {
      setError('请填写至少一个会话字段，例如 {"ttl":64}。')
      return
    }
    save(record as BatchRecord)
    close()
  }
  return (
    <Modal title={'修正输入行 ' + item.line} close={close}>
      <div className="stack">
        {item.error && (
          <p className="scope-note">
            {item.error} {item.issue?.suggestion}
          </p>
        )}
        <p className="muted">
          {repair
            ? '只填写要修改的字段，其余沿用原配置。清空逐包覆盖请填 {"overrides":[]}。多余的字段可填 null 删除。'
            : '修改本行的 JSON 对象。修订仅覆盖这条记录，原始输入保留。重新编辑原文会清空修订。'}
        </p>
        {repair && (current?.scenario || current?.unresolved) && (
          <details className="disclosure">
            <summary>查看原配置（可能包含敏感信息）</summary>
            <pre className="batch-original">
              {JSON.stringify(current.scenario ?? current.unresolved, null, 2)}
            </pre>
          </details>
        )}
        <label className="field">
          {repair ? '修订字段 JSON' : '记录 JSON'}
          <textarea
            className="mono batch-record"
            rows={8}
            value={text}
            spellCheck={false}
            onChange={(e) => {
              setText(e.target.value)
              setError('')
            }}
          />
        </label>
        <Failure error={error} />
        <div className="row end">
          <button type="button" className="btn" onClick={close}>
            取消
          </button>
          <button type="button" className="btn primary" onClick={submit}>
            {repair ? '保存修订' : '应用并重新检查'}
          </button>
        </div>
      </div>
    </Modal>
  )
}

export function usePreflight() {
  const start = useMutation({
    mutationFn: ({ job, token }: { job: object; token: string }) =>
      request<Inspection>('/batches/preflight?fingerprint=' + token, {
        method: 'POST',
        body: JSON.stringify(job),
      }),
  })
  const id = start.data?.id
  const state = useQuery({
    queryKey: ['batch-preflight', id],
    queryFn: ({ signal }) => request<Inspection>('/batches/preflight/' + id, { signal }),
    enabled: !!id,
    gcTime: 0,
    refetchInterval: (q) => (['running', 'cancelling'].includes(q.state.data?.status || '') ? 400 : false),
    refetchOnWindowFocus: false,
  })
  const cancel = useMutation({
    mutationFn: () => request('/batches/preflight/' + id + '/cancel', { method: 'POST' }),
    onSettled: () => state.refetch(),
  })
  const result = id ? (state.data ?? start.data) : undefined
  const active = result?.status === 'running' || result?.status === 'cancelling'
  return {
    result,
    busy: start.isPending || (active && !state.isError),
    begin: (job: object, token: string) => {
      cancel.reset()
      start.mutate({ job, token })
    },
    cancel:
      active && result?.status !== 'cancelling' && !cancel.isPending ? () => cancel.mutate() : undefined,
    reset: () => {
      start.reset()
      cancel.reset()
    },
    error: start.error || state.error || cancel.error || result?.message,
  }
}
