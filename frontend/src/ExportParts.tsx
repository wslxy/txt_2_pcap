import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { apiUrl, request } from './api'
import { Failure, Loading, Modal, saveDownload } from './ui'

interface Item {
  id: string
  name: string
  bytes: number
  entries: number
}
interface Plan {
  tasks: Item[]
  base_bytes: number
  base_entries: number
  max_zip: number
  max_bytes: number
  max_entries: number
}
function mib(bytes: number) {
  return (bytes / 1048576).toLocaleString('zh-CN', { maximumFractionDigits: 2 }) + ' MiB'
}
export function ExportParts({ projectId }: { projectId: string }) {
  const path = '/projects/' + projectId + '/export'
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<Error>()
  const [done, setDone] = useState<number[]>([])
  const [selection, setSelection] = useState<Set<string>>()
  const plan = useQuery({
    queryKey: ['export-plan', projectId],
    enabled: open,
    refetchOnWindowFocus: false,
    gcTime: 0,
    queryFn: ({ signal }) => request<Plan>(path + '/plan', { signal }),
  })
  const data = plan.data
  const rows = data?.tasks || []
  const selected = rows.filter((t) => !selection || selection.has(t.id))
  const groups: Item[][] = []
  let total = data?.base_bytes || 0,
    count = data?.base_entries || 0
  if (data)
    for (const item of selected) {
      if (
        !groups.length ||
        total + item.bytes > data.max_zip * 0.9 ||
        count + item.entries > data.max_entries
      ) {
        groups.push([])
        total = data.base_bytes
        count = data.base_entries
      }
      groups[groups.length - 1].push(item)
      total += item.bytes
      count += item.entries
    }
  function choose(next: Set<string> | undefined) {
    setSelection(next)
    setDone([])
    setError(undefined)
  }
  async function download(group: Item[], index: number) {
    setBusy(true)
    setError(undefined)
    try {
      const response = await fetch(apiUrl(path), {
        method: 'POST',
        signal: AbortSignal.timeout(120000),
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ task_ids: group.map((r) => r.id) }),
      })
      await saveDownload(response, 'project-' + (index + 1) + '.zip')
      setDone((v) => [...v, index])
    } catch (e) {
      setError(e instanceof Error ? e : new Error('下载中断，请重试。'))
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <button
        type="button"
        className="btn small"
        onClick={() => {
          choose(undefined)
          setOpen(true)
          void plan.refetch()
        }}
      >
        分组导出
      </button>
      {open && (
        <Modal
          title="选择要导出的任务"
          close={() => {
            if (!busy) setOpen(false)
          }}
        >
          <div className="stack">
            <p className="muted">
              仅列出已结束的任务。每组均包含项目配置和自定义模板，可独立导入为新项目。组内保持任务完整，不拆分单个任务。ZIP
              不含草稿和回收站。
            </p>
            <Failure error={plan.error || error} />
            {plan.isFetching && <Loading />}
            {data && !plan.isFetching && (
              <>
                <div className="row">
                  <strong>
                    已选 {selected.length} / {rows.length} 项
                  </strong>
                  <button type="button" className="link" disabled={busy} onClick={() => choose(undefined)}>
                    全选
                  </button>
                  <button type="button" className="link" disabled={busy} onClick={() => choose(new Set())}>
                    取消全选
                  </button>
                </div>
                <div className="archive-choices">
                  {rows.map((t) => (
                    <label key={t.id}>
                      <input
                        type="checkbox"
                        disabled={busy}
                        checked={!selection || selection.has(t.id)}
                        onChange={(e) => {
                          const next = new Set(selected.map((i) => i.id))
                          if (e.target.checked) next.add(t.id)
                          else next.delete(t.id)
                          choose(next)
                        }}
                      />
                      <span>
                        {t.name} · {t.id.slice(0, 6)}
                      </span>
                      <small>{t.bytes.toLocaleString()} B</small>
                    </label>
                  ))}
                </div>
                <small className="muted">
                  预估按展开大小分组。单个 ZIP 最大 {mib(data.max_zip)}，展开最大 {mib(data.max_bytes)}
                  。若单项仍超限，请从任务详情分别下载文件。
                </small>
                {groups.map((group, i) => {
                  const bytes = group.reduce((sum, r) => sum + r.bytes, data.base_bytes)
                  return (
                    <div key={i} className="row">
                      <button
                        type="button"
                        className="btn small"
                        onClick={() => download(group, i)}
                        disabled={busy || bytes > data.max_bytes}
                      >
                        {done.includes(i) ? '再次下载' : '下载'}第 {i + 1} 组
                      </button>
                      <span>
                        {group.length} 项 · 展开约 {mib(bytes)}
                      </span>
                      {bytes > data.max_bytes && <strong>超出上限</strong>}
                    </div>
                  )
                })}
              </>
            )}
          </div>
        </Modal>
      )}
    </>
  )
}
