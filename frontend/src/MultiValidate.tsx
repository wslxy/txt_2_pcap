import { useLanguage } from './language'
import { useLayoutEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { useQueryClient } from '@tanstack/react-query'
import { ArrowLeftRight, Download, ExternalLink, Pause, RotateCw, ShieldCheck } from 'lucide-react'
import { ApiError, request } from './api'
import { statusNames, type Task } from './model'
import { Status, TsharkOption } from './ui'
import { pendingJob } from './useCaptureJob'
import { inspectFile, InspectionResult, type Inspection, type InspectionMode } from './Inspection'
import './multi-validate.css'

const MiB = 1024 * 1024
export const fileLimit = 20

export function selectionError(files: FileList | File[]) {
  if (files.length > fileLimit) return '一次最多选择 ' + fileLimit + ' 份文件，请分批验证。'
  if (files.length === 1 && files[0].size > 16 * MiB) return '文件大小超出 16 MiB 上限，请分割后再验证。'
  if (Array.from(files).reduce((n, file) => n + file.size, 0) > 64 * MiB)
    return '所选文件合计超出 64 MiB 上限，请分批验证。'
  return ''
}

type Phase = 'waiting' | 'running' | 'success' | 'failed' | 'skipped' | 'interrupted' | 'uncertain'
interface Entry {
  phase: Phase
  taskId?: string
  note?: string
  packets?: number
  check?: Task['validation_status']
  wire?: Task['wire_status']
  semantic?: Task['semantic_status']
  summary?: Inspection
}

function initial(file: File): Entry {
  if (file.size > 16 * MiB) return { phase: 'skipped', note: '超过 16 MiB，请先分割' }
  if (!/\.(pcap|cap|pcapng)$/i.test(file.name))
    return { phase: 'skipped', note: '仅接收 PCAP、CAP 或 PCAPNG' }
  return { phase: 'waiting' }
}

// Only export enumerated results and counts. No file names, task IDs, paths, errors or packet data.
function saveSummary(items: Entry[]) {
  const rows = items.map((item, i) => ({
    index: i + 1,
    status: item.phase,
    packets: Number.isSafeInteger(item.packets) ? item.packets : null,
    validation: ['passed', 'failed', 'skipped', 'warning'].includes(item.check ?? '') ? item.check : null,
    wire: ['passed', 'failed'].includes(item.wire ?? '') ? item.wire : null,
    semantic: ['passed', 'failed', 'partial'].includes(item.semantic ?? '') ? item.semantic : null,
  }))
  const summary = {
    total: rows.length,
    completed: rows.filter((r) => r.status === 'success').length,
    failed: rows.filter((r) => r.status === 'failed').length,
    packets: rows.reduce((n, r) => n + (r.packets ?? 0), 0),
    rows,
  }
  const link = document.createElement('a')
  link.href = URL.createObjectURL(new Blob([JSON.stringify(summary, null, 2)], { type: 'application/json' }))
  link.download = 'validation-summary.json'
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}

async function submit(url: string, file: File, signal: AbortSignal, retryId?: string) {
  if (retryId) return request<Task>('/jobs/' + retryId + '/retry', { method: 'POST', signal })
  const body = new FormData()
  body.append('file', file)
  return request<Task>(url, { method: 'POST', body, signal })
}

async function poll(taskId: string, signal: AbortSignal): Promise<Entry> {
  const deadline = Date.now() + 120000
  while (true) {
    signal.throwIfAborted()
    const task = await request<Task>('/jobs/' + taskId + '?compact=true&summary=true', { signal })
    if (!pendingJob(task.status)) {
      return {
        phase: task.status === 'success' ? 'success' : 'failed',
        taskId,
        note: task.error_message || undefined,
        packets: task.packet_count,
        check: task.validation_status,
        wire: task.wire_status,
        semantic: task.semantic_status,
      }
    }
    if (Date.now() > deadline) throw new Error('查询超时')
    await new Promise((resolve) => setTimeout(resolve, 400))
  }
}

interface Props {
  mode?: InspectionMode
  openTools?: () => void
  clear?: () => void
  files: File[]
  projectId: string
  tshark: boolean
  setTshark: (value: boolean) => void
  busy: boolean
  setBusy: (value: boolean) => void
}

export default function MultiValidate({
  files,
  projectId,
  tshark,
  setTshark,
  busy,
  setBusy,
  mode = 'normal',
  openTools,
  clear,
}: Props) {
  const en = useLanguage() === 'en'
  const client = useQueryClient()
  const [items, setItems] = useState(() => files.map(initial))
  const [stopping, setStopping] = useState(false)
  const [picked, setPicked] = useState<number[] | null>(null)
  const [inspected, setInspected] = useState<{ index: number; result: Inspection }>()
  const [inspecting, setInspecting] = useState<number>()
  const [inspectionError, setInspectionError] = useState('')
  const temporary = mode !== 'normal'
  const active = useRef<{ controller: AbortController; stop: boolean } | null>(null)
  useLayoutEffect(() => () => active.current?.controller.abort(), [])

  const done = items.flatMap((item, i) => (item.phase === 'success' ? [i] : []))
  const selected = picked ?? (done.length === 2 ? done : [])
  const waiting = items.filter((item) => item.phase === 'waiting' || item.phase === 'interrupted').length
  const failed = items.filter((item) => item.phase === 'failed').length
  const skipped = items.filter((item) => item.phase === 'skipped').length
  const uncertain = items.filter((item) => item.phase === 'uncertain').length
  const started = items.some((item) => !['waiting', 'skipped'].includes(item.phase))
  const interrupted = items.some((item) => item.phase === 'interrupted')
  const finished = done.length + failed + skipped + uncertain

  function update(index: number, next: Entry) {
    setItems((previous) => previous.map((item, i) => (i === index ? next : item)))
  }

  async function showResult(index: number) {
    const entry = items[index]
    if (!temporary || !entry.summary || active.current) return
    setInspectionError('')
    if (mode === 'summary') {
      setInspected({ index, result: entry.summary })
      return
    }
    // Keep only one raw report in memory. The queue itself holds redacted summaries.
    const control = { controller: new AbortController(), stop: false }
    active.current = control
    setInspected(undefined)
    setInspecting(index)
    setBusy(true)
    try {
      const result = await inspectFile(files[index], tshark, false, control.controller.signal)
      if (!control.controller.signal.aborted) setInspected({ index, result })
    } catch (reason) {
      if (!control.controller.signal.aborted)
        setInspectionError(reason instanceof Error ? reason.message : '临时验证失败')
    } finally {
      if (!control.controller.signal.aborted) {
        active.current = null
        setBusy(false)
        setInspecting(undefined)
      }
    }
  }

  async function run(retry: boolean) {
    if (active.current) return
    const control = { controller: new AbortController(), stop: false }
    const { signal } = control.controller
    active.current = control
    setBusy(true)
    setStopping(false)
    setInspected(undefined)
    setInspectionError('')
    const url = '/jobs/validate?project_id=' + encodeURIComponent(projectId) + '&tshark=' + tshark
    try {
      for (const [index, item] of items.entries()) {
        if (control.stop || signal.aborted) break
        if (retry ? item.phase !== 'failed' : !['waiting', 'interrupted'].includes(item.phase)) continue
        let taskId = item.phase === 'interrupted' ? item.taskId : undefined
        update(index, { phase: 'running', taskId })
        try {
          if (temporary) {
            const result = await inspectFile(files[index], tshark, true, signal)
            if (signal.aborted) return
            update(index, {
              phase: result.status,
              packets: result.packet_count,
              check: result.validation_status,
              wire: result.wire_status,
              semantic: result.semantic_status,
              summary: result,
            })
            continue
          }
          if (!taskId) {
            const task = await submit(url, files[index], signal, item.taskId)
            if (signal.aborted) return
            taskId = task.id
            update(index, { phase: 'running', taskId })
          }
          const result = await poll(taskId, signal)
          if (!signal.aborted) update(index, result)
        } catch (error) {
          if (signal.aborted) return
          const message = error instanceof Error ? error.message : '本地服务请求失败'
          if (temporary) {
            update(index, { phase: 'failed', note: message })
            if (
              error instanceof ApiError &&
              ['INSPECTION_BUSY', 'INSPECTION_FAILED', 'INVALID_RESPONSE'].includes(error.code)
            )
              break
            continue
          }
          if (taskId && error instanceof ApiError && error.code === 'NOT_FOUND') {
            update(index, { phase: 'failed', note: '任务已不存在，重试时会重新提交。' })
            continue
          }
          // A polling outage should only retry the existing job lookup.
          if (taskId) {
            update(index, {
              phase: 'interrupted',
              taskId,
              note: message.replace(/。$/, '') + '。继续时只查询原任务。',
            })
            break
          }
          const code = error instanceof ApiError ? error.code : 'INVALID_RESPONSE'
          if (['TIMEOUT', 'OFFLINE', 'INVALID_RESPONSE'].includes(code)) {
            update(index, { phase: 'uncertain', note: '提交结果未知，请在任务历史核对后再单独验证。' })
            break
          }
          update(index, { phase: 'failed', taskId: item.taskId, note: message })
          if (['LOW_DISK_SPACE', 'QUEUE_FULL', 'IO_ERROR'].includes(code)) break
        }
      }
    } finally {
      if (!signal.aborted) {
        active.current = null
        setBusy(false)
        setStopping(false)
        if (!temporary) void client.invalidateQueries({ queryKey: ['tasks', projectId] })
      }
    }
  }

  return (
    <div className="stack multi-validate">
      <div className="row validation-bar">
        <h2>{en ? 'Validation queue' : '验证队列'}</h2>
        <div className="row">
          {started ? (
            <span className="muted">
              {tshark
                ? en
                  ? 'TShark requested'
                  : '已请求 tshark 增强验证'
                : en
                  ? 'Local validation'
                  : '本地验证'}
            </span>
          ) : (
            <TsharkOption checked={tshark} change={setTshark} />
          )}
          {inspecting !== undefined ? (
            <span>正在读取第 {inspecting + 1} 份详情…</span>
          ) : busy ? (
            <button
              className="btn danger"
              disabled={stopping}
              onClick={() => {
                if (active.current) active.current.stop = true
                setStopping(true)
              }}
            >
              <Pause />
              {stopping
                ? en
                  ? 'Stopping after this file'
                  : '当前文件完成后停止'
                : en
                  ? 'Stop queue'
                  : '停止队列'}
            </button>
          ) : (
            <>
              {failed > 0 && !interrupted && (
                <button className="btn" onClick={() => run(true)}>
                  <RotateCw />
                  {en ? 'Retry failed (' + failed + ')' : <>仅重试失败项（{failed}）</>}
                </button>
              )}
              {waiting > 0 && (
                <button className="btn primary" onClick={() => run(false)}>
                  <ShieldCheck />
                  {en ? (
                    (started ? 'Continue' : 'Start validation') + ' (' + waiting + ')'
                  ) : (
                    <>
                      {started ? '继续验证' : '开始验证'}（{waiting} 份）
                    </>
                  )}
                </button>
              )}
            </>
          )}
        </div>
      </div>
      <div className="multi-progress">
        <p className="row tabular" role="status">
          <strong>
            {en ? 'Processed' : '已处理'} {finished} / {files.length}
          </strong>
          <span>
            {en ? 'Completed' : '已完成'} {done.length}
          </span>
          <span className={failed ? 'multi-danger' : ''}>
            {en ? 'Failed' : '失败'} {failed}
          </span>
          {skipped > 0 && (
            <span>
              {en ? 'Skipped' : '跳过'} {skipped}
            </span>
          )}
          {uncertain > 0 && (
            <span>
              {en ? 'Review' : '待核对'} {uncertain}
            </span>
          )}
        </p>
        <progress aria-label={en ? 'File progress' : '文件处理进度'} value={finished} max={files.length} />
      </div>
      <p className="muted">
        {en
          ? skipped === files.length
            ? 'No supported captures. Select other files.'
            : temporary
              ? 'Only statistics stay in this queue. Leaving clears the results.'
              : 'Files are checked in sequence. Stopping finishes the current file. Leaving prevents further submissions.'
          : skipped === files.length
            ? '没有可验证的抓包，请重新选择。'
            : temporary
              ? mode === 'summary'
                ? '仅保留本页统计，不创建任务。离开页面前可下载汇总。'
                : '队列只保留统计。查看详情会重新临时验证选中文件，页面一次只保留一份明细。'
              : started && !busy && !waiting
                ? '详情和对比将在新标签页打开。统计清单只含序号、状态与数量，分享前请复核。'
                : '按顺序验证，单份失败会继续。停止队列将等待当前文件完成。离开本页或切换项目后不再提交，已提交的任务保留在历史中。'}
      </p>
      <ol className="multi-files">
        {items.map((item, i) => {
          const checked = selected.includes(i)
          return (
            <li key={i}>
              <div className="multi-name">
                <strong>
                  {i + 1}. {files[i].name}
                </strong>
                <span className="muted">
                  {files[i].size.toLocaleString()} {en ? 'bytes' : '字节'}
                  {item.packets != null && ' · ' + item.packets + (en ? ' packets' : ' 包')}
                </span>
              </div>
              <div className="multi-result">
                <div className="row">
                  {item.phase === 'interrupted' ? (
                    '查询中断'
                  ) : item.phase === 'uncertain' ? (
                    '待核对'
                  ) : (
                    <Status value={item.phase === 'waiting' ? 'queued' : item.phase} />
                  )}
                  {item.wire && (
                    <span>{en ? 'Structure ' + item.wire : '结构' + statusNames[item.wire]}</span>
                  )}
                  {item.semantic && (
                    <span>
                      {en
                        ? 'Semantics ' + item.semantic
                        : '语义' + (item.semantic === 'partial' ? '部分检查' : statusNames[item.semantic])}
                    </span>
                  )}
                  {item.check === 'warning' && <Status value="warning" />}
                </div>
                {item.note && <span className="muted">{item.note}</span>}
              </div>
              <div className="row multi-actions">
                {temporary && item.summary && (
                  <button type="button" className="link" disabled={busy} onClick={() => showResult(i)}>
                    {en ? (
                      (mode === 'summary' ? 'Summary ' : 'Details ') + (i + 1)
                    ) : (
                      <>
                        第 {i + 1} 份{mode === 'summary' ? '统计' : '详情'}
                      </>
                    )}
                  </button>
                )}
                {!temporary && item.phase === 'success' && (
                  <label className="check-row">
                    <input
                      type="checkbox"
                      aria-label={en ? 'Compare ' + (i + 1) : '对比第 ' + (i + 1) + ' 份'}
                      checked={checked}
                      disabled={busy || (!checked && selected.length === 2)}
                      onChange={() => setPicked(checked ? selected.filter((n) => n !== i) : [...selected, i])}
                    />
                    {en
                      ? checked
                        ? 'Compare ' + 'AB'[selected.indexOf(i)]
                        : 'Compare'
                      : checked
                        ? '对比 ' + 'AB'[selected.indexOf(i)]
                        : '对比'}
                  </label>
                )}
                {item.taskId && (
                  <Link
                    className="link"
                    target="_blank"
                    rel="noopener noreferrer"
                    to={'/tasks/' + item.taskId}
                    aria-label={en ? 'Task details ' + (i + 1) : '第 ' + (i + 1) + ' 份任务详情'}
                  >
                    {en ? 'Details' : '详情'}
                    <ExternalLink />
                  </Link>
                )}
              </div>
            </li>
          )
        })}
      </ol>
      {openTools &&
        !busy &&
        items.some(
          (item, i) => files[i].size > 16 * MiB || (item.phase === 'failed' && (item.packets || 0) >= 5000),
        ) && (
          <button type="button" className="btn" onClick={openTools}>
            {en ? 'Split large captures' : '在浏览器分割超限文件'}
          </button>
        )}
      {started && !busy && (
        <div className="row validation-bar">
          <button className="btn" onClick={() => saveSummary(items)}>
            <Download />
            {en ? 'Export summary JSON' : '导出统计清单 JSON'}
          </button>
          {temporary ? (
            <button type="button" className="btn small" onClick={clear}>
              {en ? 'Clear queue' : '清除本次队列'}
            </button>
          ) : selected.length === 2 ? (
            <Link
              className="btn primary"
              target="_blank"
              rel="noopener noreferrer"
              to={'/analysis?task=' + items[selected[0]].taskId + '&right=' + items[selected[1]].taskId}
            >
              <ArrowLeftRight />
              {en ? 'Compare selected files' : '对比所选抓包'}
              <ExternalLink />
            </Link>
          ) : (
            done.length > 1 && (
              <span className="muted">勾选两份已完成的文件进行对比（{selected.length}/2）</span>
            )
          )}
        </div>
      )}
      {inspectionError && (
        <p role="alert" className="multi-danger">
          {inspectionError}
        </p>
      )}
      {inspected && (
        <section className="stack">
          <h3>
            第 {inspected.index + 1} 份 · {files[inspected.index].name}
          </h3>
          <InspectionResult result={inspected.result} clear={() => setInspected(undefined)} />
        </section>
      )}
    </div>
  )
}
