import { useEffect, useRef, useState } from 'react'
import { Download, Plus } from 'lucide-react'
import { ApiError, apiUrl } from './api'
import type { Packet } from './model'
import { Failure, saveDownload } from './ui'
import './packet-subset.css'

export interface SubsetSource {
  taskId: string
  projectId: string
  initial?: number[]
}
interface Props {
  source: SubsetSource
  packets: Packet[]
  matches: Packet[]
  selected: Set<number>
  change: (value: Set<number>) => void
}

function parseNumbers(value: string, available: Set<number>) {
  const result = new Set<number>()
  for (const segment of value.split(/[,，]/)) {
    const match = /^\s*#?(\d{1,4})(?:\s*[-–]\s*#?(\d{1,4}))?\s*$/.exec(segment)
    if (!match) throw new Error('请填写包号或连续范围，例如 1-3, 6, 9。')
    const start = Number(match[1])
    const end = Number(match[2] || match[1])
    if (start > end) throw new Error('起始包号应小于或等于结束包号。')
    for (let n = start; n <= end; n++) {
      if (!available.has(n)) throw new Error('原文件中没有第 ' + n + ' 个包。')
      result.add(n)
    }
  }
  return result
}

function ranges(numbers: number[]) {
  const out: string[] = []
  for (let i = 0; i < numbers.length; i++) {
    const start = numbers[i]
    while (numbers[i + 1] === numbers[i] + 1) i++
    out.push(start === numbers[i] ? String(start) : start + '–' + numbers[i])
  }
  return out.join(', ')
}

export function PacketSubset({ source, packets, matches, selected, change }: Props) {
  const [input, setInput] = useState('')
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  const [saved, setSaved] = useState<{ label: string; message: string }>()
  const controller = useRef<AbortController | null>(null)
  useEffect(() => () => controller.current?.abort(), [])
  const indices = packets.filter((p) => selected.has(p.index)).map((p) => p.index)
  const hidden = indices.length - matches.reduce((n, p) => n + Number(selected.has(p.index)), 0)
  const label = ranges(indices)
  function apply(next: Set<number>) {
    setError(null)
    setSaved(undefined)
    change(next)
  }
  function add() {
    try {
      const numbers = parseNumbers(input, new Set(packets.map((p) => p.index)))
      apply(new Set([...selected, ...numbers]))
      setInput('')
    } catch (e) {
      setError(e)
    }
  }
  async function save() {
    if (controller.current || !indices.length || input.trim()) return
    const current = new AbortController()
    controller.current = current
    setBusy(true)
    setError(null)
    setSaved(undefined)
    try {
      const response = await fetch(apiUrl('/tasks/' + source.taskId + '/subset'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ project_id: source.projectId, packets: indices }),
        signal: AbortSignal.any([current.signal, AbortSignal.timeout(120000)]),
      })
      await saveDownload(response, 'subset.pcap', indices.length)
      setSaved({
        label,
        message:
          '已请求下载 ' + indices.length + ' 个包 · SHA-256 ' + response.headers.get('X-Capture-SHA256'),
      })
    } catch (e) {
      if (!current.signal.aborted)
        setError(e instanceof ApiError ? e : new Error('导出中断，请检查本地服务后重试。'))
    } finally {
      controller.current = null
      setBusy(false)
    }
  }
  return (
    <section className="subset-panel" aria-label="选包导出">
      <div className="row subset-tools">
        <button
          type="button"
          className="btn small"
          disabled={!matches.length || busy}
          onClick={() => apply(new Set(matches.map((p) => p.index)))}
        >
          仅选全部匹配项 ({matches.length})
        </button>
        <div className="row compact subset-input">
          <input
            aria-label="原文件包号范围"
            placeholder="包号范围，如 1-3, 6"
            maxLength={500}
            value={input}
            disabled={busy}
            onChange={(event) => {
              setInput(event.target.value)
              setError(null)
            }}
            onKeyDown={(event) => {
              if (event.key === 'Enter' && !event.nativeEvent.isComposing) {
                event.preventDefault()
                add()
              }
            }}
          />
          <button type="button" className="btn small" disabled={!input.trim() || busy} onClick={add}>
            <Plus />
            加入
          </button>
        </div>
      </div>
      <div className="row subset-tools">
        <div aria-live="polite" className="row">
          <strong>已选 {indices.length} 包</strong>
          {hidden > 0 && <span className="partial-note">含筛选外 {hidden} 包</span>}
          <button
            type="button"
            className="link"
            disabled={busy || (!indices.length && !input)}
            onClick={() => {
              setInput('')
              apply(new Set())
            }}
          >
            清空选择
          </button>
        </div>
        <button
          type="button"
          className="btn small primary"
          onClick={save}
          disabled={busy || !indices.length || !!input.trim()}
        >
          <Download />
          {busy ? '正在导出…' : '导出选中包'}
        </button>
      </div>
      {label && <div className="subset-numbers mono">#{label}</div>}
      <div className="muted">
        {input.trim()
          ? '先点击「加入」或清空输入框，再导出。'
          : '勾选会跨页保留。按原顺序导出，载荷可能含明文，截取后会话可能不完整。'}
      </div>
      {saved && saved.label === label && (
        <div role="status" className="subset-receipt">
          {saved.message}
        </div>
      )}
      <Failure error={error} />
    </section>
  )
}
