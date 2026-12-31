import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { ChevronLeft, ChevronRight, Search } from 'lucide-react'
import { request } from './api'
import { Failure } from './ui'

const directions = { c2s: '正向', s2c: '反向' }
type Direction = keyof typeof directions
export interface StreamHit {
  direction: Direction
  offset: number
  end: number
  packet: number
  end_packet: number
  packets: number[]
  page: number
  end_page: number
}
interface Hits {
  matches: StreamHit[]
  truncated: Direction[]
  unavailable: Direction[]
  limit_per_direction: number
  stream_bytes: number
}
interface Capture {
  task_id: string
  sha256: string
  selected: { id: number; transport: string; page: number } | null
}
type Finding = { data: Hits; index: number } | { error: unknown } | null
interface Props {
  project: string
  captures: (Capture | null)[]
  mode: 'UTF-8' | 'ASCII' | 'HEX'
  filter: '双向' | '正向' | '反向'
  go: (pages: (number | undefined)[]) => void
  children: (word: string, hits: (StreamHit | undefined)[]) => ReactNode
}

function supported(capture: Capture | null) {
  return capture?.selected?.transport === 'TCP' || capture?.selected?.transport === 'UDP'
}

export default function StreamSearch({ project, captures, mode, filter, go, children }: Props) {
  const [full, setFull] = useState(false)
  const [word, setWord] = useState('')
  const [busy, setBusy] = useState(false)
  const [results, setResults] = useState<Finding[]>([])
  const active = useRef<AbortController | null>(null)
  const hex = mode === 'HEX'
  const eligible = captures.some(supported)
  const hits = results.map((entry) =>
    entry && 'data' in entry ? entry.data.matches[entry.index] : undefined,
  )

  function reset() {
    active.current?.abort()
    active.current = null
    setBusy(false)
    setResults([])
  }
  useEffect(() => {
    // The parent is keyed by task, stream and file digest. Page navigation alone keeps hits.
    reset()
    return () => active.current?.abort()
  }, [mode, filter])

  async function search() {
    if (!word || busy || !full) return
    active.current?.abort()
    const controller = new AbortController()
    active.current = controller
    setBusy(true)
    setResults([])
    const findings = await Promise.all(
      captures.map(async (capture): Promise<Finding> => {
        if (!capture?.selected || !supported(capture)) return null
        try {
          const data = await request<Hits>('/analysis/search', {
            method: 'POST',
            signal: controller.signal,
            body: JSON.stringify({
              project_id: project,
              task_id: capture.task_id,
              sha256: capture.sha256,
              flow: capture.selected.id,
              direction: filter === '双向' ? 'both' : filter === '正向' ? 'c2s' : 's2c',
              mode: hex ? 'hex' : 'utf8',
              query: word,
            }),
          })
          return { data, index: 0 }
        } catch (error) {
          return { error }
        }
      }),
    )
    if (controller.signal.aborted) return
    setBusy(false)
    setResults(findings)
    go(findings.map((entry) => (entry && 'data' in entry ? entry.data.matches[0]?.page : undefined)))
  }

  function move(side: number, index: number, page?: number) {
    const entry = results[side]
    if (!entry || !('data' in entry)) return
    const target = entry.data.matches[index]
    if (!target) return
    setResults((previous) => previous.map((item, i) => (side === i ? { ...entry, index } : item)))
    go(captures.map((_, i) => (i === side ? (page ?? target.page) : undefined)))
  }

  return (
    <>
      <div className="analysis-lookup">
        <div className="row analysis-search">
          {eligible && (
            <div className="segments" role="group" aria-label="查找范围">
              {['本页查找', '全流查找'].map((name, i) => (
                <button
                  key={name}
                  aria-pressed={full === !!i}
                  onClick={() => {
                    if (full === !!i) return
                    reset()
                    setFull(!!i)
                  }}
                >
                  {name}
                </button>
              ))}
            </div>
          )}
          <label>
            <Search size={17} />
            <input
              type="search"
              autoComplete="off"
              spellCheck={false}
              aria-label={full ? '查找全流内容' : '查找本页内容'}
              placeholder={
                full ? (hex ? '十六进制字节，如 48 54 54 50' : '输入区分大小写的文本') : '查找本页内容'
              }
              maxLength={full ? 1024 : 128}
              value={word}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.nativeEvent.isComposing) void search()
              }}
              onChange={(e) => {
                reset()
                setWord(e.target.value)
              }}
            />
          </label>
          {full && (
            <button className="btn small" disabled={!word || busy} onClick={() => void search()}>
              {busy ? '查找中…' : '开始查找'}
            </button>
          )}
          {word && (
            <button
              className="link"
              onClick={() => {
                reset()
                setWord('')
              }}
            >
              清空查找
            </button>
          )}
        </div>
        <small className="muted">
          {full
            ? '在已选 TCP / UDP 会话中按方向查找 ' +
              (hex ? 'HEX 字节' : 'UTF-8 文本') +
              '，最多 256 字节。每方向返回前 100 处，不跨 UDP 数据报。'
            : '仅查找当前页显示的 ' + mode + ' 文本，不区分大小写。'}
        </small>
        {results.map((entry, i) => {
          const capture = captures[i]
          if (!entry || !capture?.selected) return null
          const side = i ? 'B' : 'A'
          if ('error' in entry) return <Failure key={side} error={entry.error} />
          const { data, index } = entry
          const hit = hits[i]
          const link = (packet: number) => (
            <Link className="link packet-link" to={'/tasks/' + capture.task_id + '?packet=' + packet}>
              #{packet}
            </Link>
          )
          return (
            <div key={side} className="row stream-search-hits" role="status" aria-label={side + ' 查找结果'}>
              <b className="analysis-letter">{side}</b>
              {hit ? (
                <>
                  <div className="row compact">
                    <button
                      className="icon-btn"
                      aria-label={side + ' 上一处'}
                      disabled={!index}
                      onClick={() => move(i, index - 1)}
                    >
                      <ChevronLeft />
                    </button>
                    <strong>
                      第 {index + 1} / {data.matches.length} 处
                    </strong>
                    <button
                      className="icon-btn"
                      aria-label={side + ' 下一处'}
                      disabled={index + 1 === data.matches.length}
                      onClick={() => move(i, index + 1)}
                    >
                      <ChevronRight />
                    </button>
                  </div>
                  <span>
                    {directions[hit.direction]} · 字节偏移 {hit.offset}
                  </span>
                  <span>
                    原包 {link(hit.packet)}
                    {hit.packet !== hit.end_packet && <> → {link(hit.end_packet)}</>}
                    {hit.packets.length > 2 && <>（共 {hit.packets.length} 包）</>}
                  </span>
                  {(hit.end_page !== hit.page || hit.page !== capture.selected.page) && (
                    <div className="row compact">
                      {[...new Set([hit.page, hit.end_page])].map((page) => (
                        <button
                          key={page}
                          className="link"
                          disabled={page === capture.selected?.page}
                          onClick={() => move(i, index, page)}
                        >
                          第 {page} 页
                        </button>
                      ))}
                    </div>
                  )}
                </>
              ) : (
                <span>
                  {data.stream_bytes ? '已查找 ' + data.stream_bytes + ' 字节，未匹配' : '无可查找载荷'}
                </span>
              )}
              {data.truncated.map((d) => (
                <small key={d}>
                  {directions[d]}仅列前 {data.limit_per_direction} 处
                </small>
              ))}
              {data.unavailable.map((d) => (
                <small key={d}>{directions[d]}重组不完整，未查找</small>
              ))}
            </div>
          )
        })}
      </div>
      {children(full ? '' : word, hits)}
    </>
  )
}
