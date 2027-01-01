import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link, useSearchParams } from 'react-router-dom'
import { ArrowLeftRight, ArrowRight, ChevronLeft, ChevronRight, Copy, FileUp, Network } from 'lucide-react'
import { request, useTasks } from './api'
import { dateTime, type Task } from './model'
import StreamSearch, { type StreamHit } from './StreamSearch'
import { Rebuild } from './Rebuild'
import { Failure, Loading, Tabs } from './ui'
import './analysis.css'

type Direction = 'c2s' | 's2c'
interface Flow {
  id: number
  transport: string
  application: string | null
  src: string
  dst: string
  sport: number | null
  dport: number | null
  packet_count: number
  first: number
  last: number
  duration_ms: number | null
  vlan: number | null
  section: number | null
  interface: number | null
  ttl: number | null
  mss: number | null
  window: number | null
  close: string | null
  ending_flags: string[]
}
interface Frame {
  index: number
  fragment_offset?: number
  duplicate?: boolean
  direction: Direction
  relative_ms: number | null
  flags: string
  seq: number | null
  ack: number | null
  length: number
}
interface Stream {
  length: number
  offset: number
  hex: string
  utf8_skip: number
  utf8_tail: string
  packet: number | null
}
interface Message {
  start: number
  packet: number
  direction: Direction
  round: number
  line: string
  body_bytes: number
}
interface Selected extends Flow {
  messages: Message[]
  frames: Frame[]
  streams: Stream[]
  page: number
  pages: number
}
interface Capture {
  task_id: string
  subset_ready: boolean
  packet_count: number
  format: string
  link_type: string
  sha256: string
  warnings: string[]
  flows: Flow[]
  selected: Selected | null
}
interface Difference {
  direction: Direction
  left_packet: number | null
  right_packet: number | null
}
interface Comparison {
  file_equal: boolean
  stream_equal: boolean | null
  reason: string | null
  directions: (Difference & { offset: number | null })[]
  messages: (Difference & { round: number; changed: string })[]
}
interface Result {
  left: Capture
  right: Capture | null
  comparison: Comparison | null
}

const direction = { c2s: '正向', s2c: '反向' }
const tabs = ['追踪数据流', 'HTTP 消息', '逐包字段'] as const
const display = ['UTF-8', 'HEX', 'ASCII'] as const
const filters = ['双向', '正向', '反向'] as const

function endpoint(ip: string, port: number | null) {
  if (port == null) return ip
  return (ip.includes(':') ? '[' + ip + ']' : ip) + ':' + port
}
function time(ms: number | null) {
  return ms == null ? '未记录' : ms.toLocaleString('zh-CN', { maximumFractionDigits: 6 }) + ' ms'
}
function PacketLink({ task, packet }: { task: string; packet: number | null }) {
  return packet ? (
    <Link className="link packet-link" to={'/tasks/' + task + '?packet=' + packet}>
      #{packet}
    </Link>
  ) : (
    <span>—</span>
  )
}

interface PickerProps {
  projectId: string
  side: 'A' | 'B'
  tasks: Task[]
  task: string
  data?: Capture | null
  select: (id: string) => void
  selectFlow: (flow: number) => void
}
function Picker({ side, tasks, task, data, select, selectFlow, projectId }: PickerProps) {
  const selected = data?.selected
  return (
    <section className="panel panel-body stack analysis-picker">
      <label className="field">
        <span className="row">
          <b className="analysis-letter">{side}</b>
          {side === 'A' ? '基准抓包' : '对照抓包（可选）'}
        </span>
        <select aria-label={'抓包 ' + side} value={task} onChange={(e) => select(e.target.value)}>
          <option value="">{side === 'A' ? '选择生成或验证任务' : '仅分析基准文件'}</option>
          {tasks.map((item) => (
            <option key={item.id} value={item.id}>
              {item.kind === 'validate' ? '上传' : '生成'} · {item.name} · {item.packet_count} 包 ·{' '}
              {dateTime(item.started_at)} · {item.id.slice(0, 6)}
            </option>
          ))}
        </select>
      </label>
      {data ? (
        <>
          <div className="row muted">
            <span>
              {data.format.toUpperCase()} · {data.link_type}
            </span>
            <span>
              {data.packet_count} 包 · {data.flows.length} 条会话
            </span>
            <Link to={'/tasks/' + data.task_id} className="link">
              任务详情 <ArrowRight />
            </Link>
          </div>
          <label className="field">
            会话 {side}
            <select
              aria-label={'会话 ' + side}
              value={selected?.id ?? ''}
              onChange={(e) => selectFlow(Number(e.target.value))}
            >
              {!selected && (
                <option value="" disabled>
                  多条会话，请选择
                </option>
              )}
              {data.flows.map((f) => (
                <option value={f.id} key={f.id}>
                  {f.id} · {f.application || f.transport} · {endpoint(f.src, f.sport)} →{' '}
                  {endpoint(f.dst, f.dport)} · {f.packet_count} 包{f.vlan != null && ' · VLAN ' + f.vlan}
                  {f.interface != null && ' · 接口 ' + f.section + '/' + f.interface}
                </option>
              ))}
            </select>
          </label>
          {selected && (
            <div className="row">
              <span className="chip">{selected.transport}</span>
              <span>{time(selected.duration_ms)}</span>
              <span>{selected.close}</span>
              {data.subset_ready && ['TCP', 'UDP'].includes(selected.transport) && (
                <Rebuild
                  key={task + '-' + selected.id}
                  taskId={task}
                  projectId={projectId}
                  flow={selected.id}
                  sha256={data.sha256}
                  label={'编辑 ' + side + ' 副本'}
                />
              )}
              <span>
                首包 <PacketLink task={task} packet={selected.first} />
              </span>
              <span>
                末包 <PacketLink task={task} packet={selected.last} />
              </span>
            </div>
          )}
          {data.warnings.length > 0 && <div className="scope-note">{data.warnings.join(' ')}</div>}
        </>
      ) : !task ? (
        <p className="muted">
          {side === 'A'
            ? '选择一份抓包，按连接查看双方发送的数据。'
            : '选择第二份抓包，对照文件、会话字段和重组后的内容。'}
        </p>
      ) : null}
    </section>
  )
}

function fieldRows(a: Capture, b: Capture) {
  const rows = [
    ['文件格式', a.format.toUpperCase(), b.format.toUpperCase()],
    ['链路类型', a.link_type, b.link_type],
    ['文件包数', a.packet_count, b.packet_count],
    ['文件 SHA-256', a.sha256, b.sha256],
  ]
  if (a.selected && b.selected) {
    const columns = (f: Selected) => [
      f.transport,
      endpoint(f.src, f.sport),
      endpoint(f.dst, f.dport),
      f.vlan,
      f.packet_count,
      time(f.duration_ms),
      f.ttl,
      f.window,
      f.mss,
      f.streams[0].length,
      f.streams[1].length,
      f.close,
      f.ending_flags.join(' → '),
    ]
    const first = columns(a.selected),
      second = columns(b.selected)
    const labels = [
      '传输协议',
      '发起端',
      '对端',
      'VLAN',
      '会话包数',
      '持续时间',
      '首包 TTL / Hop Limit',
      '首包窗口',
      '首包 MSS',
      '正向字节数',
      '反向字节数',
      '关闭方式',
      '末五包 Flags',
    ]
    labels.forEach((name, i) => rows.push([name, first[i] ?? '—', second[i] ?? '—']))
  }
  return rows
}

function Compare({ result, a, b }: { result: Comparison; a: Capture; b: Capture }) {
  const [onlyChanges, setOnlyChanges] = useState(true)
  const same = result.stream_equal
  const rows = fieldRows(a, b).filter(([, x, y]) => !onlyChanges || x !== y)
  function links(d: Difference) {
    return (
      <span className="row">
        <span>
          A <PacketLink task={a.task_id} packet={d.left_packet} />
        </span>
        <span>
          B <PacketLink task={b.task_id} packet={d.right_packet} />
        </span>
      </span>
    )
  }
  return (
    <section className="panel">
      <div className="panel-header">
        <h2>对比结果</h2>
        <div className="row">
          <span className="chip">{result.file_equal ? '文件字节一致' : '文件字节不同'}</span>
          <strong className={'status ' + (same == null ? 'partial' : same ? 'success' : 'failed')}>
            {same == null ? '载荷无法判定' : same ? '会话载荷一致' : '会话载荷不同'}
          </strong>
        </div>
      </div>
      <div className="panel-body stack">
        <p className="muted">
          {result.reason || '按方向比较完整载荷。TCP 忽略时间、地址、分段和确认包，UDP 保留数据报边界。'}
        </p>
        {result.directions
          .filter((d) => d.offset != null)
          .map((d) => (
            <div className="row" key={d.direction}>
              <strong>
                {direction[d.direction]}首次差异 · 字节偏移 {d.offset}
              </strong>
              {links(d)}
            </div>
          ))}
        {!!result.messages.length && (
          <div className="analysis-diffs">
            {result.messages.map((m, i) => (
              <div key={i} className="row">
                <span>
                  第 {m.round} 轮 · {m.direction === 'c2s' ? '请求' : '响应'} · {m.changed}
                </span>
                {links(m)}
              </div>
            ))}
          </div>
        )}
        <label className="check-row">
          <input type="checkbox" checked={onlyChanges} onChange={(e) => setOnlyChanges(e.target.checked)} />
          仅显示不同字段
        </label>
        <div className="table-wrap analysis-table">
          <table>
            <thead>
              <tr>
                <th>字段</th>
                <th>A · 基准</th>
                <th>B · 对照</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(([name, x, y]) => (
                <tr key={name} className={x === y ? '' : 'analysis-change'}>
                  <td>{name}</td>
                  <td>{x}</td>
                  <td>{y}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {!rows.length && <p className="muted">当前字段没有差异。</p>}
        </div>
      </div>
    </section>
  )
}

function decode(stream: Stream, mode: (typeof display)[number]) {
  const hex = mode === 'UTF-8' ? stream.hex.slice(stream.utf8_skip * 2) + stream.utf8_tail : stream.hex
  if (mode === 'HEX')
    return (
      hex
        .match(/.{1,32}/g)
        ?.map((line) => line.match(/../g)?.join(' '))
        .join('\n') || ''
    )
  const bytes = Uint8Array.from(hex.match(/../g) ?? [], (v) => parseInt(v, 16))
  if (mode === 'ASCII')
    return Array.from(bytes, (n) => (n >= 32 && n <= 126 ? String.fromCharCode(n) : '.')).join('')
  return new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes)
}

const markLimit = 100

function markBytes(stream: Stream, text: string, mode: (typeof display)[number], hit: StreamHit) {
  // UTF-8 assigns a character spanning pages to the page containing its first byte.
  const utf8 = mode === 'UTF-8'
  const raw = utf8 ? stream.hex.slice(stream.utf8_skip * 2) + stream.utf8_tail : stream.hex
  const base = stream.offset + (utf8 ? stream.utf8_skip : 0)
  let start = Math.max(hit.offset - base, 0)
  let end = Math.min(hit.end - base, raw.length / 2)
  if (start >= end) return text
  if (utf8) {
    const bytes = Uint8Array.from(raw.match(/../g) ?? [], (v) => parseInt(v, 16))
    const decoder = new TextDecoder('utf-8', { ignoreBOM: true })
    start = decoder.decode(bytes.subarray(0, start)).length
    end = decoder.decode(bytes.subarray(0, end)).length
  } else if (mode === 'HEX') {
    // Both a space between octets and a newline every 16 bytes use one character.
    start *= 3
    end = end * 3 - 1
  }
  return (
    <>
      {text.slice(0, start)}
      <mark>{text.slice(start, end)}</mark>
      {text.slice(end)}
    </>
  )
}

function findText(text: string, keyword: string) {
  if (!keyword) return { count: 0, parts: text }
  const parts: ReactNode[] = []
  // Search literal text only. Bound DOM size even for a page of repeated bytes.
  const pattern = new RegExp(keyword.replace(/[.*+?^$\{\}()|[\]\\]/g, '\\$&'), 'giu')
  let count = 0
  let position = 0
  for (const match of text.matchAll(pattern)) {
    if (++count > markLimit) continue
    parts.push(text.slice(position, match.index), <mark key={match.index}>{match[0]}</mark>)
    position = match.index + match[0].length
  }
  parts.push(text.slice(position))
  return { count, parts }
}

function Payload({
  stream,
  side,
  label,
  task,
  keyword,
  hit,
  mode,
}: {
  stream: Stream
  side: string
  label: string
  task: string
  keyword: string
  hit?: StreamHit
  mode: (typeof display)[number]
}) {
  const pre = useRef<HTMLPreElement>(null)
  const [copied, setCopied] = useState<'done' | 'manual' | 'busy' | null>(null)
  const text = useMemo(() => decode(stream, mode), [stream, mode])
  const { count, parts } = useMemo(
    () => (hit ? { count: 0, parts: markBytes(stream, text, mode, hit) } : findText(text, keyword)),
    [hit, stream, text, mode, keyword],
  )
  useEffect(() => {
    const box = pre.current
    const first = box?.querySelector('mark')
    if (box && first)
      box.scrollTop += first.getBoundingClientRect().top - box.getBoundingClientRect().top - 12
  }, [keyword, text, hit])
  useEffect(() => {
    if (copied !== 'done') return
    const timer = setTimeout(() => setCopied(null), 2500)
    return () => clearTimeout(timer)
  }, [copied])
  async function copy() {
    setCopied('busy')
    try {
      await navigator.clipboard.writeText(text)
      setCopied('done')
    } catch {
      setCopied('manual')
      if (pre.current) window.getSelection()?.selectAllChildren(pre.current)
    }
  }
  return (
    <div className={'analysis-payload ' + (label === '正向' ? 'forward' : 'reverse')}>
      <div className="row">
        <strong>
          {label} · 共 {stream.length} 字节
        </strong>
        {stream.packet && (
          <span>
            本页起始包 <PacketLink task={task} packet={stream.packet} />
          </span>
        )}
        <button
          className="btn small"
          type="button"
          disabled={!text || copied === 'busy'}
          aria-label={'复制 ' + side + ' ' + label + '本页'}
          onClick={copy}
        >
          <Copy />
          {copied === 'done' ? '已复制' : '复制本页'}
        </button>
      </div>
      {copied === 'manual' && (
        <p role="status">剪贴板不可用，请选中下方本页文本，按 Ctrl+C、⌘C 或长按复制。</p>
      )}
      {keyword && (
        <p className="muted" role="status">
          本页匹配 {count} 处{count > markLimit && '，仅高亮前 ' + markLimit + ' 处'}
        </p>
      )}
      <pre ref={pre}>{text ? parts : stream.length ? '已到该方向末尾' : '无可展示载荷'}</pre>
    </div>
  )
}

interface StreamProps {
  side: string
  capture: Capture
  flow: Selected
  tab: (typeof tabs)[number]
  mode: (typeof display)[number]
  keyword: string
  hit?: StreamHit
  filter: (typeof filters)[number]
  go: (page: number) => void
}
function StreamPane({ side, capture, flow, tab, mode, filter, keyword, hit, go }: StreamProps) {
  const [limit, setLimit] = useState(100)
  const packets = flow.frames.filter((p) => filter === '双向' || direction[p.direction] === filter)
  const link = (n: number | null) => <PacketLink task={capture.task_id} packet={n} />
  const messages = flow.messages.filter((m) => filter === '双向' || direction[m.direction] === filter)
  return (
    <section className="analysis-stream stack">
      <div className="row">
        <b className="analysis-letter">{side}</b>
        <strong>
          {flow.application || flow.transport} · 会话 {flow.id}
        </strong>
        {!!packets.length && capture.subset_ready && (
          <Link
            className="link"
            to={'/tasks/' + capture.task_id}
            state={{ subsetTask: capture.task_id, packetNumbers: packets.map((p) => p.index) }}
            title="预选当前方向的全部原包，包括已重组数据报的原始分片"
          >
            选包导出
          </Link>
        )}
      </div>
      {tab === '追踪数据流' && (
        <>
          {flow.pages > 1 && (
            <div className="row">
              <button
                className="icon-btn"
                aria-label={side + ' 上一页'}
                disabled={flow.page === 1}
                onClick={() => go(flow.page - 1)}
              >
                <ChevronLeft />
              </button>
              <span>
                {flow.page} / {flow.pages} 页 · 每方向 64 KiB
              </span>
              <button
                className="icon-btn"
                aria-label={side + ' 下一页'}
                disabled={flow.page === flow.pages}
                onClick={() => go(flow.page + 1)}
              >
                <ChevronRight />
              </button>
            </div>
          )}
          {flow.streams.map((stream, i) => {
            const label = i === 0 ? '正向' : '反向'
            if (filter !== '双向' && filter !== label) return null
            return (
              <Payload
                key={i + '-' + mode + '-' + flow.page}
                stream={stream}
                label={label}
                side={side}
                task={capture.task_id}
                mode={mode}
                keyword={keyword}
                hit={hit && direction[hit.direction] === label ? hit : undefined}
              />
            )
          })}
        </>
      )}
      {tab === 'HTTP 消息' && (
        <div className="analysis-messages">
          {messages.map((m) => (
            <div key={m.direction + m.start}>
              <div className="row">
                第 {m.round} 轮 · {m.direction === 'c2s' ? '请求' : '响应'} {link(m.packet)}
              </div>
              <code>{m.line}</code>
              <small className="muted">传输正文 {m.body_bytes} 字节</small>
            </div>
          ))}
          {!messages.length && <p className="muted">当前方向没有可定位的 HTTP/1.x 消息。</p>}
        </div>
      )}
      {tab === '逐包字段' && (
        <div className="table-wrap analysis-frames">
          <table>
            <thead>
              <tr>
                <th>包号</th>
                <th>方向</th>
                <th>相对时间</th>
                <th>Flags</th>
                <th>相对 Seq</th>
                <th>相对 Ack</th>
                <th>载荷</th>
              </tr>
            </thead>
            <tbody>
              {packets.slice(0, limit).map((p) => (
                <tr key={p.index}>
                  <td>
                    {link(p.index)}
                    {p.fragment_offset != null && (
                      <small className="muted">
                        {' '}
                        · {p.duplicate ? '重复分片' : '分片'} +{p.fragment_offset}
                      </small>
                    )}
                  </td>
                  <td>{direction[p.direction]}</td>
                  <td>{time(p.relative_ms)}</td>
                  <td>{p.flags || '—'}</td>
                  <td>{p.seq ?? '—'}</td>
                  <td>{p.ack ?? '—'}</td>
                  <td>{p.length}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {packets.length > limit && (
            <button className="btn small more" onClick={() => setLimit((n) => n + 100)}>
              显示更多
            </button>
          )}
        </div>
      )}
    </section>
  )
}

export default function Analysis({ projectId }: { projectId: string }) {
  const [params, setParams] = useSearchParams()
  // Router transitions can be deferred. Compose consecutive edits against the
  // latest requested selection, even before the first URL has rendered.
  const pending = useRef(params)
  useEffect(() => {
    pending.current = params
  }, [params])
  function replaceSelection(next: URLSearchParams) {
    pending.current = next
    setParams(next, { replace: true })
  }
  const tasks = useTasks(projectId)
  const choices = useMemo(
    () => (tasks.data || []).filter((t) => t.kind !== 'batch' && t.downloads.pcap),
    [tasks.data],
  )
  const left = params.get('task') || ''
  const right = params.get('right') || ''
  const [tab, setTab] = useState<(typeof tabs)[number]>('追踪数据流')
  const [mode, setMode] = useState<(typeof display)[number]>('UTF-8')
  const [filter, setFilter] = useState<(typeof filters)[number]>('双向')
  function change(key: string, value: string, ...clear: string[]) {
    const next = new URLSearchParams(pending.current)
    clear.forEach((k) => next.delete(k))
    if (value) next.set(key, value)
    else next.delete(key)
    replaceSelection(next)
  }
  const query = new URLSearchParams({ project_id: projectId, left })
  if (right) query.set('right', right)
  for (const k of ['left_flow', 'right_flow', 'left_page', 'right_page']) {
    if (params.has(k)) query.set(k, params.get(k)!)
  }
  const result = useQuery({
    queryKey: ['analysis', query.toString()],
    enabled: !!left,
    queryFn: ({ signal }) => request<Result>('/analysis?' + query, { signal }),
    // Keep the search controls and match index mounted during page-only navigation.
    placeholderData: (previous, previousQuery) => {
      const old = new URLSearchParams(String(previousQuery?.queryKey[1] ?? ''))
      if (
        ['project_id', 'left', 'right', 'left_flow', 'right_flow'].every(
          (key) => old.get(key) === query.get(key),
        )
      )
        return previous
    },
    gcTime: 0,
  })
  const data = result.data
  function goToHits(pages: (number | undefined)[]) {
    const next = new URLSearchParams(pending.current)
    if (['task', 'right', 'left_flow', 'right_flow'].some((key) => next.get(key) !== params.get(key))) return
    pages.forEach((page, i) => {
      if (page == null) return
      const key = i ? 'right_page' : 'left_page'
      if (Number(next.get(key) || 1) !== page) next.set(key, String(page))
    })
    if (next.toString() !== pending.current.toString()) replaceSelection(next)
  }
  function panes(word: string, hits: (StreamHit | undefined)[]) {
    if (!data) return null
    return (
      <div className={data.right ? 'analysis-grid' : ''}>
        {[data.left, data.right].map(
          (capture, i) =>
            capture?.selected && (
              <StreamPane
                key={capture.task_id + '-' + capture.selected.id + '-' + i}
                side={i ? 'B' : 'A'}
                capture={capture}
                flow={capture.selected}
                mode={mode}
                tab={tab}
                filter={filter}
                keyword={word}
                hit={hits[i]}
                go={(n) => change(i ? 'right_page' : 'left_page', String(n))}
              />
            ),
        )}
      </div>
    )
  }
  return (
    <div className="page analysis">
      <header className="page-header">
        <h1>会话与对比</h1>
        <Link className="btn primary" to="/validate">
          <FileUp />
          上传并验证
        </Link>
      </header>
      <Failure error={tasks.error} retry={tasks.refetch} />
      {tasks.isPending ? (
        <Loading />
      ) : !choices.length ? (
        <div className="panel empty stack">
          <Network size={32} />
          <strong>当前项目还没有抓包</strong>
          <p>生成会话或在验证页上传 PCAP，再回到这里选择文件。</p>
          <Link className="btn" to="/builder">
            手动构造 <ArrowRight />
          </Link>
        </div>
      ) : (
        <>
          <div className="row analysis-pick-help">
            <span className="muted">
              {right && !left
                ? '已选对照抓包 B，请再选择基准抓包 A。'
                : '选择当前项目的任务。只选 A 可追踪数据流，选 A 和 B 可并排对比。'}
            </span>
            {!left && !right && (
              <button type="button" className="btn small" onClick={() => change('task', choices[0].id)}>
                查看最近一份
              </button>
            )}
            {!left && !right && choices.length >= 2 && (
              <button
                type="button"
                className="btn small"
                onClick={() =>
                  replaceSelection(new URLSearchParams({ task: choices[1].id, right: choices[0].id }))
                }
              >
                对比最近两份
              </button>
            )}
          </div>
          <div className="analysis-grid">
            <Picker
              side="A"
              projectId={projectId}
              tasks={choices}
              task={left}
              data={data?.left}
              select={(id) => change('task', id, 'left_flow', 'left_page')}
              selectFlow={(id) => change('left_flow', String(id), 'left_page')}
            />
            <Picker
              side="B"
              projectId={projectId}
              tasks={choices}
              task={right}
              data={data?.right}
              select={(id) => change('right', id, 'right_flow', 'right_page')}
              selectFlow={(id) => change('right_flow', String(id), 'right_page')}
            />
          </div>
        </>
      )}
      {result.isFetching && <Loading>正在读取抓包并重组会话…</Loading>}
      <Failure error={result.error} retry={result.refetch} />
      {data?.comparison && data.right && <Compare result={data.comparison} a={data.left} b={data.right} />}
      {data && (data.left.selected || data.right?.selected) && (
        <section className="panel">
          <Tabs items={tabs} value={tab} change={setTab} />
          <div className="panel-body stack">
            <div className="row">
              <ArrowLeftRight size={18} />
              <div className="segments" role="group" aria-label="数据方向">
                {filters.map((v) => (
                  <button key={v} aria-pressed={filter === v} onClick={() => setFilter(v)}>
                    {v}
                  </button>
                ))}
              </div>
              {tab === '追踪数据流' && (
                <div className="segments" role="group" aria-label="显示方式">
                  {display.map((v) => (
                    <button key={v} aria-pressed={mode === v} onClick={() => setMode(v)}>
                      {v}
                    </button>
                  ))}
                </div>
              )}
            </div>
            <p className="muted">
              正向为首包发送端到对端，反向为对端返回。正文可能含敏感信息，字节流未解密、未解压。
            </p>
            {tab === '追踪数据流' ? (
              <StreamSearch
                key={[data.left, data.right]
                  .map((c) => [c?.task_id, c?.selected?.id, c?.sha256].join('-'))
                  .join('/')}
                project={projectId}
                captures={[data.left, data.right]}
                mode={mode}
                filter={filter}
                go={goToHits}
              >
                {panes}
              </StreamSearch>
            ) : (
              panes('', [])
            )}
          </div>
        </section>
      )}
    </div>
  )
}
