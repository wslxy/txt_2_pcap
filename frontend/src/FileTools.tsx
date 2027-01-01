import { useLanguage } from './language'
import { useLayoutEffect, useRef, useState } from 'react'
import { Download, FileCheck, FileUp, ScanSearch, X } from 'lucide-react'
import {
  MAX_BYTES,
  MiB,
  type Filters,
  type Instruction,
  type Notice,
  type Plan,
  type Scan,
} from './captureIndex'
import { Failure } from './ui'
import './file-tools.css'

const defaults: Filters = {
  first: '',
  last: '',
  start: '',
  end: '',
  protocol: '',
  flow: 0,
  sort: false,
  split: true,
  maxPackets: '5000',
  maxMiB: '16',
  seconds: '',
}
function label(n: number) {
  return n.toLocaleString('zh-CN')
}
function filename(name: string, index: number, count: number) {
  const stem =
    name
      .trim()
      .replace(/\.(pcapng|pcap|cap)$/i, '')
      .replace(/[\\/:*?"<>|\x00-\x1f]/g, '-')
      .replace(/^[. ]+|[. ]+$/g, '')
      .slice(0, 75) || 'capture'
  const safe = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(stem) ? 'capture-' + stem : stem
  return safe + (count > 1 ? '-' + String(index + 1).padStart(3, '0') : '') + '.pcap'
}
const validationSize = (bytes: number, count: number) => bytes <= 16 * MiB && count <= 5000
interface Props {
  sources: File[]
  choose: (file: File) => void
  close: () => void
  setBusy: (busy: boolean) => void
}
type Job = Instruction['action']
export default function FileTools({ sources, choose, close, setBusy }: Props) {
  const en = useLanguage() === 'en'
  const size = (bytes: number) =>
    bytes < MiB ? bytes.toLocaleString() + (en ? ' bytes' : ' 字节') : (bytes / MiB).toFixed(2) + ' MiB'
  const [files, setFiles] = useState(sources)
  const [dragging, setDragging] = useState(false)
  const [scan, setScan] = useState<Scan>()
  const [filters, setFilters] = useState(defaults)
  const [plan, setPlan] = useState<Plan>()
  const [error, setError] = useState<string>()
  const [progress, setProgress] = useState(0)
  const [working, setWorking] = useState<Job>()
  const [name, setName] = useState('capture')
  const [finished, setFinished] = useState('')
  const [limit, setLimit] = useState(20)
  const [query, setQuery] = useState('')
  const input = useRef<HTMLInputElement>(null)
  const active = useRef<Worker | null>(null)
  const output = useRef<{ name: string; verify: boolean } | undefined>(undefined)
  const revision = useRef(0)
  const pending = useRef<Job | null>(null)
  const total = files.reduce((n, f) => n + f.size, 0)
  const oversized = files.length > 20 || total > MAX_BYTES
  function stop() {
    setBusy(false)
    active.current?.terminate()
    active.current = null
    pending.current = null
    output.current = undefined
    revision.current++
    setWorking(undefined)
    setScan(undefined)
    setPlan(undefined)
    setFinished('')
    setError(undefined)
    setQuery('')
    setFilters(defaults)
  }
  useLayoutEffect(
    () => () => {
      active.current?.terminate()
      active.current = null
    },
    [],
  )
  function change(list: FileList | null) {
    if (!list?.length || pending.current) return
    stop()
    setFiles(Array.from(list))
  }
  function edit(fields: Partial<Filters>) {
    revision.current++
    setFilters((prev) => ({ ...prev, ...fields }))
    setPlan(undefined)
    setError(undefined)
    setFinished('')
  }
  function post(message: Instruction) {
    if (!active.current || pending.current) return
    pending.current = message.action
    setBusy(true)
    setWorking(message.action)
    setProgress(0)
    setError(undefined)
    setFinished('')
    active.current.postMessage(message)
  }
  function preview(filters: Filters) {
    setLimit(20)
    post({ action: 'plan', revision: revision.current, filters })
  }
  function begin() {
    if (working || !files.length || oversized) return
    stop()
    let worker: Worker
    try {
      worker = new Worker(new URL('./captureIndex.worker.ts', import.meta.url), { type: 'module' })
    } catch {
      setError('浏览器无法启动文件处理线程。请使用支持 Web Worker 的本机浏览器。')
      return
    }
    active.current = worker
    worker.onerror = () => {
      if (active.current !== worker) return
      stop()
      setError('浏览器文件处理线程意外结束，请缩小输入后重试。')
    }
    worker.onmessage = ({ data }: MessageEvent<Notice>) => {
      if (active.current !== worker) return
      if (data.state === 'progress') {
        setProgress(data.value)
        return
      }
      pending.current = null
      setBusy(false)
      setWorking(undefined)
      if ('revision' in data && data.revision !== undefined && revision.current !== data.revision) return
      switch (data.state) {
        case 'error':
          if (data.revision === undefined) stop()
          setError(data.error)
          break
        case 'ready': {
          setScan(data.info)
          const initial = { ...defaults, sort: files.length > 1 && data.info.outOfOrder }
          setFilters(initial)
          preview(initial)
          break
        }
        case 'planned':
          setPlan(data.plan)
          break
        case 'written': {
          const target = output.current
          output.current = undefined
          if (!target) return
          if (target.verify) {
            choose(new File([data.output], target.name, { type: data.output.type }))
          } else {
            const url = URL.createObjectURL(data.output)
            const link = document.createElement('a')
            link.href = url
            link.download = target.name
            link.click()
            setTimeout(() => URL.revokeObjectURL(url), 1000)
            setFinished(
              (en
                ? 'Verified timestamps, lengths and packet bytes. Download requested for '
                : '已回读核对时刻、长度和原始帧，已请求下载 ') + target.name,
            )
          }
        }
      }
    }
    post({ action: 'scan', files })
  }
  function create(index: number, verify: boolean) {
    if (!plan || pending.current) return
    const part = plan.parts[index]
    if (verify && !validationSize(part.bytes, part.count)) return
    output.current = { name: filename(name, index, plan.parts.length), verify }
    post({ action: 'create', index, revision: revision.current })
  }
  function archive() {
    if (!plan || pending.current) return
    output.current = { name: filename(name, 0, 1).slice(0, -5) + '-parts.zip', verify: false }
    const names = plan.parts.map((_, i) => filename(name, i, plan.parts.length))
    post({ action: 'archive', names, revision: revision.current })
  }
  const flowOptions =
    scan?.flows.filter(
      (f) => f.id === filters.flow || f.label.toLowerCase().includes(query.trim().toLowerCase()),
    ) || []
  return (
    <section className="file-tools stack">
      <div className="panel panel-body stack">
        <div className="row validation-bar">
          <h2>{en ? 'Local capture tools' : '本地抓包工具'}</h2>
          <button type="button" className="link" onClick={close}>
            <X />
            {en ? 'Clear files and return' : '清除文件并返回'}
          </button>
        </div>
        <p className="muted">
          {en
            ? 'Scan in the browser. Merge files with the same link type and filter by packet, time, protocol or flow. Up to 20 files, 256 MiB and 2 million packets. The output is classic PCAP. PCAPNG timestamps must convert exactly to nanoseconds.'
            : '仅在浏览器中分段读取。可合并相同链路的抓包，再按包号、时间、协议或双向连接筛选。每次最多 20 份、合计 256 MiB、200 万包。导出为经典 PCAP。没有时间戳或无法精确换算到纳秒的 PCAPNG 请先另存。'}
        </p>
        <button
          type="button"
          className={'drop-zone multi-drop' + (dragging ? ' dragging' : '')}
          onClick={() => input.current?.click()}
          disabled={!!working}
          onDragOver={(e) => {
            e.preventDefault()
            setDragging(true)
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault()
            setDragging(false)
            change(e.dataTransfer.files)
          }}
        >
          <FileUp />
          <strong>
            {!files.length
              ? en
                ? 'Choose or drop captures'
                : '选择文件，或同时拖入多份抓包'
              : files.length === 1
                ? files[0].name
                : en
                  ? 'Merge ' + files.length + ' captures'
                  : '合并 ' + files.length + ' 份抓包'}
          </strong>
          <span className="muted">
            {files.length
              ? size(total) + (en ? ' · Change files' : ' · 点击重新选择')
              : en
                ? 'Classic PCAP (Ethernet, NULL or LOOP) and timestamped Ethernet PCAPNG'
                : '经典 PCAP（Ethernet、NULL、LOOP）及带时间戳的 Ethernet PCAPNG'}
          </span>
        </button>
        <input
          type="file"
          aria-label={en ? 'Scan files' : '选择预扫文件'}
          hidden
          ref={input}
          multiple
          accept=".pcap,.pcapng,.cap"
          onChange={(e) => {
            change(e.target.files)
            e.target.value = ''
          }}
        />
        {files.length > 1 && files.length <= 20 && (
          <details>
            <summary>
              {en ? 'Input order (' + files.length + ')' : <>输入顺序（{files.length} 份）</>}
            </summary>
            <ol>
              {files.map((file, i) => (
                <li key={i}>
                  {file.name} · {size(file.size)}
                </li>
              ))}
            </ol>
          </details>
        )}
        {oversized && <Failure error="输入超过上限，请选择不超过 20 份、合计不超过 256 MiB 的抓包。" />}
        {!scan && !working && (
          <div className="row end">
            <button
              type="button"
              className="btn primary"
              disabled={!files.length || oversized}
              onClick={begin}
            >
              <ScanSearch />
              {en ? 'Scan captures' : '开始预扫'}
            </button>
          </div>
        )}
        {scan && (
          <>
            <div className="row tool-stats" role="status">
              <strong>{en ? label(scan.frames) + ' packets' : <>共 {label(scan.frames)} 包</>}</strong>
              <span>{scan.link}</span>
              <span>
                {en ? 'Duration ' + scan.duration.toFixed(6) + ' s' : <>跨度 {scan.duration.toFixed(6)} 秒</>}
              </span>
              {Object.entries(scan.protocols).map(([name, count]) => (
                <span className="chip" key={name}>
                  {name} · {label(count)}
                </span>
              ))}
            </div>
            <small className="muted">
              {en ? (
                'Unix time ' +
                scan.start +
                ' – ' +
                scan.end +
                ' s. The scan checks container boundaries and reads protocol headers. Run full validation separately.'
              ) : (
                <>
                  最早至最晚 Unix 时间 {scan.start} ～ {scan.end}{' '}
                  秒。预扫仅检查容器并读取协议首部，完整验证请在输出后单独运行。
                </>
              )}
            </small>
            {(scan.ng || scan.outOfOrder || scan.truncated > 0 || scan.excludedFlows > 0) && (
              <div className="scope-note">
                {scan.ng && (
                  <p>
                    {en
                      ? 'Conversion to PCAP preserves frame bytes and exact timestamps. Interface data, comments and other extra blocks will be omitted.'
                      : 'PCAPNG 将转为经典 PCAP。保留帧字节和可精确表示的时刻，接口描述、注释及其他附加块不会导出。'}
                  </p>
                )}
                {scan.outOfOrder && (
                  <p>
                    {en
                      ? 'Timestamps are out of order. Sort by time to keep simultaneous packets in their original order.'
                      : '输入时刻存在倒退。可以勾选按时间排列，时间相同的记录保持原顺序。'}
                  </p>
                )}
                {scan.truncated > 0 && (
                  <p>{scan.truncated} 个包的抓取长度小于线上长度。保留原截断内容，深度验证可能无法通过。</p>
                )}
                {scan.excludedFlows > 0 && (
                  <p>
                    仅索引前 4,096 个连接组合。另有 {label(scan.excludedFlows)} 帧可按协议、时间或包号提取。
                  </p>
                )}
              </div>
            )}
          </>
        )}
      </div>
      {scan && (
        <fieldset className="panel panel-body stack" disabled={!!working}>
          <div className="row validation-bar">
            <h2>{en ? 'Extract packets' : '提取范围'}</h2>
            <button
              type="button"
              className="link"
              onClick={() => {
                setQuery('')
                edit(defaults)
              }}
            >
              {en ? 'Reset filters' : '重置条件'}
            </button>
          </div>
          <div className="tool-fields">
            {(
              [
                ['first', en ? 'First packet' : '起始包号', '1'],
                ['last', en ? 'Last packet' : '结束包号', String(scan.frames)],
                ['start', en ? 'Start (s)' : '起始秒数', '0'],
                ['end', en ? 'End (s)' : '结束秒数', en ? 'End' : '至最后'],
              ] as const
            ).map(([key, title, hint]) => (
              <label key={key} className="field">
                {title}
                <input
                  inputMode={key === 'first' || key === 'last' ? 'numeric' : 'decimal'}
                  maxLength={20}
                  value={filters[key]}
                  placeholder={hint}
                  onChange={(e) => edit({ [key]: e.target.value })}
                />
              </label>
            ))}
            <label className="field">
              {en ? 'Protocol' : '按协议筛选'}
              <select value={filters.protocol} onChange={(e) => edit({ protocol: e.target.value, flow: 0 })}>
                <option value="">{en ? 'All protocols' : '全部协议'}</option>
                {Object.keys(scan.protocols).map((p) => (
                  <option key={p}>{p}</option>
                ))}
              </select>
            </label>
            <label className="field">
              {en ? 'Find address or port' : '搜索地址或端口'}
              <input
                type="search"
                placeholder={en ? 'e.g. 203.0.113.10' : '例如 203.0.113.10'}
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value)
                  if (filters.flow) edit({ flow: 0 })
                }}
              />
            </label>
            <label className="field tool-flow">
              {en ? 'Flow (' + flowOptions.length + ')' : <>双向连接（{flowOptions.length}）</>}
              <select
                value={filters.flow}
                onChange={(e) => edit({ flow: Number(e.target.value), protocol: '' })}
              >
                <option value={0}>{en ? 'All flows' : '全部连接'}</option>
                {flowOptions.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.label} · {f.count} {en ? 'packets' : '包'}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <small className="muted">
            {en
              ? 'Packet numbers follow input order. Time is relative to the earliest packet. Both endpoints are included. Select a flow after searching. Flows are grouped by file, interface, VLAN and address/port pair. Reused endpoints can be grouped together. Filter fragments separately.'
              : '包号为输入顺序连续编号，时间相对最早一包，范围包含两端。搜索只缩小连接列表，选中后生效。连接按文件、接口、VLAN 与双向五元组归类，同一组合的多次连接可能合并。分片请单独按分片类型选择。'}
          </small>
          <label className="check-row">
            <input
              type="checkbox"
              checked={filters.sort}
              onChange={(e) => edit({ sort: e.target.checked })}
            />
            {en ? 'Sort by capture time' : '按原始时间从早到晚排列'}
          </label>
          <h2>{en ? 'Output settings' : '输出设置'}</h2>
          <div className="row">
            <label className="field tool-name">
              {en ? 'File name' : '输出文件名'}
              <input
                maxLength={80}
                value={name}
                onChange={(e) => {
                  setName(e.target.value)
                  setFinished('')
                }}
              />
            </label>
            <div className="segments" role="group" aria-label={en ? 'Output mode' : '输出方式'}>
              <button type="button" aria-pressed={filters.split} onClick={() => edit({ split: true })}>
                {en ? 'Split files' : '分割为小文件'}
              </button>
              <button type="button" aria-pressed={!filters.split} onClick={() => edit({ split: false })}>
                {en ? 'Merge into one' : '合为一份'}
              </button>
            </div>
          </div>
          {filters.split && (
            <>
              <div className="tool-fields">
                {(
                  [
                    ['maxPackets', en ? 'Packets per file' : '每份包数上限', '5000'],
                    ['maxMiB', en ? 'MiB per file' : '每份上限（MiB）', '16'],
                    ['seconds', en ? 'Seconds per file' : '每份时长（秒）', en ? 'No limit' : '不限'],
                  ] as const
                ).map(([key, title, hint]) => (
                  <label className="field" key={key}>
                    {title}
                    <input
                      maxLength={20}
                      inputMode="decimal"
                      value={filters[key]}
                      placeholder={hint}
                      onChange={(e) => edit({ [key]: e.target.value })}
                    />
                  </label>
                ))}
              </div>
              <small className="muted">
                {en
                  ? 'Up to 5,000 packets and 0.1–16 MiB per part. The first limit reached starts a new file. Splits may interrupt sessions.'
                  : '每份最多 5,000 包、0.1 至 16 MiB，先达到任一条件就分卷。分卷可能截断会话。'}
              </small>
            </>
          )}
          <div className="row end">
            <button type="button" className="btn" onClick={() => preview(filters)}>
              {en ? 'Preview output' : '预览输出'}
            </button>
          </div>
        </fieldset>
      )}
      {working && (
        <div className="panel panel-body row validation-bar" role="status">
          <strong>
            {working === 'scan'
              ? en
                ? 'Scanning'
                : '预扫中'
              : working === 'plan'
                ? en
                  ? 'Planning'
                  : '计算输出范围中'
                : working === 'archive'
                  ? en
                    ? 'Checking and packing files'
                    : '正在逐卷回读并打包'
                  : progress < 50
                    ? en
                      ? 'Extracting packets'
                      : '正在提取原始帧'
                    : en
                      ? 'Checking output'
                      : '正在回读核对'}
          </strong>
          {working !== 'plan' && (
            <progress max={100} value={progress} aria-label={en ? 'File progress' : '文件处理百分比'} />
          )}
          <button className="btn small" type="button" onClick={stop}>
            {en ? 'Stop and clear index' : '停止并清空索引'}
          </button>
        </div>
      )}
      <Failure error={error} />
      {plan && (
        <section className="panel panel-body stack">
          <div className="row validation-bar">
            <h2>
              {en ? (
                plan.parts.length +
                (plan.parts.length === 1 ? ' file · ' : ' files · ') +
                label(plan.count) +
                (plan.count === 1 ? ' packet' : ' packets')
              ) : (
                <>
                  预计输出 {plan.parts.length} 份 · {label(plan.count)} 包
                </>
              )}
            </h2>
            {plan.parts.length > 1 &&
              (plan.parts.length <= 1000 ? (
                <button type="button" className="btn small" disabled={!!working} onClick={archive}>
                  <Download />
                  {en ? 'Download ZIP' : '下载全部分卷 ZIP'}
                </button>
              ) : (
                <small>
                  {en
                    ? 'ZIP supports up to 1,000 parts. Increase the packet limit or download individually.'
                    : '一键打包最多 1,000 份，请调大每份包数或逐份下载。'}
                </small>
              ))}
          </div>
          <p className="muted">
            {en ? (
              'Total ' +
              size(plan.bytes) +
              '. Output may contain sensitive payloads. Review retention before starting validation.'
            ) : (
              <>
                预计合计 {size(plan.bytes)}
                。输出保留原始载荷，可能包含敏感信息。「带去验证」只会选中文件，确认保存策略后再开始验证。
              </>
            )}
          </p>
          {plan.timeReversed && (
            <div className="scope-note">
              {en
                ? 'Output timestamps remain out of order. This may cause validation errors.'
                : '输出保留了倒退的时间戳，验证时会提示时间顺序异常。'}
            </div>
          )}
          {finished && (
            <div role="status" className="tool-done">
              {finished}
            </div>
          )}
          <ol className="tool-results">
            {plan.parts.slice(0, limit).map((part, index) => (
              <li key={index}>
                <div>
                  <strong>{filename(name, index, plan.parts.length)}</strong>
                  <div className="muted">
                    {label(part.count)} {en ? 'packets' : '包'} · {size(part.bytes)}
                  </div>
                </div>
                <div className="row">
                  <button
                    type="button"
                    className="btn small"
                    disabled={!!working}
                    onClick={() => create(index, false)}
                  >
                    <Download />
                    {en ? 'Download PCAP' : '下载 PCAP'}
                  </button>
                  {validationSize(part.bytes, part.count) ? (
                    <button
                      type="button"
                      className="btn small primary"
                      disabled={!!working}
                      onClick={() => create(index, true)}
                    >
                      <FileCheck />
                      {en ? 'Open for validation' : '带去验证'}
                    </button>
                  ) : (
                    <small>{en ? 'Split before validation' : '分割后可验证'}</small>
                  )}
                </div>
              </li>
            ))}
          </ol>
          {limit < plan.parts.length && (
            <button type="button" className="btn small" onClick={() => setLimit((n) => n + 50)}>
              {en ? 'More files' : '显示更多分卷'}
            </button>
          )}
        </section>
      )}
    </section>
  )
}
