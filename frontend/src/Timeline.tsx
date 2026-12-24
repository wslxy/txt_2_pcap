import { useMemo, useState } from 'react'
import {
  ArrowLeft,
  ArrowRight,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Columns3,
  File,
  Filter,
  Layers,
  Maximize,
  Minimize,
  Network,
  Pencil,
} from 'lucide-react'
import { valueText, type Packet, type Report } from './model'
import ReportView from './ReportView'
import { Status, Tabs } from './ui'

const flags: Record<string, string> = {
  F: 'FIN',
  S: 'SYN',
  R: 'RST',
  P: 'PSH',
  A: 'ACK',
  U: 'URG',
  E: 'ECE',
  C: 'CWR',
  N: 'NS',
}
const fieldHelp: Record<string, string> = {
  src: '源地址',
  dst: '目的地址',
  type: '类型',
  id: '标识符',
  priority: '优先级',
  protocol: '上层协议号',
  ttl: '生存时间',
  hop_limit: '跳数限制',
  header_length: '首部字节数',
  total_length: '总字节数',
  checksum: '校验和',
  next_header: '下一首部',
  payload_length: '载荷字节数',
  sport: '源端口',
  dport: '目标端口',
  flags: 'TCP 控制位',
  seq: '本段第一个字节的序号',
  ack: '期望收到的下一个序号',
  window: '接收窗口',
  options: '扩展选项',
  length: '字节长度',
  start_line: '请求行或响应行',
  code: '消息代码',
  qr: '查询或应答',
  op: '操作码',
  psrc: '发送方协议地址',
  pdst: '目标协议地址',
  hwsrc: '发送方硬件地址',
  hwdst: '目标硬件地址',
  questions: '问题数',
  answers: '应答数',
  body_bytes: '正文字节数',
  host: '请求主机',
  reassembled_bytes: '重组后字节数',
  method: '请求方法',
  status_code: '响应状态码',
  headers: '首部字段名',
  content_type: '正文媒体类型',
  content_length: '声明的正文字节数',
  name: '查询域名',
  answer: '应答数据',
  function: '功能码',
  transaction: '事务标识',
}

function LayersView({ packet }: { packet: Packet }) {
  return (
    <div className="layer-stack">
      {Object.entries(packet.layers).map(([layer, fields]) => {
        const Icon = layer === 'Ethernet' ? Network : layer === 'TCP' || layer === 'UDP' ? Layers : File
        return (
          <details key={layer} className="disclosure">
            <summary>
              <Icon />
              <strong>{layer}</strong>
              <span className="truncate muted">
                {Object.entries(fields)
                  .slice(0, 4)
                  .map(([k, v]) => k + ' ' + valueText(v))
                  .join('　　 ')}
              </span>
              <ChevronDown />
            </summary>
            <dl className="pairs">
              {Object.entries(fields).map(([key, value]) => (
                <div key={key}>
                  <dt>
                    {fieldHelp[key]} <code>{key}</code>
                  </dt>
                  <dd className="mono">{valueText(value)}</dd>
                </div>
              ))}
            </dl>
          </details>
        )
      })}
      <div className="packet-foot muted">
        #{packet.index}　Unix 时间 {packet.time.toFixed(6)}　载荷 {packet.payload_length} 字节
      </div>
    </div>
  )
}
function HexView({ packet }: { packet: Packet }) {
  const rows = []
  for (let i = 0; i < packet.length; i += 16) {
    rows.push(
      i.toString(16).padStart(4, '0') +
        '  ' +
        packet.hex
          .slice(i * 3, (i + 16) * 3)
          .trimEnd()
          .padEnd(49, ' ') +
        packet.ascii.slice(i, i + 16),
    )
  }
  return <pre className="hex-view">{rows.join('\n')}</pre>
}

interface Props {
  packets: Packet[]
  report: Report
  edit?: (packet: Packet) => void
  showReport?: boolean
}
export default function Timeline({ packets, report, edit, showReport = false }: Props) {
  const [tab, setTab] = useState(showReport || !report.passed || !packets.length ? '验证结果' : '协议字段')
  const [selected, setSelected] = useState(
    () => packets.find((p) => p.protocol === 'HTTP')?.index ?? packets[0]?.index,
  )
  const [wide, setWide] = useState(false)
  const [expanded, setExpanded] = useState(false)
  const [query, setQuery] = useState('')
  const [filtering, setFiltering] = useState(false)
  const [page, setPage] = useState(0)
  const matches = useMemo(() => {
    const keyword = query.trim().toLowerCase()
    if (!keyword) return packets
    return packets.filter((p) =>
      ['#' + p.index, p.src, p.dst, p.sport, p.dport, p.protocol, p.flags, p.status]
        .join(' ')
        .toLowerCase()
        .includes(keyword),
    )
  }, [query, packets])
  const currentPage = Math.min(Math.max(0, Math.ceil(matches.length / 100) - 1), page)
  const rows = matches.slice(currentPage * 100, currentPage * 100 + 100)
  const selectedPacket = rows.find((p) => p.index === selected) || rows[0]
  function select(index: number) {
    setQuery('')
    setPage(Math.max(0, Math.floor(packets.findIndex((p) => p.index === index) / 100)))
    setSelected(index)
    setTab('协议字段')
  }
  return (
    <div
      className={'timeline' + (expanded ? ' expanded' : '')}
      onKeyDown={(e) => {
        if (e.key === 'Escape') setExpanded(false)
      }}
    >
      {!!packets.length && (
        <section className="panel">
          <div className="panel-header">
            <div className="row">
              <h2>包时间线</h2>
              <span className="chip">{packets.length} 个数据包</span>
            </div>
            <div className="row compact">
              <button
                type="button"
                className="icon-btn"
                title={expanded ? '恢复大小' : '放大时间线'}
                aria-pressed={expanded}
                onClick={() => setExpanded(!expanded)}
              >
                {expanded ? <Minimize /> : <Maximize />}
              </button>
              <button
                type="button"
                className="icon-btn"
                title="筛选数据包"
                aria-pressed={filtering}
                onClick={() => {
                  setFiltering(!filtering)
                  setQuery('')
                  setPage(0)
                }}
              >
                <Filter />
              </button>
              <button
                type="button"
                className="icon-btn"
                title="显示完整字段"
                aria-pressed={wide}
                onClick={() => setWide(!wide)}
              >
                <Columns3 />
              </button>
            </div>
          </div>
          {filtering && (
            <div className="timeline-search">
              <input
                type="search"
                autoFocus
                aria-label="筛选数据包"
                placeholder="按地址、端口、协议、包号或 Flags 筛选"
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value)
                  setPage(0)
                }}
              />
            </div>
          )}
          <div className="timeline-table table-wrap">
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>
                    相对时间<span className="long-unit">（秒）</span>
                    <span className="short-unit"> / s</span>
                  </th>
                  <th>方向</th>
                  <th>协议</th>
                  <th>Flags</th>
                  <th>
                    长度<span className="long-unit">（字节）</span>
                    <span className="short-unit"> / B</span>
                  </th>
                  {(wide || expanded) && (
                    <>
                      <th>Unix 时间（秒）</th>
                      <th>源地址</th>
                      <th>目标地址</th>
                      <th>Seq</th>
                      <th>Ack</th>
                      <th>载荷</th>
                      <th>验证</th>
                    </>
                  )}
                </tr>
              </thead>
              <tbody>
                {rows.map((p) => (
                  <tr
                    key={p.index}
                    className={p.index === selectedPacket?.index ? 'selected' : ''}
                    onClick={() => setSelected(p.index)}
                  >
                    <td>
                      <button
                        type="button"
                        aria-label={'选择第 ' + p.index + ' 个包'}
                        aria-pressed={p.index === selectedPacket?.index}
                        onClick={() => setSelected(p.index)}
                      >
                        #{p.index}
                      </button>
                    </td>
                    <td>{p.relative_time.toFixed(6)}</td>
                    <td title={p.src + ' → ' + p.dst}>
                      {p.direction === 's2c' ? (
                        <ArrowLeft size={17} aria-label="服务端到客户端" />
                      ) : (
                        <ArrowRight size={17} aria-label="客户端到服务端" />
                      )}
                    </td>
                    <td>{p.protocol}</td>
                    <td>{Array.from(p.flags || '', (bit) => flags[bit] || bit).join(', ') || '—'}</td>
                    <td>
                      {p.length}
                      {p.status !== 'passed' && (
                        <>
                          {' '}
                          <Status value={p.status} />
                        </>
                      )}
                    </td>
                    {(wide || expanded) && (
                      <>
                        <td>{p.time.toFixed(6)}</td>
                        <td>
                          {p.src} {p.sport}
                        </td>
                        <td>
                          {p.dst} {p.dport}
                        </td>
                        <td>{p.seq ?? '—'}</td>
                        <td>{p.ack ?? '—'}</td>
                        <td>{p.payload_length}</td>
                        <td>
                          <Status value={p.status} />
                        </td>
                      </>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
            {!rows.length && <div className="empty">暂无匹配数据包</div>}
          </div>
          {matches.length > 100 && (
            <div className="row end pager">
              <button
                type="button"
                className="icon-btn"
                title="上一页"
                disabled={currentPage === 0}
                onClick={() => setPage(currentPage - 1)}
              >
                <ChevronLeft />
              </button>
              {currentPage + 1} / {Math.ceil(matches.length / 100)}
              <button
                type="button"
                className="icon-btn"
                title="下一页"
                disabled={(currentPage + 1) * 100 >= matches.length}
                onClick={() => setPage(currentPage + 1)}
              >
                <ChevronRight />
              </button>
            </div>
          )}
        </section>
      )}
      <section className="panel inspector">
        <div className="inspector-tabs">
          <Tabs
            items={packets.length ? ['协议字段', 'HEX / ASCII', '验证结果'] : ['验证结果']}
            value={tab}
            change={setTab}
          />
          {selectedPacket && edit && (
            <button type="button" className="btn small" onClick={() => edit(selectedPacket)}>
              <Pencil />
              编辑 #{selectedPacket.index}
            </button>
          )}
        </div>
        {selectedPacket && tab === '协议字段' && <LayersView packet={selectedPacket} />}
        {selectedPacket && tab === 'HEX / ASCII' && <HexView packet={selectedPacket} />}
        {tab === '验证结果' && <ReportView report={report} packets={packets} select={select} />}
      </section>
    </div>
  )
}
