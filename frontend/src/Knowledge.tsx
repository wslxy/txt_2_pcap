import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ArrowRight, ChevronRight, Pause, Play, RotateCcw, StepForward } from 'lucide-react'
import { type Scenario } from './model'
import { Failure, Tabs } from './ui'

const labs = [
  'TCP 握手',
  'HTTP 交互',
  'Seq 与 Ack',
  '子网与 IP 转换',
  '十六进制与 ASCII',
  'HTTP Header',
  'TCP Flags',
  'Wireshark 过滤器',
] as const
type Lab = (typeof labs)[number]
interface KnowledgeArticle {
  title: string
  lab: Lab
  text: string
  example: string
  scenario?: Partial<Scenario>
}

const topics: { group: string; articles: KnowledgeArticle[] }[] = [
  {
    group: '协议分层',
    articles: [
      {
        title: 'OSI 七层模型',
        lab: 'HTTP 交互',
        text: '从物理层向上依次是物理、数据链路、网络、传输、会话、表示、应用。分层便于把线缆信号、同网段交付、跨网络选路和应用语义分别讨论。',
        example:
          '在 HTTP 抓包中，从外到内可以看到 Ethernet 帧、IP 包、TCP 段和 HTTP 消息。普通 PCAP 通常不记录物理信号。',
      },
      {
        title: 'TCP/IP 模型',
        lab: 'TCP 握手',
        text: '链路层负责一跳内的交付，网际层使用 IP 寻址，传输层用 TCP 或 UDP 把数据交给应用。上层消息可能跨多个传输层报文。',
        example: '把构造器的 MSS 降到 32，再看一个 HTTP 请求如何分成多段。',
        scenario: { mss: 32 },
      },
      {
        title: 'MAC 地址',
        lab: 'Wireshark 过滤器',
        text: '常见以太网 MAC 地址长 48 位，标识当前链路上的接口。路由器转发时通常重写链路层源和目的地址。',
        example: 'ARP 请求的以太网目的地址为 ff:ff:ff:ff:ff:ff，同网段设备都能收到这条广播。',
        scenario: { protocol: 'arp' },
      },
      {
        title: 'VLAN',
        lab: '十六进制与 ASCII',
        text: '802.1Q 在以太网帧中加入四字节标签，包含 3 位优先级、1 位丢弃资格及 12 位 VLAN ID。',
        example: 'VLAN 20、优先级 0 的标签为 81 00 00 14，位于源 MAC 之后。',
        scenario: { vlan: 20 },
      },
      {
        title: 'MTU 与 MSS',
        lab: 'Seq 与 Ack',
        text: 'MTU 限制链路可承载的网络层包大小。MSS 限制单个 TCP 段的数据字节数。TCP 选项与 IPv6 头会占用更多空间。',
        example: 'MTU 1500 字节减去 20 字节 IPv4 头和 20 字节普通 TCP 头，剩余 1460 字节。',
        scenario: { mss: 40 },
      },
    ],
  },
  {
    group: '地址与路由',
    articles: [
      {
        title: 'IP 地址',
        lab: '子网与 IP 转换',
        text: 'IPv4 是 32 位地址，按四个十进制字节书写。IPv6 是 128 位地址，用十六进制分组书写，连续零组可用双冒号压缩一次。',
        example: '192.0.2.10 和 2001:db8::10 都属于文档示例网段。切换到 IPv6 时要同时调整两端。',
        scenario: { client_ip: '2001:db8::1', server_ip: '2001:db8::10' },
      },
      {
        title: '子网掩码',
        lab: '子网与 IP 转换',
        text: '掩码的高位连续为 1。把 IPv4 地址和掩码按位与，可计算网络地址。',
        example: '192.0.2.130 与 255.255.255.192 按位与，得到网络地址 192.0.2.128。',
      },
      {
        title: 'CIDR',
        lab: '子网与 IP 转换',
        text: '斜线后的前缀长度指定网络位数。IPv4 的 /26 固定 26 位，还剩 6 位，共 64 个地址。',
        example: '/31 用于点到点链路时两端地址都可用。/32 指向单个地址。',
      },
      {
        title: '默认网关',
        lab: 'Wireshark 过滤器',
        text: '网关是通往其他网络的下一跳。主机先查路由表，缺少更具体路由时使用默认路由。',
        example: '同一局域网里，主机通过 ARP 查询 IPv4 网关的 MAC，再把跨网段的帧交给它。',
        scenario: { protocol: 'arp' },
      },
      {
        title: 'TTL 与 Hop Limit',
        lab: 'Wireshark 过滤器',
        text: '路由器每转发一次通常将 IPv4 的 TTL 或 IPv6 的 Hop Limit 减一。计数耗尽会导致丢弃，可返回 ICMP 超时消息。',
        example: '把 TTL 设置成 1，观察 IP 首部与校验和。离线构造只表现起始帧。',
        scenario: { ttl: 1 },
      },
      {
        title: 'NAT',
        lab: 'Wireshark 过滤器',
        text: '网络地址转换会改写源或目的地址。端口复用还能改写端口，分配会话映射，便于返回流量匹配原主机。',
        example: '对照网关内外两侧抓包时，要结合时间、载荷和映射表关联会话。',
      },
      {
        title: 'DNS',
        lab: 'Wireshark 过滤器',
        text: 'DNS 查询把域名、记录类型等发给解析服务。A 记录携带 IPv4 地址，AAAA 记录携带 IPv6 地址。',
        example: '在查询与应答里对照事务 ID、QR 位和 Answer 区。此例将 example.test 映射到 203.0.113.10。',
        scenario: { protocol: 'dns' },
      },
    ],
  },
  {
    group: '传输与应用',
    articles: [
      {
        title: 'TCP 三次握手',
        lab: 'TCP 握手',
        text: 'TCP 双方分别同步初始序列号。客户端发 SYN，服务端以 SYN 和 ACK 确认，客户端再发送 ACK 使连接建立。',
        example: '初始序列号分别为 1000 与 5000，握手完成后下一对序号为 1001 与 5001。',
        scenario: { protocol: 'tcp', tcp_mode: 'handshake', client_isn: 1000, server_isn: 5000 },
      },
      {
        title: 'TCP 四次挥手',
        lab: 'TCP Flags',
        text: '正常关闭时两个方向各发送一个 FIN，并各自得到确认。被动关闭的一侧可以把 ACK 合并进自己的 FIN。',
        example: '短 HTTP 示例最后三帧依次是 FIN/ACK、FIN/ACK、ACK。它们完成了两个方向的关闭与确认。',
      },
      {
        title: 'Seq 和 Ack',
        lab: 'Seq 与 Ack',
        text: 'Seq 是本段首字节序号。累计 Ack 表示下一次希望收到的连续字节序号。SYN 和 FIN 各占一个序号，纯 ACK 占零个。',
        example: 'Seq 为 1001，发送“你好”占 6 个 UTF-8 字节，全部按序收到时对方确认号为 1007。',
      },
      {
        title: 'UDP',
        lab: '十六进制与 ASCII',
        text: 'UDP 按数据报传输，首部为 8 字节，包含两端端口、长度和校验和。每次发送保留一条消息的边界。',
        example: 'ping 载荷 4 字节，加上首部后 UDP 长度为 12。',
        scenario: { protocol: 'udp', request_body: 'ping', response_body: 'pong' },
      },
      {
        title: '常见端口',
        lab: 'Wireshark 过滤器',
        text: '常用约定有 SSH 22、DNS 53、HTTP 80、HTTPS 443、Modbus TCP 502、MQTT 1883。DNS 可使用 UDP 或 TCP。',
        example: '端口只是协议线索。HTTP 明文即使放到 443 端口也不会自动获得 TLS 封装。',
      },
      {
        title: 'HTTP 状态码',
        lab: 'HTTP 交互',
        text: '1xx 表示临时信息，2xx 表示成功，3xx 表示重定向等后续处理，4xx 指示客户端请求相关问题，5xx 指示服务端错误。',
        example:
          '200 表示成功，401 要求认证，403 表示拒绝，404 表示资源未找到。状态码 404 的会话仍可完整通过结构校验。',
        scenario: { url: '/missing', response_status: 404, response_body: 'Not Found' },
      },
      {
        title: 'Content-Length',
        lab: 'HTTP Header',
        text: 'Content-Length 用十进制字节数描述消息正文的长度，首部和分隔空行不计入正文。HEAD 响应可声明相应 GET 的长度而省略正文。',
        example: 'UTF-8 文本“你好”长 6 字节。修改文本后可比较首部声明和实际长度。',
        scenario: { response_body: '你好' },
      },
      {
        title: 'Chunked Transfer',
        lab: 'HTTP Header',
        text: 'HTTP/1.1 分块传输使用十六进制块长度和 CRLF 分隔每块。零长度块标记结束，之后可带尾部字段。',
        example: '自动模式下写入 Transfer-Encoding: chunked，构造器会生成分块边界并移除 Content-Length。',
        scenario: { response_headers: 'Transfer-Encoding: chunked', response_body: 'hello' },
      },
      {
        title: 'Wireshark 过滤器',
        lab: 'Wireshark 过滤器',
        text: '显示过滤器用于筛选已经捕获的数据帧。可以同时指定协议、地址、端口和字段值。捕获过滤器使用另一套语法。',
        example:
          'tcp.flags.syn == 1 && tcp.flags.ack == 0 筛选初始 SYN。http.response.code == 404 筛选 404 响应。',
      },
    ],
  },
]

function Result({ values }: { values: [string, string | number][] }) {
  return (
    <dl className="lab-result" aria-live="polite">
      {values.map(([label, value], i) => (
        <div key={i}>
          <dt className="muted">{label}</dt>
          <dd>
            <code>{value}</code>
          </dd>
        </div>
      ))}
    </dl>
  )
}

function Sequence({ http }: { http: boolean }) {
  const messages = http
    ? ['GET / HTTP/1.1', 'HTTP/1.1 200 OK', 'ACK']
    : ['SYN · Seq 1000', 'SYN, ACK · Seq 5000 · Ack 1001', 'ACK · Seq 1001 · Ack 5001']
  const tips = http
    ? ['客户端发送请求行和 Host。', '服务端返回状态码、首部和正文。', '客户端确认收到响应字节。']
    : [
        'SYN 消耗一个序号。',
        '服务端确认客户端的 SYN，并发送自己的 SYN。',
        '客户端确认服务端的 SYN，握手完成。',
      ]
  const [step, setStep] = useState(0)
  const [playing, setPlaying] = useState(false)
  useEffect(() => {
    if (!playing) return
    const timer = setTimeout(() => {
      if (step === messages.length - 1) setPlaying(false)
      else setStep(step + 1)
    }, 1450)
    return () => clearTimeout(timer)
  }, [playing, step, messages.length])
  return (
    <>
      <div className="sequence">
        <div className="sequence-hosts">
          <span>客户端</span>
          <span>服务端</span>
        </div>
        {messages.map((text, i) => (
          <button
            className={'sequence-line' + (i % 2 ? ' reverse' : '')}
            key={i}
            aria-current={step === i}
            onClick={() => {
              setStep(i)
              setPlaying(false)
            }}
          >
            {text}
          </button>
        ))}
      </div>
      <div className="row">
        <button
          className="btn primary"
          onClick={() => {
            if (!playing && step === messages.length - 1) setStep(0)
            setPlaying(!playing)
          }}
        >
          {playing ? <Pause /> : <Play />}
          {playing ? '暂停' : '播放'}
        </button>
        <button
          className="btn"
          onClick={() => {
            setPlaying(false)
            setStep((step + 1) % messages.length)
          }}
        >
          <StepForward />
          下一步
        </button>
        <button
          className="btn"
          onClick={() => {
            setPlaying(false)
            setStep(0)
          }}
        >
          <RotateCcw />
          重置
        </button>
      </div>
      <p aria-live="polite">
        {step + 1} / {messages.length}　{tips[step]}
      </p>
    </>
  )
}

function SequenceMath() {
  const [seq, setSeq] = useState('1001')
  const [body, setBody] = useState('你好')
  const [syn, setSyn] = useState(false)
  const [fin, setFin] = useState(false)
  const size = new TextEncoder().encode(body).length
  const next = Number(seq) + size + Number(syn) + Number(fin)
  return (
    <>
      <label className="field">
        起始 Seq
        <input inputMode="numeric" value={seq} onChange={(e) => setSeq(e.target.value)} />
      </label>
      <label className="field">
        TCP 载荷（UTF-8）
        <textarea value={body} onChange={(e) => setBody(e.target.value)} />
      </label>
      <div className="row">
        <label className="check-row">
          <input type="checkbox" checked={syn} onChange={(e) => setSyn(e.target.checked)} />
          SYN
        </label>
        <label className="check-row">
          <input type="checkbox" checked={fin} onChange={(e) => setFin(e.target.checked)} />
          FIN
        </label>
      </div>
      {/^[0-9]+$/.test(seq) && Number(seq) <= 4294967295 ? (
        <Result
          values={[
            ['载荷字节', size],
            ['消耗序号', next - Number(seq)],
            ['下一确认号', next % 2 ** 32],
          ]}
        />
      ) : (
        <Failure error="Seq 需要 0 到 4294967295 之间的整数" />
      )}
    </>
  )
}

function ipv4(input: string) {
  const parts = input.split('.')
  if (parts.length !== 4 || parts.some((p) => !/^(0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255))
    throw new Error('请填写有效的 IPv4 地址')
  return parts.reduce((sum, p) => sum * 256 + Number(p), 0)
}
function address(value: number) {
  return [24, 16, 8, 0].map((shift) => (value >>> shift) & 255).join('.')
}
export function ipv6Info(input: string, bits: string): [string, string][] {
  if (!/^[0-9]{1,3}$/.test(bits) || Number(bits) > 128) throw new Error('IPv6 前缀长度应在 0 到 128 之间')
  if (!/^[a-f0-9:.]{2,45}$/i.test(input) || !input.includes(':')) throw new Error('请填写有效的 IPv6 地址')
  // Parsing a bracketed address canonicalizes it without performing any network request.
  let canonical: string
  try {
    canonical = new URL('http://[' + input + ']/').hostname.slice(1, -1)
  } catch {
    throw new Error('请填写有效的 IPv6 地址')
  }
  const [a, b] = canonical.split('::')
  const head = a ? a.split(':') : [],
    tail = b ? b.split(':') : []
  const words = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail].map((s) =>
    s.padStart(4, '0'),
  )
  const full = words.join(':')
  const number = BigInt('0x' + words.join(''))
  const size = 1n << BigInt(128 - Number(bits)),
    network = (number / size) * size
  const format = (n: bigint) =>
    new URL('http://[' + n.toString(16).padStart(32, '0').match(/.{4}/g)!.join(':') + ']/').hostname.slice(
      1,
      -1,
    )
  return [
    ['压缩地址', canonical],
    ['完整地址', full],
    ['无符号整数', number.toString()],
    ['网络前缀', format(network) + '/' + Number(bits)],
    ['地址范围', format(network) + ' – ' + format(network + size - 1n)],
    ['地址总数', size.toString()],
  ]
}
function Subnet() {
  const [v6, setV6] = useState(false)
  const [address6, setAddress6] = useState('2001:db8::1')
  const [bits6, setBits6] = useState('64')
  const [input, setInput] = useState('192.0.2.130')
  const [bits, setBits] = useState('26')
  let result
  try {
    if (v6) result = <Result values={ipv6Info(address6, bits6)} />
    else {
      const value = /^\d+$/.test(input) ? Number(input) : ipv4(input)
      if (value > 4294967295) throw new Error('IPv4 整数应在 0 到 4294967295 之间')
      if (!/^\d+$/.test(bits) || Number(bits) > 32) throw new Error('前缀长度应在 0 到 32 之间')
      const size = 2 ** (32 - Number(bits))
      const network = Math.floor(value / size) * size
      const end = network + size - 1
      const reserved = size > 2 ? 1 : 0
      result = (
        <Result
          values={[
            ['IPv4 地址', address(value)],
            ['无符号整数', value],
            ['二进制', value.toString(2).padStart(32, '0').match(/.{8}/g)!.join(' ')],
            ['子网掩码', address(2 ** 32 - size)],
            ['网络前缀', address(network) + '/' + Number(bits)],
            ['广播地址', size > 2 ? address(end) : '无专用广播地址'],
            ['可用范围', address(network + reserved) + ' – ' + address(end - reserved)],
            ['可用地址数', size - 2 * reserved],
          ]}
        />
      )
    }
  } catch (e) {
    result = <Failure error={e} />
  }
  return (
    <>
      <div className="segments row" role="group" aria-label="地址类型">
        <button type="button" aria-pressed={!v6} onClick={() => setV6(false)}>
          IPv4
        </button>
        <button type="button" aria-pressed={v6} onClick={() => setV6(true)}>
          IPv6
        </button>
      </div>
      {v6 ? (
        <div className="extra-pair">
          <label className="field">
            IPv6 地址
            <input value={address6} onChange={(e) => setAddress6(e.target.value.trim())} />
          </label>
          <label className="field">
            IPv6 前缀长度
            <input value={bits6} onChange={(e) => setBits6(e.target.value)} />
          </label>
        </div>
      ) : (
        <div className="extra-pair">
          <label className="field">
            IPv4 或十进制整数
            <input value={input} onChange={(e) => setInput(e.target.value.trim())} />
          </label>
          <label className="field">
            CIDR 前缀长度
            <input value={bits} onChange={(e) => setBits(e.target.value)} />
          </label>
        </div>
      )}
      {result}
      <p className="muted">
        {v6 ? 'IPv6 没有广播地址，地址数按整个前缀计算。' : '/31 按点到点链路计算，/32 按单主机计算。'}
      </p>
    </>
  )
}

function HexText() {
  const [direction, setDirection] = useState('文本转十六进制')
  const [value, setValue] = useState('HTTP/1.1')
  const bytes = new TextEncoder().encode(value)
  const hex = value.replace(/\s+/g, '')
  const valid = /^(?:[\da-fA-F]{2})*$/.test(hex)
  const fromHex = direction === '十六进制转文本'
  const data = fromHex ? Uint8Array.from(hex.match(/.{2}/g) || [], (code) => parseInt(code, 16)) : bytes
  const ascii = Array.from(data, (b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.')).join('')
  const converted = Array.from(data, (b) => b.toString(16).padStart(2, '0')).join(' ')
  return (
    <>
      <Tabs
        items={['文本转十六进制', '十六进制转文本']}
        value={direction}
        change={(d) => {
          if (d !== direction) setValue(fromHex ? (valid ? new TextDecoder().decode(data) : '') : converted)
          setDirection(d)
        }}
      />
      <label className="field">
        {fromHex ? '十六进制字节' : '原始文本'}
        <textarea maxLength={65536} value={value} onChange={(e) => setValue(e.target.value)} />
      </label>
      {fromHex && !valid ? (
        <Failure error="请成对输入 00 至 FF 的十六进制字节" />
      ) : (
        <Result
          values={[
            ['字节数', data.length],
            ['ASCII', ascii],
            fromHex ? ['UTF-8', new TextDecoder().decode(data)] : ['十六进制', converted],
          ]}
        />
      )}
    </>
  )
}

function Headers() {
  const [value, setValue] = useState('HTTP/1.1 200 OK\nContent-Type: text/plain\nContent-Length: 6\n\n你好')
  const boundary = /\r?\n\r?\n/.exec(value)
  const body = boundary ? value.slice(boundary.index + boundary[0].length) : ''
  const lines = value.slice(0, boundary?.index).split(/\r?\n/)
  const start = lines.shift() || '—'
  const fields = lines.map((line) => {
    const i = line.indexOf(':')
    return i <= 0 ? ['格式错误', line] : [line.slice(0, i), line.slice(i + 1).trim()]
  }) as [string, string][]
  const length = new TextEncoder().encode(body).length
  const declared = fields.find(([name]) => name.toLowerCase() === 'content-length')?.[1]
  return (
    <>
      <label className="field">
        HTTP 消息
        <textarea className="mono" rows={7} value={value} onChange={(e) => setValue(e.target.value)} />
      </label>
      <Result
        values={[
          ['起始行', start],
          ...fields,
          ['正文 UTF-8 字节', length],
          [
            '长度核对',
            declared === undefined
              ? '未声明 Content-Length'
              : String(length) === declared
                ? '一致'
                : '长度不匹配',
          ],
        ]}
      />
      {!boundary && <p className="muted">请用一个空行分隔首部与正文。</p>}
    </>
  )
}

function Flags() {
  const names = [
    'FIN 结束',
    'SYN 同步',
    'RST 重置',
    'PSH 推送',
    'ACK 确认',
    'URG 紧急',
    'ECE 拥塞回显',
    'CWR 窗口已缩小',
    'NS 随机数和（历史实验位）',
  ]
  const [mask, setMask] = useState(18)
  return (
    <>
      <div className="extra-pair">
        {names.map((name, i) => (
          <label className="check-row" key={name}>
            <input type="checkbox" checked={!!(mask & (1 << i))} onChange={() => setMask(mask ^ (1 << i))} />
            {name}
          </label>
        ))}
      </div>
      <Result
        values={[
          [
            '标志组合',
            names
              .filter((_, i) => mask & (1 << i))
              .map((n) => n.split(' ')[0])
              .join(' + ') || '空',
          ],
          ['十六进制', '0x' + mask.toString(16).padStart(3, '0')],
          ['二进制', mask.toString(2).padStart(9, '0')],
        ]}
      />
      {(mask & 3) === 3 && <p className="muted">SYN 和 FIN 同时置位，常规连接状态机不会使用这一组合。</p>}
    </>
  )
}

function Filter() {
  const [protocol, setProtocol] = useState('tcp')
  const [ip, setIP] = useState('203.0.113.10')
  const [port, setPort] = useState('80')
  const [copied, setCopied] = useState('')
  const hasPort = ['tcp', 'udp', 'http'].includes(protocol)
  const conditions = [protocol]
  let error = ''
  try {
    if (ip) {
      if (ip.includes(':')) {
        if (!/^[0-9a-fA-F:.]+$/.test(ip)) throw new Error()
        new URL('http://[' + ip + ']/')
        conditions.push('ipv6.addr == ' + ip)
      } else {
        ipv4(ip)
        conditions.push('ip.addr == ' + ip)
      }
    }
  } catch {
    error = '请填写有效的 IPv4 或 IPv6 地址'
  }
  if (
    ip &&
    !error &&
    ((protocol === 'icmp' && ip.includes(':')) || (protocol === 'icmpv6' && !ip.includes(':')))
  ) {
    error = 'ICMP 需要 IPv4，ICMPv6 需要 IPv6。也可清空地址，仅按协议筛选。'
  }
  if (hasPort && port) {
    if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535) error = '端口范围为 1 至 65535'
    conditions.push((protocol === 'udp' ? 'udp' : 'tcp') + '.port == ' + Number(port))
  }
  const expression = conditions.join(' && ')
  return (
    <>
      <div className="extra-pair">
        <label className="field">
          协议
          <select value={protocol} onChange={(e) => setProtocol(e.target.value)}>
            {['tcp', 'udp', 'http', 'icmp', 'icmpv6', 'dns'].map((p) => (
              <option key={p}>{p}</option>
            ))}
          </select>
        </label>
        {hasPort && (
          <label className="field">
            端口（可选）
            <input value={port} onChange={(e) => setPort(e.target.value)} />
          </label>
        )}
      </div>
      <label className="field">
        任一端 IP（可选）
        <input value={ip} onChange={(e) => setIP(e.target.value.trim())} />
      </label>
      {error ? (
        <Failure error={error} />
      ) : (
        <>
          <Result values={[['显示过滤器', expression]]} />
          <label className="field sr-only" htmlFor="generated-filter">
            可复制的过滤器文本
          </label>
          <input
            id="generated-filter"
            className="mono filter-copy-value"
            value={expression}
            readOnly
            aria-label="可复制的 Wireshark 过滤器"
          />
          <div className="row">
            <button
              className="btn"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(expression)
                  setCopied(expression)
                } catch {
                  setCopied('error')
                }
              }}
            >
              {copied === expression ? '已复制' : '复制过滤器'}
            </button>
            {copied === 'error' && <span className="muted">剪贴板不可用，请选中上方文本后复制。</span>}
          </div>
        </>
      )}
    </>
  )
}

export function LabPanel({ lab }: { lab: Lab }) {
  switch (lab) {
    case 'TCP 握手':
      return <Sequence http={false} />
    case 'HTTP 交互':
      return <Sequence http />
    case 'Seq 与 Ack':
      return <SequenceMath />
    case '子网与 IP 转换':
      return <Subnet />
    case '十六进制与 ASCII':
      return <HexText />
    case 'HTTP Header':
      return <Headers />
    case 'TCP Flags':
      return <Flags />
    case 'Wireshark 过滤器':
      return <Filter />
  }
}

export default function Knowledge() {
  const [article, setArticle] = useState(topics[2].articles[0])
  const [lab, setLab] = useState<Lab>(article.lab)
  const [search, setSearch] = useState('')
  const matches = topics
    .map((group) => ({
      ...group,
      articles: group.articles.filter((item) =>
        (item.title + ' ' + item.text + ' ' + item.example)
          .toLowerCase()
          .includes(search.toLowerCase().trim()),
      ),
    }))
    .filter((group) => group.articles.length)
  return (
    <div className="page knowledge">
      <header className="page-header">
        <h1>网络知识库</h1>
        <Link
          className="btn primary"
          to="/builder"
          state={{
            fromKnowledge: true,
            scenario: article.scenario || { protocol: 'http' },
            name: article.title,
          }}
        >
          构造示例
          <ArrowRight />
        </Link>
      </header>
      <div className="knowledge-grid">
        <aside className="panel panel-body stack knowledge-topics">
          <input
            type="search"
            aria-label="搜索知识点"
            placeholder="搜索知识点"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          {!matches.length && <p className="empty">未找到相关知识点</p>}
          {matches.map((group) => (
            <div key={group.group} className="stack knowledge-topics-group">
              <span className="muted">{group.group}</span>
              {group.articles.map((item) => (
                <button
                  key={item.title}
                  aria-pressed={item === article}
                  onClick={() => {
                    setArticle(item)
                    setLab(item.lab)
                  }}
                >
                  {item.title}
                  <ChevronRight size={16} />
                </button>
              ))}
            </div>
          ))}
        </aside>
        <div className="stack">
          <article className="panel">
            <header className="panel-header">
              <h2>{article.title}</h2>
            </header>
            <div className="panel-body knowledge-article">
              <p>{article.text}</p>
              <p>{article.example}</p>
            </div>
          </article>
          <section className="panel">
            <header className="panel-header">
              <h2>交互实验</h2>
              <select aria-label="选择交互实验" value={lab} onChange={(e) => setLab(e.target.value as Lab)}>
                {labs.map((name) => (
                  <option key={name}>{name}</option>
                ))}
              </select>
            </header>
            <div className="panel-body stack">
              <LabPanel key={lab} lab={lab} />
            </div>
          </section>
        </div>
      </div>
    </div>
  )
}
