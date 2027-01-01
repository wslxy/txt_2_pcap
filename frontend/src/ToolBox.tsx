import { useEffect, useMemo, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { ArrowLeftRight, ArrowRight, Copy, SlidersHorizontal } from 'lucide-react'
import { LabPanel } from './Knowledge'
import { makeDraftLink, readToolLink } from './handoff'
import { defaults } from './model'
import { Failure, ImportFile } from './ui'
import {
  bytesHex,
  clock,
  differences,
  diffKinds,
  formats,
  transcode,
  units,
  type Charset,
  type Format,
  type LineMode,
  type TimeUnit,
} from './toolTransforms'
import './toolbox.css'

const tools = [
  '编码转换',
  'JSON',
  '时间戳',
  '差异对比',
  '文件信息',
  '子网与 IP 转换',
  'HTTP Header',
  'Seq 与 Ack',
  'TCP Flags',
  'Wireshark 过滤器',
] as const
type Tool = (typeof tools)[number]
function attempt<T>(operation: () => T) {
  try {
    return { value: operation() }
  } catch (error) {
    return { error: error as Error }
  }
}
function CopyText({ value }: { value: string }) {
  const [result, set] = useState('')
  useEffect(() => set(''), [value])
  async function copy() {
    try {
      await navigator.clipboard.writeText(value)
      set('已复制')
    } catch {
      set('请手动选中内容复制')
    }
  }
  return (
    <div className="row compact">
      <button type="button" className="btn small" disabled={!value} onClick={copy}>
        <Copy />
        复制结果
      </button>
      <small role="status">{result}</small>
    </div>
  )
}

function ToBuilder({ bytes, projectId }: { bytes: Uint8Array; projectId: string }) {
  const navigate = useNavigate()
  return (
    <button
      type="button"
      className="btn small"
      disabled={!bytes.length || bytes.length > 262144}
      onClick={() => {
        let body = '',
          hex: string | null = null
        try {
          body = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
          if (/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(body)) throw Error()
        } catch {
          body = ''
          hex = bytesHex(bytes)
        }
        const state = makeDraftLink(
          projectId,
          { ...defaults, protocol: 'tcp', request_body: body, request_hex: hex, response_body: '' },
          '工具箱 TCP 载荷',
        )
        navigate('/builder', { state })
      }}
    >
      <SlidersHorizontal />
      作为 TCP 载荷编辑
    </button>
  )
}
function Codec({ projectId, hex }: { projectId: string; hex?: string }) {
  const [from, setFrom] = useState<Format>(hex == null ? '文本' : 'HEX')
  const [to, setTo] = useState<Format>(hex == null ? 'HEX' : '文本')
  const [encoding, setEncoding] = useState<Charset>('UTF-8')
  const [lines, setLines] = useState<LineMode>('保留')
  const [input, setInput] = useState(hex ?? '')
  const { value, error } = useMemo(
    () => attempt(() => (input ? transcode(input, from, to, encoding, lines) : undefined)),
    [input, from, to, encoding, lines],
  )
  return (
    <>
      <div className="tool-options">
        <label className="field">
          输入类型
          <select value={from} onChange={(e) => setFrom(e.target.value as Format)}>
            {formats.map((i) => (
              <option key={i}>{i}</option>
            ))}
          </select>
        </label>
        <button
          type="button"
          className="icon-btn"
          title="交换格式并使用结果"
          disabled={!value && !!input}
          onClick={() => {
            setFrom(to)
            setTo(from)
            setInput(value?.output || '')
            setLines('保留')
          }}
        >
          <ArrowLeftRight />
        </button>
        <label className="field">
          输出类型
          <select value={to} onChange={(e) => setTo(e.target.value as Format)}>
            {formats.map((i) => (
              <option key={i}>{i}</option>
            ))}
          </select>
        </label>
        <label className="field">
          字符集
          <select value={encoding} onChange={(e) => setEncoding(e.target.value as Charset)}>
            <option>UTF-8</option>
            <option>GBK</option>
          </select>
        </label>
        <label className="field">
          换行符
          <select value={lines} onChange={(e) => setLines(e.target.value as LineMode)}>
            <option>保留</option>
            <option>LF</option>
            <option>CRLF</option>
          </select>
        </label>
      </div>
      <label className="field">
        转换输入
        <textarea
          className="mono"
          aria-label="转换输入"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          rows={6}
          placeholder="在这里粘贴内容"
          spellCheck={false}
          onPaste={(e) => {
            const el = e.currentTarget
            if (el.selectionStart === 0 && el.selectionEnd === el.value.length) {
              e.preventDefault()
              setInput(e.clipboardData.getData('text/plain'))
            }
          }}
        />
      </label>
      <Failure error={error} />
      <div className="row tool-actions">
        <strong>{value?.bytes.length ?? 0} 字节</strong>
        <button type="button" className="link" onClick={() => setInput('')} disabled={!input}>
          清空
        </button>
        <CopyText value={value?.output || ''} />
        {value && <ToBuilder bytes={value.bytes} projectId={projectId} />}
      </div>
      <label className="field">
        转换结果
        <textarea
          aria-label="转换结果"
          className="mono"
          value={value?.output ?? ''}
          readOnly
          rows={6}
          placeholder="转换结果将显示在这里"
        />
      </label>
      <small className="muted">
        字符集决定文本和字节的转换方式。URL 按组件编码，保留加号语义。最多处理 262144
        字节。送往构造器时使用实际字节，HTTP 原文请用「快速转换」。
      </small>
    </>
  )
}

// Retain all original number and string tokens, including 64-bit integer identifiers.
export function jsonText(input: string, pretty: boolean) {
  if (!input) return ''
  if (input.length > 262144) throw new Error('JSON 输入最多 262144 个字符。')
  try {
    JSON.parse(input)
  } catch {
    throw new Error('JSON 格式无效，请检查双引号、逗号和括号。')
  }
  const tokens = input.match(/"(?:[^"\\]|\\.)*"|[\[\]{},:]|[^\s\[\]{},:"]+/g) ?? []
  if (!pretty) return tokens.join('')
  let depth = 0,
    out = ''
  for (const [i, t] of tokens.entries()) {
    if (t === '}' || t === ']') {
      depth--
      if (!['{', '['].includes(tokens[i - 1])) out += '\n' + '  '.repeat(depth)
    }
    out += t
    if (t === ':') out += ' '
    if (t === '{' || t === '[') {
      if (++depth > 64) throw new Error('格式化最多支持 64 层嵌套。')
      if (!['}', ']'].includes(tokens[i + 1])) out += '\n' + '  '.repeat(depth)
    }
    if (t === ',') out += '\n' + '  '.repeat(depth)
    if (out.length > 1048576) throw new Error('格式化后的 JSON 过大，请改用压缩模式。')
  }
  return out
}
function JsonPanel({ projectId }: { projectId: string }) {
  const [input, setInput] = useState(''),
    [pretty, setPretty] = useState(true)
  const { value, error } = useMemo(() => attempt(() => jsonText(input, pretty)), [input, pretty])
  const bytes = new TextEncoder().encode(value ?? '')
  return (
    <>
      <div className="row">
        <button
          className={'btn small ' + (pretty ? 'primary' : '')}
          aria-pressed={pretty}
          onClick={() => setPretty(true)}
        >
          格式化
        </button>
        <button
          className={'btn small ' + (!pretty ? 'primary' : '')}
          aria-pressed={!pretty}
          onClick={() => setPretty(false)}
        >
          压缩
        </button>
      </div>
      <label className="field">
        JSON 原文
        <textarea
          className="mono"
          rows={6}
          value={input}
          spellCheck={false}
          onChange={(e) => setInput(e.target.value)}
        />
      </label>
      <Failure error={error} />
      <div className="row">
        <strong>{bytes.length} 字节</strong>
        <CopyText value={value ?? ''} />
        <ToBuilder bytes={bytes} projectId={projectId} />
      </div>
      <label className="field">
        JSON 结果
        <textarea className="mono" rows={9} value={value ?? ''} readOnly />
      </label>
    </>
  )
}
function TimePanel() {
  const [unit, setUnit] = useState<TimeUnit>('毫秒'),
    [text, setText] = useState(() => String(Date.now()))
  const { value, error } = attempt(() => clock(text, unit))
  return (
    <>
      <div className="form-grid">
        <label className="field">
          时间输入
          <input value={text} onChange={(e) => setText(e.target.value)} />
        </label>
        <label className="field">
          时间单位
          <select value={unit} onChange={(e) => setUnit(e.target.value as TimeUnit)}>
            {units.map((u) => (
              <option key={u}>{u}</option>
            ))}
          </select>
        </label>
      </div>
      <div className="row">
        <button
          type="button"
          className="btn small"
          onClick={() => {
            setUnit('毫秒')
            setText(String(Date.now()))
          }}
        >
          用当前时间
        </button>
        <small className="muted">Unix 时间从 1970-01-01 00:00:00 UTC 开始。</small>
      </div>
      <Failure error={error} />
      {value && (
        <dl className="lab-result">
          {Object.entries(value).map(([key, val]) => (
            <div key={key}>
              <dt>{key}</dt>
              <dd>
                <code>{val}</code>
              </dd>
            </div>
          ))}
        </dl>
      )}
    </>
  )
}
function Compare() {
  const [a, setA] = useState(''),
    [b, setB] = useState(''),
    [mode, setMode] = useState<(typeof diffKinds)[number]>('文本')
  const { value, error } = useMemo(() => attempt(() => differences(a, b, mode)), [a, b, mode])
  return (
    <>
      <label className="field">
        对比方式
        <select value={mode} onChange={(e) => setMode(e.target.value as typeof mode)}>
          {diffKinds.map((kind) => (
            <option key={kind}>{kind}</option>
          ))}
        </select>
      </label>
      <div className="form-grid">
        <label className="field">
          原文 A
          <textarea
            className="mono"
            rows={8}
            value={a}
            spellCheck={false}
            onChange={(e) => setA(e.target.value)}
          />
        </label>
        <label className="field">
          对照 B
          <textarea
            className="mono"
            rows={8}
            value={b}
            spellCheck={false}
            onChange={(e) => setB(e.target.value)}
          />
        </label>
      </div>
      <small className="muted">
        {mode === 'HTTP 字段'
          ? '比较起始行与首部。忽略字段名大小写和不同字段顺序，保留同名字段顺序，正文另用文本对比。'
          : mode === 'HEX'
            ? '按同一字节偏移比较，从零开始。'
            : '按相同行号比较，插入或删除行会影响后续对齐。'}
      </small>
      <Failure error={error} />
      {value && !!(a || b) && (
        <>
          <strong role="status">
            {value.count
              ? '共 ' + value.count + ' 处差异' + (value.count > 100 ? '，显示前 100 处' : '')
              : '内容一致'}
          </strong>
          {!!value.rows.length && (
            <table className="tool-diff">
              <thead>
                <tr>
                  <th>位置</th>
                  <th>原文 A</th>
                  <th>对照 B</th>
                </tr>
              </thead>
              <tbody>
                {value.rows.map((row, i) => (
                  <tr key={i}>
                    {row.map((cell, j) => (
                      <td key={j}>
                        <code>{cell ?? '（缺失）'}</code>
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </>
  )
}
function FileInfo() {
  const [info, setInfo] = useState<Record<string, string>>(),
    [error, setError] = useState<Error>(),
    [busy, setBusy] = useState(false)
  async function inspect(file: File) {
    setInfo(undefined)
    setError(undefined)
    setBusy(true)
    try {
      if (file.size > 100 * 1024 * 1024) throw new Error('单次计算 SHA-256 的文件最大 100 MiB。')
      const bytes = await file.arrayBuffer()
      const magic = bytesHex(new Uint8Array(bytes, 0, Math.min(file.size, 4)))
      const kind =
        magic === '0a0d0d0a'
          ? 'PCAPNG'
          : ['a1b2c3d4', 'd4c3b2a1', 'a1b23c4d', '4d3cb2a1'].includes(magic)
            ? 'PCAP'
            : magic === '504b0304'
              ? 'ZIP'
              : '其他'
      const hash = bytesHex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)))
      setInfo({
        文件名: file.name,
        字节数: file.size.toLocaleString(),
        格式提示: kind,
        文件头: magic || '空文件',
        'SHA-256': hash,
      })
    } catch (reason) {
      setError(reason instanceof Error ? reason : new Error('无法读取文件。'))
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <div className="row">
        <ImportFile accept="*/*" onSelect={inspect} disabled={busy}>
          {busy ? '计算中…' : '选择本地文件'}
        </ImportFile>
        <small className="muted">最多 100 MiB。按文件头提示格式，验证协议请使用 PCAP 验证。</small>
      </div>
      <Failure error={error} />
      {info && (
        <>
          <dl className="lab-result">
            {Object.entries(info).map(([key, val]) => (
              <div key={key}>
                <dt>{key}</dt>
                <dd>
                  <code>{val}</code>
                </dd>
              </div>
            ))}
          </dl>
          <CopyText value={info['SHA-256']} />
        </>
      )}
    </>
  )
}
export default function ToolBox({ projectId }: { projectId: string }) {
  const { state } = useLocation()
  const [hex] = useState(() => (state?.toolId ? readToolLink(projectId, state.toolId) : undefined))
  const [tool, setTool] = useState<Tool>('编码转换')
  return (
    <div className="page toolbox">
      <header className="page-header">
        <h1>离线工具箱</h1>
        <div className="row">
          <Link className="link" to="/validate?tools=1">
            抓包拆分与合并
            <ArrowRight />
          </Link>
          <Link className="btn" to="/quick">
            快速转换
          </Link>
        </div>
      </header>
      <p className="muted">
        在浏览器内处理。切换工具保留本页输入，离开页面或刷新后清空。送往构造器前请检查敏感内容。
      </p>
      {state?.toolId && (
        <p className="scope-note">
          {hex != null
            ? '已载入选中包的原始载荷。若 UTF-8 无法解码，请切换字符集或输出类型。'
            : '原包引用已过期或项目已切换，请返回时间线重新选择。'}
        </p>
      )}
      <div className="tool-grid">
        <div className="panel tool-menu" role="group" aria-label="选择离线工具">
          {tools.map((name) => (
            <button type="button" key={name} aria-pressed={tool === name} onClick={() => setTool(name)}>
              {name}
            </button>
          ))}
        </div>
        <section className="panel panel-body stack tool-main">
          <h2>{tool}</h2>
          <div hidden={tool !== '编码转换'} className="stack">
            <Codec projectId={projectId} hex={hex} />
          </div>
          <div hidden={tool !== 'JSON'} className="stack">
            <JsonPanel projectId={projectId} />
          </div>
          <div hidden={tool !== '时间戳'} className="stack">
            <TimePanel />
          </div>
          <div hidden={tool !== '差异对比'} className="stack">
            <Compare />
          </div>
          <div hidden={tool !== '文件信息'} className="stack">
            <FileInfo />
          </div>
          {tools.slice(5).map((name) => (
            <div key={name} hidden={tool !== name} className="stack">
              <LabPanel lab={name as Parameters<typeof LabPanel>[0]['lab']} />
            </div>
          ))}
        </section>
      </div>
    </div>
  )
}
