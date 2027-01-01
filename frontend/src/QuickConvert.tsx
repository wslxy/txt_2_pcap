import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { ArrowRight, Download, FileText, SlidersHorizontal } from 'lucide-react'
import { apiUrl, request, useProjects } from './api'
import { formatHttp, utf8Size } from './builderHttp'
import { makeDraftLink } from './handoff'
import { ports, type Scenario, type TaskDetail } from './model'
import {
  convert,
  examples,
  identify,
  kinds,
  maxFile,
  readSource,
  type Kind,
  type Pairing,
} from './quickInput'
import { Downloads, Failure, ImportFile, saveDownload, Status } from './ui'
import { useCaptureJob } from './useCaptureJob'
import { useLanguage } from './language'
import { quickLabel, quickError } from './quickLabels'
import './quick.css'

function QuickInput({
  projectId,
  initialKind,
  demo,
}: {
  projectId: string
  initialKind: Kind
  demo: boolean
}) {
  const locale = useLanguage()
  const en = locale === 'en'
  const t = (label: string) => quickLabel(locale, label)
  const [kind, setKind] = useState<Kind>(initialKind)
  const [input, setInput] = useState(demo ? examples[initialKind] : '')
  const [reply, setReply] = useState('')
  const [pairing, setPairing] = useState<Pairing>('source')
  const [transport, setTransport] = useState<'tcp' | 'udp'>('tcp')
  const [strip, setStrip] = useState(true)
  const [index, setIndex] = useState(0)
  const [problem, setProblem] = useState<unknown>()
  const [reading, setReading] = useState(false)
  const [downloading, setDownloading] = useState(false)
  const [saved, setSaved] = useState('')
  const received = useRef('')
  const navigate = useNavigate()
  const projects = useProjects()
  const project = projects.data?.find((p) => p.id === projectId)
  const parsed = useMemo(() => readSource(input, kind, index), [input, kind, index])
  const source = parsed.source
  const http = ['http', 'curl', 'har'].includes(source.kind)
  const result = useMemo(() => {
    if (!input || parsed.error) return { error: parsed.error }
    try {
      const info = convert(source, transport, pairing, reply, strip)
      const spec = info.scenario
      const net = project?.defaults
      if (net) {
        // Only inherit network defaults. Never import hidden headers, bodies or expert edits.
        for (const key of [
          'client_ip',
          'server_ip',
          'client_mac',
          'server_mac',
          'client_port',
          'vlan',
          'vlan_priority',
          'ttl',
          'capture_profile',
          'rtt_ms',
          'server_delay_ms',
          'interval',
        ] as const) {
          if (net[key] != null) Object.assign(spec, { [key]: net[key] })
        }
        spec.server_port ??= net.server_port ?? null
      }
      return { info }
    } catch (error) {
      return { error: error as Error }
    }
  }, [input, parsed.error, source, transport, pairing, reply, strip, project])
  const info = result.info
  const spec = info?.scenario
  const generate = useCaptureJob((scenario: Scenario) =>
    request<TaskDetail>('/jobs', {
      method: 'POST',
      body: JSON.stringify({
        project_id: projectId,
        name: t('快速转换') + ' ' + scenario.protocol.toUpperCase(),
        scenario,
      }),
    }),
  )
  const task = generate.data
  const busy = reading || generate.isPending || downloading
  const canBuild = !!spec && !!project && !busy && !problem
  function invalidate() {
    if (task || generate.error) generate.reset()
    setProblem(undefined)
    setSaved('')
  }
  function replace(value: string, format = kind) {
    invalidate()
    setKind(format)
    setInput(value)
    setReply('')
    setPairing('source')
    setIndex(0)
    setStrip(true)
  }
  async function read(file: File) {
    setReading(true)
    try {
      if (file.size > maxFile) throw new Error('单份文本文件最大 4 MiB，请先截取所需内容。')
      if (!file.size) throw new Error('文件为空。')
      let value: string
      try {
        value = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer())
      } catch {
        throw new Error('文件须为 UTF-8 文本。二进制内容请转换为 HEX 或 Base64。')
      }
      const format: Kind = /\.har$/i.test(file.name)
        ? 'har'
        : /\.hex$/i.test(file.name)
          ? 'hex'
          : /\.(base64|b64)$/i.test(file.name)
            ? 'base64'
            : kind
      replace(value, format)
    } catch (error) {
      setProblem(error)
    } finally {
      setReading(false)
    }
  }
  useEffect(() => {
    if (!task?.downloads.pcap || task.status !== 'success' || task.id === received.current) return
    const abort = new AbortController()
    const id = task.id,
      file = task.downloads.pcap,
      filename = task.filename
    received.current = id
    setDownloading(true)
    async function download() {
      try {
        const response = await fetch(apiUrl(file), {
          signal: AbortSignal.any([abort.signal, AbortSignal.timeout(120000)]),
        })
        await saveDownload(response, filename || 'quick.pcap')
        if (!abort.signal.aborted) setSaved('已请求下载。如浏览器拦截，请点击下方 PCAP。')
      } catch {
        if (!abort.signal.aborted) setProblem(new Error('自动下载失败。请检查本地服务后点击下方 PCAP 重试。'))
      } finally {
        if (!abort.signal.aborted) setDownloading(false)
      }
    }
    void download()
    return () => abort.abort()
  }, [task?.id, task?.status, task?.downloads.pcap, task?.filename])
  const pair = pairing === 'source' && !source.response ? 'single' : pairing
  const editable = http && !!source.request
  const warnings = info?.warnings ?? source.warnings
  return (
    <div className="page quick-convert">
      <header className="page-header">
        <h1>{t('快速转换')}</h1>
        <Link className="link" to="/tasks">
          {t('任务历史')}
          <ArrowRight />
        </Link>
      </header>
      <fieldset className="quick-fields" disabled={busy}>
        <section className="panel panel-body stack quick-input">
          <div className="row quick-between">
            <h2>{t('输入报文')}</h2>
            <div className="row">
              <button type="button" className="link" disabled={!input} onClick={() => replace('')}>
                {t('清空')}
              </button>
              <ImportFile accept=".txt,.http,.hex,.b64,.base64,.har,.json,.curl" onSelect={read}>
                {t(reading ? '读取中…' : '导入文件')}
              </ImportFile>
            </div>
          </div>
          <div className="row quick-between">
            <label className="row">
              {t('输入格式')}
              <select
                value={kind}
                aria-label={t('输入格式')}
                onChange={(e) => replace(input, e.target.value as Kind)}
              >
                {(Object.keys(kinds) as Kind[]).map((k) => (
                  <option key={k} value={k}>
                    {t(kinds[k])}
                  </option>
                ))}
              </select>
            </label>
            <button
              type="button"
              className="link"
              onClick={() => {
                if (!input || input === examples[kind] || window.confirm(t('用示例替换当前输入？')))
                  replace(examples[kind])
              }}
            >
              <FileText />
              {t('填入示例')}
            </button>
          </div>
          <textarea
            className="mono"
            aria-label={t('待转换内容')}
            rows={11}
            placeholder={examples[kind]}
            spellCheck={false}
            autoCapitalize="none"
            autoComplete="off"
            value={input}
            onChange={(e) => {
              const value = e.target.value
              if (!value || identify(value, kind) !== source.kind) replace(value)
              else {
                invalidate()
                setInput(value)
                setIndex(0)
                setStrip(true)
              }
            }}
            onPaste={(e) => {
              const el = e.currentTarget
              if (el.selectionStart !== 0 || el.selectionEnd !== el.value.length) return
              const value = e.clipboardData.getData('text/plain')
              if (value) {
                e.preventDefault()
                replace(value)
              }
            }}
          />
          <small className="muted">
            {utf8Size(input).toLocaleString()}{' '}
            {en
              ? 'bytes · UTF-8 text, HAR, HEX or Base64 up to 4 MiB. Select HEX or Base64 explicitly.'
              : '字节 · 文件支持 UTF-8 文本、HAR、HEX 和 Base64，最大 4 MiB。HEX 和 Base64 请指定格式。'}
          </small>
          {source.entries && (
            <label className="field">
              {t('选择 HAR 条目')}
              <select
                aria-label={t('选择 HAR 条目')}
                value={index}
                onChange={(e) => {
                  invalidate()
                  setIndex(+e.target.value)
                  setStrip(true)
                  setPairing('source')
                  setReply('')
                }}
              >
                {source.entries.map((name, i) => (
                  <option key={i} value={i}>
                    {en
                      ? name
                          .replace(/ · 无响应$/, ' · No response')
                          .replace(' · 无效网址 · ', ' · Invalid URL · ')
                      : name}
                  </option>
                ))}
              </select>
            </label>
          )}
          {editable && (
            <label className="field">
              {t('响应来源')}
              <select
                aria-label={t('响应来源')}
                value={pair}
                onChange={(e) => {
                  invalidate()
                  setPairing(e.target.value as Pairing)
                }}
              >
                {source.response && <option value="source">{t('保留输入中的响应')}</option>}
                <option value="single">{t('仅请求，不添加响应')}</option>
                <option value="manual">{t('粘贴响应')}</option>
                <option value="example">{t('补入示例响应 200 OK / hello')}</option>
              </select>
            </label>
          )}
          {editable && pairing === 'manual' && (
            <textarea
              aria-label={t('HTTP 响应原文')}
              className="mono"
              rows={5}
              spellCheck={false}
              autoComplete="off"
              placeholder="HTTP/1.1 204 No Content"
              value={reply}
              onChange={(e) => {
                invalidate()
                setReply(e.target.value)
                setStrip(true)
              }}
              onPaste={(e) => {
                if (
                  e.currentTarget.selectionStart === 0 &&
                  e.currentTarget.selectionEnd === e.currentTarget.value.length
                ) {
                  e.preventDefault()
                  invalidate()
                  setReply(e.clipboardData.getData('text/plain'))
                  setStrip(true)
                }
              }}
            />
          )}
          {!http && (
            <label className="field">
              {t('传输协议')}
              <select
                aria-label={t('传输协议')}
                value={transport}
                onChange={(e) => {
                  invalidate()
                  setTransport(e.target.value as 'tcp' | 'udp')
                }}
              >
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
            </label>
          )}
          {http && (
            <label className="check-row">
              <input
                type="checkbox"
                checked={strip}
                onChange={(e) => {
                  invalidate()
                  setStrip(e.target.checked)
                }}
              />
              {t('移除常见凭据首部（Cookie、Authorization 等）')}
            </label>
          )}
          <Failure error={quickError(locale, result.error)} />
        </section>
        <section className="panel panel-body stack quick-review">
          <h2>{t('生成前核对')}</h2>
          <div aria-live="polite" className="stack quick-overview">
            {!input ? (
              <>
                <strong>{t('粘贴文本或导入文件')}</strong>
                <p>{t('自动识别 HTTP 原文、常用 cURL 和 HAR。普通文本按单向 TCP 载荷处理，可切换 UDP。')}</p>
              </>
            ) : (
              <>
                <strong>
                  {t(kinds[source.kind])}
                  {info
                    ? ' · ' +
                      (en
                        ? info.label.replace(/ 字节$/, ' bytes').replace(/仅请求$/, 'Request only')
                        : info.label)
                    : ''}
                </strong>
                {spec && (
                  <>
                    <div className="quick-endpoints">
                      <span>
                        {t('客户端')} <code>{spec.client_ip}</code>
                      </span>
                      <span>
                        {t('服务端')} <code>{spec.server_ip}</code> · {t('端口')}{' '}
                        {spec.server_port || ports[spec.protocol]}
                      </span>
                    </div>
                    <small>
                      {t(
                        spec.protocol === 'udp'
                          ? '自动补充 Ethernet、IP 和 UDP 首部，生成单个数据报。'
                          : '自动补充 Ethernet、IP、TCP 握手、确认和关闭。',
                      )}
                      {http ? ' ' + t('按实际 UTF-8 字节计算消息长度。') : ''}
                    </small>
                  </>
                )}
                {warnings.map((i) => (
                  <small key={i}>{t(i)}</small>
                ))}
                {!!info?.removed && (
                  <strong>
                    {en
                      ? (strip ? 'Removed ' : 'Keeping ') +
                        info.removed +
                        ' sensitive header' +
                        (info.removed === 1 ? '' : 's')
                      : (strip ? '已移除' : '将保留') + ' ' + info.removed + ' 个敏感首部'}
                  </strong>
                )}
              </>
            )}
          </div>
          {spec && (
            <details className="quick-preview">
              <summary>{t('核对应用层内容')}</summary>
              <pre className="mono">
                {http
                  ? [formatHttp(spec, false), formatHttp(spec, true)].filter(Boolean).join('\n\n')
                  : (spec.request_hex ?? spec.request_body)}
              </pre>
            </details>
          )}
          <p className="scope-note">
            {t(
              '只在本机解析，不执行命令、不访问网址。生成后保留任务、配置与原始载荷。网址参数、正文和编码数据可能含敏感信息，请先核对。',
            )}
          </p>
          <button
            className="btn primary"
            type="button"
            disabled={!canBuild}
            onClick={() => {
              if (!spec) return
              invalidate()
              generate.mutate(spec)
            }}
          >
            <Download />
            {t(generate.isPending ? '正在构造并验证…' : downloading ? '下载中…' : '生成并下载 PCAP')}
          </button>
          <button
            type="button"
            className="btn"
            disabled={!canBuild}
            onClick={() =>
              spec &&
              navigate('/builder', {
                state: makeDraftLink(projectId, spec, t('快速转换') + ' ' + spec.protocol.toUpperCase()),
              })
            }
          >
            <SlidersHorizontal />
            {t('在构造器中编辑')}
          </button>
        </section>
      </fieldset>
      {generate.cancel && (
        <button type="button" className="btn danger" onClick={generate.cancel}>
          {t('取消生成')}
        </button>
      )}
      <Failure
        error={quickError(locale, problem || projects.error || generate.error)}
        retry={projects.isError ? projects.refetch : generate.retry}
      />
      {task && !generate.isPending && (
        <section className="panel panel-body stack">
          <div className="row" role="status">
            <Status value={task.status} />
            <span>
              {task.packet_count} {en ? (task.packet_count === 1 ? 'packet' : 'packets') : '个数据包'}
            </span>
            {task.semantic_status === 'partial' && <span className="partial-note">{t('语义部分检查')}</span>}
            <Link to={'/tasks/' + task.id} className="link">
              {t('任务详情')}
              <ArrowRight />
            </Link>
          </div>
          {saved && <p>{t(saved)}</p>}
          {task.error_message && <Failure error={t(task.error_message)} />}
          <Downloads task={task} />
        </section>
      )}
    </div>
  )
}
export default function QuickConvert({ projectId }: { projectId: string }) {
  const [params] = useSearchParams()
  const name = params.get('example')
  const demo = !!name && Object.hasOwn(kinds, name)
  return (
    <QuickInput
      key={projectId + ':' + (demo ? name : '')}
      projectId={projectId}
      initialKind={demo ? (name as Kind) : 'auto'}
      demo={demo}
    />
  )
}
