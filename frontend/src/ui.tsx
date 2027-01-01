import { useEffect, useRef, useState, type MouseEvent, type ReactNode } from 'react'
import {
  AlertCircle,
  ArrowUpFromLine,
  CircleCheck,
  CircleDashed,
  CircleX,
  Download,
  LoaderCircle,
  RotateCw,
  ShieldCheck,
  TriangleAlert,
  X,
} from 'lucide-react'
import { ApiError, apiUrl, useHealth } from './api'
import { statusNames, valueText, type Task } from './model'
import { useLanguage } from './language'

export function Status({ value }: { value: keyof typeof statusNames }) {
  const en = useLanguage() === 'en'
  const Icon =
    value === 'success' || value === 'passed'
      ? CircleCheck
      : value === 'failed'
        ? CircleX
        : value === 'warning' || value === 'partial'
          ? TriangleAlert
          : CircleDashed
  return (
    <span className={'status ' + value}>
      <Icon size={16} />
      {en ? value[0].toUpperCase() + value.slice(1) : statusNames[value] || value}
    </span>
  )
}

export function Loading({ children = '加载中…' }: { children?: ReactNode }) {
  return (
    <div className="empty" role="status">
      <LoaderCircle className="spin" size={20} />
      {children}
    </div>
  )
}

export function Failure({ error, retry }: { error: unknown; retry?: () => unknown }) {
  if (!error) return null
  const details = error instanceof ApiError ? error.details : null
  return (
    <div role="alert" className="error">
      <AlertCircle size={18} />
      <div>
        {error instanceof Error ? error.message : String(error)}
        {Array.isArray(details) &&
          details.map((item, i) => (
            <div key={i}>
              {item.field || item.loc?.join('.')}: {item.message || item.msg || valueText(item)}
            </div>
          ))}
      </div>
      {retry && (
        <button type="button" className="btn small" onClick={retry}>
          <RotateCw />
          重试
        </button>
      )}
    </div>
  )
}

export function Tabs<T extends string>({
  items,
  value,
  change,
}: {
  items: readonly T[]
  value: T
  change: (value: T) => void
}) {
  const en = useLanguage() === 'en'
  const tabs: Record<string, string> = {
    全部: 'All',
    生成: 'Generated',
    验证: 'Validated',
    批量: 'Batch',
    协议字段: 'Fields',
    验证结果: 'Checks',
  }
  return (
    <div className="tabs">
      {items.map((item) => (
        <button
          type="button"
          key={item}
          className={item === value ? 'active' : ''}
          aria-pressed={item === value}
          onClick={() => change(item)}
        >
          {en && Object.hasOwn(tabs, item) ? tabs[item] : item}
        </button>
      ))}
    </div>
  )
}

export function Modal({ title, children, close }: { title: string; children: ReactNode; close: () => void }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const dialog = ref.current!
    dialog.showModal()
    return () => dialog.close()
  }, [])
  return (
    <dialog
      ref={ref}
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault()
        close()
      }}
    >
      <header className="panel-header">
        <h2>{title}</h2>
        <button type="button" aria-label="关闭" className="icon-btn" onClick={close}>
          <X />
        </button>
      </header>
      <div className="panel-body">{children}</div>
    </dialog>
  )
}

export function ImportFile({
  accept,
  children,
  onSelect,
  disabled = false,
}: {
  accept: string
  children: ReactNode
  onSelect: (file: File) => void
  disabled?: boolean
}) {
  const input = useRef<HTMLInputElement>(null)
  return (
    <>
      <button type="button" className="btn" disabled={disabled} onClick={() => input.current?.click()}>
        <ArrowUpFromLine />
        {children}
      </button>
      <input
        type="file"
        hidden
        ref={input}
        accept={accept}
        onChange={(event) => {
          const file = event.currentTarget.files?.[0]
          if (file) onSelect(file)
          event.currentTarget.value = ''
        }}
      />
    </>
  )
}

const fileLabels: Record<string, string> = {
  pcap: 'PCAP',
  classic: '转换为 PCAP',
  config: '配置 JSON',
  report: '报告 JSON',
  markdown: '报告 Markdown',
  zip: '批量 ZIP',
  manifest: '清单 JSON',
}
export function Downloads({ task }: { task: Task }) {
  const en = useLanguage() === 'en'
  const english: Record<string, string> = {
    pcap: 'PCAP',
    classic: 'Convert to PCAP',
    config: 'Config JSON',
    report: 'Report JSON',
    markdown: 'Report Markdown',
    zip: 'Batch ZIP',
    manifest: 'Manifest JSON',
  }
  return (
    <>
      <div className="row">
        {Object.entries(fileLabels).map(
          ([key, label]) =>
            task.downloads[key] && (
              <SafeDownload
                key={task.downloads[key]}
                className={'btn small ' + (key === 'pcap' || key === 'zip' ? 'primary' : '')}
                href={task.downloads[key]}
                filename={task.artifacts?.[key]?.filename}
              >
                <Download />
                {key === 'pcap' && task.filename?.endsWith('.pcapng')
                  ? en
                    ? 'Original PCAPNG'
                    : 'PCAPNG 原件'
                  : en
                    ? english[key]
                    : label}
              </SafeDownload>
            ),
        )}
        {task.downloads.report && <ShareSummary path={'/tasks/' + task.id} />}
      </div>
      {!!task.sensitive_categories?.length && (
        <p className="scope-note sensitive-notice">
          {en
            ? 'Files, configurations and full reports may contain private data. Use the summary for sharing.'
            : '可能含有' +
              task.sensitive_categories.join('、') +
              '。原始文件、配置和完整报告可能保留明文，分享时请选「分享摘要」。'}
        </p>
      )}
    </>
  )
}

export function ShareSummary({ path }: { path: string }) {
  const en = useLanguage() === 'en'
  const [show, setShow] = useState(false)
  return (
    <>
      <button type="button" className="btn small" onClick={() => setShow(true)}>
        <ShieldCheck />
        {en ? 'Share summary' : '分享摘要'}
      </button>
      {show && (
        <Modal title={en ? 'Share summary' : '分享摘要'} close={() => setShow(false)}>
          <div className="stack">
            <p>
              {en
                ? 'Includes counts, protocol types and check coverage. Single tasks also include up to 100 findings with packet numbers.'
                : '仅导出任务和协议统计、检查范围及敏感类别。单个报文任务还列出最多 100 条检查记录的包号、规则分类和状态。'}
            </p>
            <p className="scope-note">
              {en
                ? 'Excludes captures, names, addresses, payloads, settings, logs and raw field values. Review the statistics before sharing.'
                : '不包含 PCAP、任务名、地址、正文、配置、日志和原始字段值。摘要无法还原项目。下载前请确认统计信息也适合分享。'}
            </p>
            <div className="row end">
              <SafeDownload
                className="btn small"
                href={path + '/share?format=json'}
                filename="studio-summary.json"
              >
                {en ? 'Download summary JSON' : '下载摘要 JSON'}
              </SafeDownload>
              <SafeDownload
                className="btn small primary"
                href={path + '/share?format=md'}
                filename="studio-summary.md"
              >
                {en ? 'Download summary Markdown' : '下载摘要 Markdown'}
              </SafeDownload>
            </div>
          </div>
        </Modal>
      )}
    </>
  )
}

function downloadName(response: Response, fallback: string) {
  const disposition = response.headers.get('Content-Disposition') || ''
  const encoded = /filename\*=utf-8''([^;]+)/i.exec(disposition)?.[1]
  let name = /filename="([^"\r\n]+)"/i.exec(disposition)?.[1] || fallback
  if (encoded) {
    try {
      name = decodeURIComponent(encoded)
    } catch {
      // A malformed encoded filename must not discard an otherwise valid file.
    }
  }
  return name.replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').replace(/[. ]+$/, '') || 'download'
}

/** Deliver the exact bytes received. Studio capture endpoints also signpost the expected SHA-256. */
export async function saveDownload(response: Response, fallback: string, expectedPackets?: number) {
  if (!response.ok) {
    const data = await response.json().catch(() => null)
    throw new ApiError(data?.message || '下载失败，请稍后重试。', data?.code || 'DOWNLOAD_FAILED')
  }
  const mime = response.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase()
  const expected = response.headers.get('X-Capture-SHA256')
  if (mime === 'text/html') {
    throw new ApiError('下载地址返回了网页，请检查本地服务。', 'INVALID_DOWNLOAD')
  }
  if (
    expectedPackets !== undefined &&
    (!expected ||
      Number(response.headers.get('X-Packet-Count')) !== expectedPackets ||
      (mime !== 'application/vnd.tcpdump.pcap' && mime !== 'application/x-pcapng'))
  ) {
    throw new ApiError('返回的抓包格式或包数与选择不一致，已中止下载。', 'INVALID_SUBSET')
  }
  const blob = await response.blob()
  if (expected && crypto.subtle) {
    const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', await blob.arrayBuffer()))
    const actual = Array.from(hash, (byte) => byte.toString(16).padStart(2, '0')).join('')
    if (actual !== expected)
      throw new ApiError('文件下载不完整，SHA-256 校验失败，请重试。', 'INVALID_DIGEST')
  }
  const objectUrl = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = objectUrl
  link.download = downloadName(response, fallback)
  try {
    link.click()
  } finally {
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000)
  }
}

export function SafeDownload({
  href,
  filename,
  children,
  className,
  title,
}: {
  href: string
  filename?: string
  children: ReactNode
  className?: string
  title?: string
}) {
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  async function download(event: MouseEvent<HTMLAnchorElement>) {
    event.preventDefault()
    if (busy) return
    setError(null)
    setBusy(true)
    try {
      const response = await fetch(apiUrl(href), { signal: AbortSignal.timeout(120000) })
      await saveDownload(response, filename || 'download')
    } catch (reason) {
      setError(reason instanceof ApiError ? reason : new Error('下载中断，请检查本地服务后重试。'))
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <a className={className} href={apiUrl(href)} title={title} onClick={download} aria-disabled={busy}>
        {children}
      </a>
      {error && (
        <span role="alert" className="download-error">
          {error instanceof Error ? error.message : String(error)}
        </span>
      )}
    </>
  )
}

export function TsharkOption({ checked, change }: { checked: boolean; change: (value: boolean) => void }) {
  const en = useLanguage() === 'en'
  const health = useHealth()
  const tshark = health.data?.tshark
  return (
    <label className="check-row">
      <input
        type="checkbox"
        checked={checked}
        onChange={(event) => change(event.target.checked)}
        disabled={!tshark?.available && !checked}
      />
      {en ? 'TShark cross-check' : 'tshark 增强验证'}
      <span className="muted">
        {health.isPending
          ? en
            ? 'Checking'
            : '检测中'
          : health.isError
            ? en
              ? 'Check failed'
              : '探测失败'
            : tshark?.available
              ? tshark.version
              : en
                ? 'TShark unavailable'
                : String(tshark?.reason || '本机未检测到 tshark')}
      </span>
    </label>
  )
}
