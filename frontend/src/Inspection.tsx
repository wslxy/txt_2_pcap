import { useLanguage } from './language'
import { useLayoutEffect, useMemo, useRef, useState } from 'react'
import { Download, ShieldCheck } from 'lucide-react'
import { apiUrl, ApiError } from './api'
import { statusNames, type Packet, type Report, type Task } from './model'
import { Failure, Status, TsharkOption } from './ui'
import Timeline from './Timeline'

export type InspectionMode = 'normal' | 'temporary' | 'summary'
export const modeLabels = { normal: '保存任务', temporary: '临时验证', summary: '仅统计' } as const
export function validMode(s?: string | null): s is InspectionMode {
  return s === 'normal' || s === 'temporary' || s === 'summary'
}
export interface Inspection {
  status: 'success' | 'failed'
  packet_count: number
  retained: false
  wire_status: 'passed' | 'failed'
  semantic_status: 'passed' | 'partial' | 'failed'
  validation_status: Task['validation_status']
  summary: {
    checks: Report['counts']
    sensitive_categories: string[]
    findings?: Array<{ packet: number | null; rule: string; status: 'failed' | 'warning' | 'skipped' }>
  }
  report?: Report
  packets?: (Omit<Packet, 'hex' | 'ascii'> & { wire_b64: string })[]
}

/** No filename, client-side query cache or persistent task is needed for this request. */
export async function inspectFile(file: File, tshark: boolean, summaryOnly: boolean, signal: AbortSignal) {
  const deadline = AbortSignal.timeout(120000)
  try {
    const response = await fetch(apiUrl('/inspect?summary_only=' + summaryOnly + '&tshark=' + tshark), {
      method: 'POST',
      body: file,
      cache: 'no-store',
      headers: { 'Content-Type': 'application/octet-stream' },
      signal: AbortSignal.any([signal, deadline]),
    })
    const result = await response.json().catch(() => null)
    if (!response.ok)
      throw new ApiError(result?.message || '临时验证请求失败。', result?.code || 'INSPECTION_FAILED')
    if (result?.retained !== false || !result.summary || (!summaryOnly && !result.report))
      throw new ApiError('没有收到临时验证结果，请检查本地服务版本。', 'INVALID_RESPONSE')
    return result as Inspection
  } catch (e) {
    if (e instanceof ApiError || signal.aborted) throw e
    throw new ApiError(
      deadline.aborted ? '临时验证超时。请缩小输入范围后再试。' : '无法完成临时验证，请检查本地服务。',
      'INSPECTION_FAILED',
    )
  }
}

const hexTable = Array.from({ length: 256 }, (_, n) => n.toString(16).padStart(2, '0'))
// Convert only the selected frame, once. No global frame cache survives navigation.
function inspectPacket({ wire_b64, ...row }: NonNullable<Inspection['packets']>[number]): Packet {
  let hex: string | undefined
  let ascii: string | undefined
  return {
    ...row,
    get hex() {
      return (hex ??= Array.from(atob(wire_b64), (c) => hexTable[c.charCodeAt(0)]).join(' '))
    },
    get ascii() {
      return (ascii ??= atob(wire_b64).replace(/[^ -~]/g, '.'))
    },
  }
}
function saveSummary(result: Inspection) {
  const uri = URL.createObjectURL(
    new Blob([JSON.stringify(result.summary, null, 2)], { type: 'application/json' }),
  )
  const download = document.createElement('a')
  download.href = uri
  download.download = 'inspection-summary.json'
  download.click()
  setTimeout(() => URL.revokeObjectURL(uri), 1000)
}

export function InspectionResult({ result, clear }: { result: Inspection; clear: () => void }) {
  const en = useLanguage() === 'en'
  const packets = useMemo(() => (result.packets || []).map(inspectPacket), [result.packets])
  const { checks, findings, sensitive_categories } = result.summary
  return (
    <div className="inspection-result stack">
      <div className="row validation-bar">
        <div className="row" role="status">
          <Status value={result.status} />
          {result.validation_status === 'warning' && <Status value="warning" />}
          <strong>
            {result.packet_count} {en ? 'packets' : '包'}
          </strong>
          <span>
            {en ? (
              'Structure ' + result.wire_status + ' · Semantics ' + result.semantic_status
            ) : (
              <>
                结构{statusNames[result.wire_status]} · 语义
                {result.semantic_status === 'partial' ? '部分检查' : statusNames[result.semantic_status]}
              </>
            )}
          </span>
          <span className="chip">{en ? 'No history saved' : '未写入历史'}</span>
        </div>
        <div className="row">
          <button type="button" className="btn small" onClick={() => saveSummary(result)}>
            <Download />
            {en ? 'Download summary JSON' : '下载统计摘要 JSON'}
          </button>
          <button type="button" className="btn small" onClick={clear}>
            {en ? 'Clear result' : '清除本次结果'}
          </button>
        </div>
      </div>
      {result.report ? (
        <Timeline packets={packets} report={result.report} showReport />
      ) : (
        <div className="panel panel-body stack">
          <h2>{en ? 'Check counts' : '检查统计'}</h2>
          <div className="row">
            <span>
              {en ? 'Passed' : '通过'} {checks.passed}
            </span>
            <span>
              {en ? 'Warnings' : '警告'} {checks.warning}
            </span>
            <span>
              {en ? 'Failed' : '失败'} {checks.failed}
            </span>
            <span>
              {en ? 'Skipped' : '未检查'} {checks.skipped}
            </span>
          </div>
          {sensitive_categories.length > 0 && (
            <span className="scope-note">
              {en ? (
                'Possible sensitive fields detected. Raw data has been excluded from the summary.'
              ) : (
                <>检测到可能敏感的字段类别（{sensitive_categories.join('、')}）。摘要已排除原始数据。</>
              )}
            </span>
          )}
          {!!findings?.length && (
            <details>
              <summary>
                {en ? 'Rules and packet numbers (up to 100)' : '查看规则分类和包号（最多显示 100 条）'}
              </summary>
              <ul>
                {findings.map((f, i) => (
                  <li key={i}>
                    {f.packet ? '#' + f.packet : '文件'} · {f.rule === 'unknown' ? '其他检查' : f.rule} ·{' '}
                    {en ? f.status : statusNames[f.status]}
                  </li>
                ))}
              </ul>
            </details>
          )}
          <p className="muted">
            {en
              ? 'Switch to Temporary and run validation again to inspect individual packets.'
              : '仅展示统计及规则分类。需要逐包核对时，请切换到「临时验证」重新检查。'}
          </p>
        </div>
      )}
    </div>
  )
}

export function InspectOne({
  openTools,
  file,
  tshark,
  changeTool,
  summaryOnly,
  busy,
  setBusy,
  clear,
}: {
  openTools: () => void
  file?: File
  tshark: boolean
  changeTool: (value: boolean) => void
  summaryOnly: boolean
  busy: boolean
  setBusy: (value: boolean) => void
  clear: () => void
}) {
  const en = useLanguage() === 'en'
  const [result, setResult] = useState<Inspection>()
  const [error, setError] = useState<unknown>()
  const controller = useRef<AbortController | null>(null)
  useLayoutEffect(() => () => controller.current?.abort(), [])
  async function run() {
    if (!file || controller.current) return
    const request = new AbortController()
    controller.current = request
    setBusy(true)
    setResult(undefined)
    setError(undefined)
    try {
      const inspection = await inspectFile(file, tshark, summaryOnly, request.signal)
      if (!request.signal.aborted) setResult(inspection)
    } catch (reason) {
      if (!request.signal.aborted) setError(reason)
    } finally {
      if (controller.current === request && !request.signal.aborted) {
        setBusy(false)
        controller.current = null
      }
    }
  }
  return (
    <>
      <div className="row validation-bar">
        <TsharkOption
          checked={tshark}
          change={(value) => {
            if (busy) return
            changeTool(value)
            setError(undefined)
            setResult(undefined)
          }}
        />
        {busy ? (
          <button
            type="button"
            className="btn danger"
            onClick={() => {
              controller.current?.abort()
              controller.current = null
              setBusy(false)
              setError(
                en
                  ? 'Stopped waiting. Any ongoing inspection will finish without saving a task.'
                  : '已停止等待。本机正在进行的检查会自行结束，不写入任务。',
              )
            }}
          >
            {en ? 'Stop waiting' : '停止等待'}
          </button>
        ) : (
          <button type="button" className="btn primary" disabled={!file} onClick={run}>
            <ShieldCheck />
            {result ? (en ? 'Revalidate' : '重新验证') : en ? 'Start validation' : '开始验证'}
          </button>
        )}
      </div>
      <Failure error={error} />
      {result?.status === 'failed' && result.packet_count >= 5000 && (
        <button type="button" className="btn" onClick={openTools}>
          {en ? 'Split by packet number' : '按包号分割后再验证'}
        </button>
      )}
      {result && <InspectionResult result={result} clear={clear} />}
    </>
  )
}
