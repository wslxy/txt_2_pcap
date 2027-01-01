import { useLanguage } from './language'
import { lazy, Suspense, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useCaptureJob } from './useCaptureJob'
import { ArrowRight, FileUp, Scissors, ShieldCheck } from 'lucide-react'
import { upload } from './api'
import type { TaskDetail } from './model'
import { Downloads, Failure, Loading, Status, TsharkOption } from './ui'
import { safeGet, safeSet } from './storage'
import { InspectOne, modeLabels, validMode, type InspectionMode } from './Inspection'
import Timeline from './Timeline'
import MultiValidate, { fileLimit, selectionError } from './MultiValidate'

const FileTools = lazy(() => import('./FileTools'))
const modeKey = 'studio.inspection.mode'
const hints = {
  normal: '原始抓包、明文配置和报告将保存在当前项目，可从任务中心继续分析和对比。',
  temporary: '本机内存验证，不写入任务或历史。可查看含原文的逐包详情，离开本页或刷新后清除。',
  summary: '本机内存验证，不写入任务或历史。仅返回计数、敏感类别和规则编号，可下载统计摘要。',
}
export default function Validate({ projectId }: { projectId: string }) {
  const [params] = useSearchParams()
  return <InspectionPage key={params.toString()} projectId={projectId} params={params} />
}

function InspectionPage({ projectId, params }: { projectId: string; params: URLSearchParams }) {
  const en = useLanguage() === 'en'
  const labels = en ? { normal: 'Save task', temporary: 'Temporary', summary: 'Summary' } : modeLabels
  const details = en
    ? {
        normal:
          'The original capture, plaintext settings and report will be saved to this project for analysis and comparison.',
        temporary:
          'Inspect in local memory without saving a task. Packet details are cleared when you leave or refresh.',
        summary:
          'Inspect in local memory without saving a task. Only counts, sensitive field categories and rule IDs are returned.',
      }
    : hints
  const remembered = safeGet(modeKey)
  const requested = params.get('privacy')
  const [mode, setMode] = useState<InspectionMode>(() =>
    validMode(requested) ? requested : validMode(remembered) ? remembered : 'normal',
  )
  const [remember, setRemember] = useState(() => remembered === mode)
  const [tools, setTools] = useState(() => params.get('tools') === '1')
  const [toolBusy, setToolBusy] = useState(false)
  const [sources, setSources] = useState<File[]>([])
  const [toolMounted, setToolMounted] = useState(tools)
  const [toolRevision, setToolRevision] = useState(0)
  const input = useRef<HTMLInputElement>(null)
  const [files, setFiles] = useState<File[]>([])
  const [selection, setSelection] = useState(0)
  const [queueBusy, setQueueBusy] = useState(false)
  const [error, setError] = useState('')
  const [tshark, setTshark] = useState(false)
  const [dragging, setDragging] = useState(false)
  const validate = useCaptureJob((file: File) =>
    upload<TaskDetail>(
      '/jobs/validate?project_id=' + encodeURIComponent(projectId) + '&tshark=' + tshark,
      file,
    ),
  )
  const multiple = files.length > 1
  const file = multiple ? undefined : files[0]
  const busy = validate.isPending || queueBusy
  function clear() {
    setToolBusy(false)
    setError('')
    validate.reset()
    setSelection((id) => id + 1)
    setFiles([])
    setSources([])
    setToolMounted(false)
  }
  function select(list: FileList | null) {
    if (!list?.length || busy) return
    const message = selectionError(list)
    clear()
    if (list.length <= fileLimit) setSources(Array.from(list))
    setFiles(message ? [] : Array.from(list))
    setError(message)
  }
  function openTools() {
    if (busy) return
    if (!toolMounted) setToolRevision((n) => n + 1)
    setToolMounted(true)
    setTools(true)
  }
  function takeOutput(file: File) {
    validate.reset()
    setSelection((id) => id + 1)
    setError('')
    setFiles([file])
    setTools(false)
    // No implicit submission or persistent capture when inspecting an extracted file.
    if (mode === 'normal') {
      setMode('temporary')
      setRemember(false)
    }
  }
  const task = validate.data
  return (
    <div className="page validate">
      <header className="page-header">
        <h1>{en ? 'PCAP validation' : 'PCAP 验证'}</h1>
        <div className="row">
          <button
            type="button"
            className="btn small"
            onClick={() => (tools ? setTools(false) : openTools())}
            disabled={busy || toolBusy}
          >
            <Scissors />
            {tools
              ? en
                ? 'Back to validation'
                : '返回验证'
              : en
                ? 'Split, merge & extract'
                : '分割、合并与提取'}
          </button>
          <Link className="link" to="/tasks">
            {en ? 'Task history' : '任务历史'}
            <ArrowRight />
          </Link>
        </div>
      </header>
      {toolMounted && (
        <div hidden={!tools}>
          <Suspense fallback={<Loading />}>
            <FileTools
              key={toolRevision}
              setBusy={setToolBusy}
              sources={sources}
              choose={takeOutput}
              close={() => {
                setTools(false)
                clear()
              }}
            />
          </Suspense>
        </div>
      )}
      <section className="panel panel-body stack" hidden={tools}>
        <div className="inspection-modes">
          <div className="row validation-bar">
            <div className="segments" role="group" aria-label={en ? 'Retention' : '保存策略'}>
              {(Object.keys(modeLabels) as InspectionMode[]).map((value) => (
                <button
                  key={value}
                  type="button"
                  aria-pressed={mode === value}
                  disabled={busy}
                  onClick={() => {
                    if (mode === value) return
                    validate.reset()
                    setSelection((n) => n + 1)
                    setMode(value)
                    if (remember) safeSet(modeKey, value)
                  }}
                >
                  {labels[value]}
                </button>
              ))}
            </div>
            <label className="check-row">
              <input
                type="checkbox"
                checked={remember}
                disabled={busy}
                onChange={(event) => {
                  setRemember(event.target.checked)
                  safeSet(modeKey, event.target.checked ? mode : '')
                }}
              />
              {en ? 'Remember mode' : '记住验证模式'}
            </label>
          </div>
          <p className="muted" aria-live="polite">
            {details[mode]}
          </p>
        </div>
        <button
          type="button"
          className={'drop-zone' + (dragging ? ' dragging' : '') + (multiple ? ' multi-drop' : '')}
          disabled={busy}
          onClick={() => input.current?.click()}
          onDragOver={(e) => {
            e.preventDefault()
            setDragging(true)
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault()
            setDragging(false)
            select(e.dataTransfer.files)
          }}
        >
          <FileUp />
          <strong>
            {multiple
              ? en
                ? files.length + ' files selected'
                : '已选 ' + files.length + ' 份抓包'
              : file?.name || (en ? 'Choose or drop PCAP files' : '选择或拖入 PCAP 文件')}
          </strong>
          <span className="muted">
            {files.length
              ? files.reduce((size, item) => size + item.size, 0).toLocaleString() +
                (en ? ' bytes' : ' 字节') +
                (busy ? '' : en ? ' · Change files' : ' · 点击重新选择')
              : en
                ? 'PCAP supports Ethernet and loopback (NULL / LOOP). PCAPNG supports Ethernet.'
                : 'PCAP 支持 Ethernet 和回环链路（NULL / LOOP），PCAPNG 仅支持 Ethernet'}
          </span>
          {!multiple && (
            <span className="muted">
              {en ? (
                'Up to 20 files, 64 MiB total. Each file may contain up to 16 MiB or 5,000 packets. Validation cannot establish provenance.'
              ) : (
                <>
                  一次最多 {fileLimit} 份、合计 64 MiB。单份最大 16 MiB、5,000
                  个包。验证结果和抓包特征无法证明文件来源。
                </>
              )}
            </span>
          )}
        </button>
        <input
          hidden
          ref={input}
          type="file"
          multiple
          accept=".pcap,.cap,.pcapng"
          onChange={(e) => {
            select(e.target.files)
            e.target.value = ''
          }}
        />
        {multiple ? (
          <MultiValidate
            key={selection}
            mode={mode}
            openTools={openTools}
            clear={clear}
            files={files}
            projectId={projectId}
            tshark={tshark}
            setTshark={setTshark}
            busy={queueBusy}
            setBusy={setQueueBusy}
          />
        ) : mode !== 'normal' ? (
          <InspectOne
            key={selection}
            openTools={openTools}
            file={file}
            tshark={tshark}
            changeTool={setTshark}
            summaryOnly={mode === 'summary'}
            busy={queueBusy}
            setBusy={setQueueBusy}
            clear={clear}
          />
        ) : (
          <div className="row validation-bar">
            <TsharkOption
              checked={tshark}
              change={(value) => {
                if (validate.isPending) return
                setTshark(value)
                validate.reset()
              }}
            />
            <button
              type="button"
              className="btn primary"
              disabled={!!error || !file || validate.isPending}
              onClick={() => file && validate.mutate(file)}
            >
              <ShieldCheck />
              {validate.isPending ? (en ? 'Validating…' : '验证中…') : en ? 'Start validation' : '开始验证'}
            </button>
          </div>
        )}
        {validate.cancel && (
          <button className="btn danger" onClick={validate.cancel}>
            {en ? 'Cancel validation' : '取消验证'}
          </button>
        )}
        <Failure error={error || validate.error} retry={validate.retry} />
        {(error || (task?.status === 'failed' && task.packet_count >= 5000)) && !!sources.length && (
          <button type="button" className="btn" onClick={openTools}>
            {en ? 'Split files in browser' : '先在浏览器分割文件'}
          </button>
        )}
        {!busy && (files.length > 0 || !!error) && (
          <div className="row end">
            <button type="button" className="link" onClick={clear}>
              {en ? 'Clear files and results' : '清除所选文件和页面结果'}
            </button>
          </div>
        )}
      </section>
      {!tools && task && (
        <>
          <div className="row validation-bar">
            <div className="row">
              <Status value={task.status} />
              <Link className="link" to={'/tasks/' + task.id}>
                {en ? 'Task details' : '任务详情'}
                <ArrowRight />
              </Link>
              {task.downloads.pcap && (
                <Link className="link" to={'/analysis?task=' + task.id}>
                  {en ? 'Analyze and compare' : '查看会话与对比'}
                </Link>
              )}
            </div>
            <Downloads task={task} />
          </div>
          {task.error_message && !task.report && <Failure error={task.error_message} />}
          {task.report && (
            <Timeline
              key={task.id}
              taskId={task.compact ? task.id : undefined}
              subset={task.downloads.pcap ? { taskId: task.id, projectId } : undefined}
              packets={task.packets}
              report={task.report}
              showReport
            />
          )}
        </>
      )}
    </div>
  )
}
