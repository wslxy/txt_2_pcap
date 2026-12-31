import { useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { useCaptureJob } from './useCaptureJob'
import { ArrowRight, FileUp, ShieldCheck } from 'lucide-react'
import { upload } from './api'
import type { TaskDetail } from './model'
import { Downloads, Failure, Status, TsharkOption } from './ui'
import Timeline from './Timeline'
import MultiValidate, { fileLimit, selectionError } from './MultiValidate'

export default function Validate({ projectId }: { projectId: string }) {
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
  function select(list: FileList | null) {
    if (!list?.length || busy) return
    const message = selectionError(list)
    validate.reset()
    setSelection((id) => id + 1)
    setFiles(message ? [] : Array.from(list))
    setError(message)
  }
  const task = validate.data
  return (
    <div className="page validate">
      <header className="page-header">
        <h1>PCAP 验证</h1>
        <Link className="link" to="/tasks">
          任务历史
          <ArrowRight />
        </Link>
      </header>
      <section className="panel panel-body stack">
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
            {multiple ? '已选 ' + files.length + ' 份抓包' : file?.name || '选择或拖入 PCAP 文件'}
          </strong>
          <span className="muted">
            {files.length
              ? files.reduce((size, item) => size + item.size, 0).toLocaleString() +
                ' 字节' +
                (busy ? '' : ' · 点击重新选择')
              : 'PCAP 支持 Ethernet 和回环链路（NULL / LOOP），PCAPNG 仅支持 Ethernet'}
          </span>
          {!multiple && (
            <span className="muted">
              一次最多 {fileLimit} 份、合计 64 MiB。单份最大 16 MiB、5,000
              个包。验证结果和抓包特征无法证明文件来源。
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
            files={files}
            projectId={projectId}
            tshark={tshark}
            setTshark={setTshark}
            busy={queueBusy}
            setBusy={setQueueBusy}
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
              {validate.isPending ? '验证中…' : '开始验证'}
            </button>
          </div>
        )}
        {validate.cancel && (
          <button className="btn danger" onClick={validate.cancel}>
            取消验证
          </button>
        )}
        <Failure error={error || validate.error} retry={validate.retry} />
      </section>
      {task && (
        <>
          <div className="row validation-bar">
            <div className="row">
              <Status value={task.status} />
              <Link className="link" to={'/tasks/' + task.id}>
                任务详情
                <ArrowRight />
              </Link>
              {task.downloads.pcap && (
                <Link className="link" to={'/analysis?task=' + task.id}>
                  查看会话与对比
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
