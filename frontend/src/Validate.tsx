import { useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { useCaptureJob } from './useCaptureJob'
import { ArrowRight, FileUp, ShieldCheck } from 'lucide-react'
import { upload } from './api'
import type { TaskDetail } from './model'
import { Downloads, Failure, Status, TsharkOption } from './ui'
import Timeline from './Timeline'

export default function Validate({ projectId }: { projectId: string }) {
  const input = useRef<HTMLInputElement>(null)
  const [file, setFile] = useState<File>()
  const [error, setError] = useState('')
  const [tshark, setTshark] = useState(false)
  const [dragging, setDragging] = useState(false)
  const validate = useCaptureJob((file: File) =>
    upload<TaskDetail>(
      '/jobs/validate?project_id=' + encodeURIComponent(projectId) + '&tshark=' + tshark,
      file,
    ),
  )
  function select(file: File | undefined) {
    if (!file || validate.isPending) return
    validate.reset()
    setFile(file)
    setError(file.size > 16 * 1024 * 1024 ? '文件大小超出 16 MiB 上限，请分割后再验证。' : '')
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
          className={'drop-zone' + (dragging ? ' dragging' : '')}
          disabled={validate.isPending}
          onClick={() => input.current?.click()}
          onDragOver={(e) => {
            e.preventDefault()
            setDragging(true)
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault()
            setDragging(false)
            select(e.dataTransfer.files[0])
          }}
        >
          <FileUp />
          <strong>{file ? file.name : '选择或拖入 PCAP 文件'}</strong>
          <span className="muted">
            {file
              ? file.size.toLocaleString() + ' 字节 · 点击重新选择'
              : 'PCAP 支持 Ethernet 和回环链路（NULL / LOOP），PCAPNG 仅支持 Ethernet'}
          </span>
          <span className="muted">最大 16 MiB，最多 5,000 个包。验证结果和抓包特征无法证明文件来源。</span>
        </button>
        <input
          hidden
          ref={input}
          type="file"
          accept=".pcap,.cap,.pcapng"
          onChange={(e) => {
            select(e.target.files?.[0])
            e.target.value = ''
          }}
        />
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
