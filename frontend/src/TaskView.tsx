import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, Navigate, useLocation, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { ArrowLeft, ChevronDown, Copy, SlidersHorizontal } from 'lucide-react'
import { request } from './api'
import { dateTime, kindNames, type TaskDetail } from './model'
import { Downloads, Failure, Loading, Status } from './ui'
import Timeline from './Timeline'
import { Rebuild } from './Rebuild'

function CaptureDigest({ digest }: { digest: string }) {
  const [message, setMessage] = useState('')
  async function copy() {
    try {
      await navigator.clipboard.writeText(digest)
      setMessage('已复制')
    } catch {
      setMessage('请选中摘要后手动复制。')
    }
  }
  return (
    <div className="capture-digest muted">
      <span>抓包 SHA-256</span>
      <code>{digest}</code>
      <button
        type="button"
        className="icon-btn"
        aria-label="复制 SHA-256"
        title="复制 SHA-256"
        onClick={copy}
      >
        <Copy />
      </button>
      <span role="status">{message}</span>
    </div>
  )
}

interface Props {
  projectId: string
  selectProject: (id: string) => void
}
export default function TaskView({ projectId, selectProject }: Props) {
  const { id } = useParams()
  const location = useLocation()
  const [search] = useSearchParams()
  const navigate = useNavigate()
  const client = useQueryClient()
  const detail = useQuery({
    queryKey: ['task', id],
    queryFn: ({ signal }) =>
      request<TaskDetail>('/tasks/' + encodeURIComponent(id!) + '?compact=true', { signal }),
    refetchInterval: (query) =>
      ['queued', 'running', 'cancelling'].includes(query.state.data?.status || '') ? 2000 : false,
  })
  const cancel = useMutation({
    mutationFn: () => request('/jobs/' + encodeURIComponent(id!) + '/cancel', { method: 'POST' }),
    onSettled: () => detail.refetch(),
  })
  const retry = useMutation({
    mutationFn: () => request<TaskDetail>('/jobs/' + encodeURIComponent(id!) + '/retry', { method: 'POST' }),
    onSuccess: (next) => {
      client.invalidateQueries({ queryKey: ['tasks', next.project_id] })
      navigate('/tasks/' + next.id)
    },
  })
  const task = detail.data
  if (detail.isPending) return <Loading />
  if (!task) return <Failure error={detail.error} retry={detail.refetch} />
  if (task.kind === 'batch') return <Navigate replace to={'/batch/' + task.id} />
  const selection = location.state?.subsetTask === id ? location.state.packetNumbers : undefined
  const initial =
    Array.isArray(selection) && selection.length <= 5000 && selection.every(Number.isInteger)
      ? (selection as number[])
      : undefined
  const requested = Number(search.get('packet'))
  const focus = task.packets?.some((p) => p.index === requested) ? requested : initial?.[0]
  const missingSource = task.kind === 'validate' && !task.input_snapshot.source_sha256
  return (
    <div className="page task-detail">
      <header className="page-header">
        <h1>任务详情</h1>
        <Link className="link" to="/tasks">
          <ArrowLeft />
          返回任务中心
        </Link>
      </header>
      <section className="panel">
        <div className="panel-header">
          <div className="row">
            <h2>{task.name}</h2>
            <Status value={task.status} />
            {task.stage && ['running', 'queued'].includes(task.status) && (
              <button
                className="btn small danger"
                disabled={cancel.isPending}
                onClick={() => cancel.mutate()}
              >
                取消任务
              </button>
            )}
            {missingSource && ['failed', 'cancelled'].includes(task.status) && (
              <Link to="/validate" className="btn small" title="旧任务未保留原件摘要，请重新上传">
                重新上传
              </Link>
            )}
            {!missingSource && !['success', 'queued', 'running', 'cancelling'].includes(task.status) && (
              <button className="btn small" disabled={retry.isPending} onClick={() => retry.mutate()}>
                重试任务
              </button>
            )}
          </div>
          {task.project_id !== projectId ? (
            <button type="button" className="btn small" onClick={() => selectProject(task.project_id)}>
              切换到所属项目
            </button>
          ) : task.kind === 'validate' && task.status === 'success' && task.downloads.pcap ? (
            <Rebuild taskId={task.id} projectId={projectId} sha256={task.capture_sha256} />
          ) : (
            task.kind === 'generate' && (
              <Link className="btn small" to="/builder" state={{ projectId, taskId: task.id }}>
                <SlidersHorizontal />
                载入构造器
              </Link>
            )
          )}
        </div>
        <div className="panel-body stack">
          <div className="row muted">
            <span>{kindNames[task.kind]}</span>
            <span>{dateTime(task.started_at)}</span>
            <span>引擎 {task.engine_version}</span>
            <span>Scapy {task.scapy_version}</span>
            {task.random_seed != null && <span>随机种子 {task.random_seed}</span>}
          </div>
          {task.error_message && <Failure error={task.error_message} />}
          <Failure error={detail.error} retry={detail.refetch} />
          <Failure error={cancel.error} />
          <Failure error={retry.error} />
          <Downloads task={task} />
          {'config_only' in task && !!task.config_only && (
            <p className="scope-note">制品已移除。生成配置与日志仍在，可载入构造器重新生成。</p>
          )}
          {task.capture_sha256 && <CaptureDigest key={task.id} digest={task.capture_sha256} />}
          {task.downloads.pcap && task.project_id === projectId && (
            <div className="row">
              <Link className="link" to={'/analysis?task=' + task.id}>
                查看会话与对比
              </Link>
            </div>
          )}
          <details className="disclosure">
            <summary>
              任务日志和配置快照
              <ChevronDown />
            </summary>
            <div className="panel-body stack">
              <div className="mono">{task.id}</div>
              {task.logs.map((log, i) => (
                <div key={i}>
                  <span className="muted">{dateTime(log.time)}</span>　{log.message}
                </div>
              ))}
              <pre>{JSON.stringify(task.input_snapshot, null, 2)}</pre>
            </div>
          </details>
        </div>
      </section>
      {task.report && (
        <Timeline
          key={task.id + '-' + location.key}
          initialPacket={focus}
          taskId={task.compact ? task.id : undefined}
          subset={
            task.downloads.pcap && projectId === task.project_id
              ? { taskId: task.id, projectId, initial }
              : undefined
          }
          packets={task.packets}
          report={task.report}
          showReport={task.kind === 'validate'}
        />
      )}
    </div>
  )
}
