import { useState } from 'react'
import { Link } from 'react-router-dom'
import {
  ArrowRight,
  ArrowUpRight,
  CircleCheck,
  CircleX,
  Download,
  File,
  Files,
  Folder,
  Layers,
  Plus,
  RefreshCw,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react'
import { apiUrl, useProjects, useTasks, useTemplates } from './api'
import { dateTime, kindNames, statusNames, type Task } from './model'
import { Failure, Loading, Status, Tabs } from './ui'

const actions = [
  ['/builder', SlidersHorizontal, '手动构造', '按协议字段逐步构造报文，生成自定义 PCAP'],
  ['/templates', Layers, '模板中心', '使用内置或自定义模板，快速生成常见流量'],
  ['/batch', Files, '批量制作', '用 CSV、JSONL 或参数矩阵批量生成 PCAP 文件'],
  ['/validate', ShieldCheck, 'PCAP 验证', '解析与校验 PCAP 文件，检查协议与数据完整性'],
] as const

function taskLink(task: Task) {
  return (task.kind === 'batch' ? '/batch/' : '/tasks/') + task.id
}

function TaskRows({ tasks }: { tasks: Task[] }) {
  return (
    <div className="table-wrap">
      <table className="task-table">
        <thead>
          <tr>
            <th>任务名称</th>
            <th>类型</th>
            <th>状态</th>
            <th>数据包</th>
            <th>创建时间</th>
            <th>下载</th>
          </tr>
        </thead>
        <tbody>
          {tasks.map((task) => {
            const file = task.downloads.pcap || task.downloads.zip || task.downloads.report
            return (
              <tr key={task.id}>
                <td>
                  <Link className="file-link" title={task.filename || task.name} to={taskLink(task)}>
                    <File />
                    <span>{task.name}</span>
                  </Link>
                </td>
                <td>
                  <div className="row compact">
                    <span className="chip">{kindNames[task.kind]}</span>
                    {task.protocol && task.kind !== 'batch' && (
                      <span className="chip">{task.protocol.toUpperCase()}</span>
                    )}
                  </div>
                </td>
                <td>
                  <Status value={task.status} />
                  {task.status === 'success' && task.validation_status === 'warning' && (
                    <Status value="warning" />
                  )}
                </td>
                <td>{task.packet_count ?? '—'}</td>
                <td>{dateTime(task.started_at)}</td>
                <td>
                  {file ? (
                    <a className="link" href={apiUrl(file)} download title={task.filename || task.name}>
                      <Download />
                      {task.downloads.pcap ? '下载' : task.downloads.zip ? 'ZIP' : '报告'}
                    </a>
                  ) : (
                    '—'
                  )}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

export function TaskList({ projectId, compact = false }: { projectId: string; compact?: boolean }) {
  const tasks = useTasks(projectId)
  const [tab, setTab] = useState('全部')
  const [query, setQuery] = useState('')
  const [status, setStatus] = useState('')
  const [limit, setLimit] = useState(30)
  const matches =
    tasks.data?.filter(
      (task) =>
        (tab === '全部' ||
          kindNames[task.kind] === tab ||
          (compact && tab === '生成' && task.kind === 'batch')) &&
        (!status || task.status === status) &&
        [task.name, task.filename, task.protocol, task.id]
          .join(' ')
          .toLowerCase()
          .includes(query.toLowerCase().trim()),
    ) || []
  const panel = (
    <section className="panel">
      {compact ? (
        <header className="panel-header">
          <h2>最近任务</h2>
          <Link className="link" to="/tasks">
            全部任务
            <ArrowRight />
          </Link>
        </header>
      ) : (
        <div className="panel-header filters">
          <input
            type="search"
            aria-label="搜索任务"
            placeholder="搜索任务、文件名、协议或 ID"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <select aria-label="按状态筛选" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">全部状态</option>
            {(
              [
                'queued',
                'running',
                'paused',
                'success',
                'failed',
                'partial',
                'cancelling',
                'cancelled',
              ] as const
            ).map((s) => (
              <option key={s} value={s}>
                {statusNames[s]}
              </option>
            ))}
          </select>
        </div>
      )}
      <Tabs
        items={compact ? ['全部', '生成', '验证'] : ['全部', '生成', '批量', '验证']}
        value={tab}
        change={setTab}
      />
      <div className="panel-body task-body">
        <Failure error={tasks.error} retry={tasks.refetch} />
        {tasks.isPending && <Loading />}
        {!!matches.length && <TaskRows tasks={matches.slice(0, compact ? 6 : limit)} />}
        {!compact && matches.length > limit && (
          <button type="button" className="btn more" onClick={() => setLimit(limit + 30)}>
            显示更多
          </button>
        )}
        {tasks.isSuccess && !matches.length && (
          <div className="empty">
            {tab === '全部' && !query && !status ? '当前项目暂无任务' : '暂无匹配任务'}
            <Link to={tab === '验证' ? '/validate' : tab === '批量' ? '/batch' : '/builder'} className="link">
              {tab === '验证' ? '验证文件' : tab === '批量' ? '批量制作' : '新建会话'}
              <ArrowRight />
            </Link>
          </div>
        )}
      </div>
    </section>
  )
  if (compact) return panel
  return (
    <div className="page">
      <header className="page-header">
        <h1>任务中心</h1>
        <button type="button" className="btn" disabled={tasks.isFetching} onClick={() => tasks.refetch()}>
          <RefreshCw />
          刷新
        </button>
      </header>
      {panel}
    </div>
  )
}

export function Dashboard({ projectId, onOpenOnboarding }: { projectId: string; onOpenOnboarding?: () => void }) {
  const projects = useProjects()
  const templates = useTemplates(projectId)
  const tasks = useTasks(projectId)
  const stats = [
    ['项目', projects.data?.length, Folder],
    ['模板', templates.data?.length, Layers],
    ['成功任务', tasks.data?.filter((task) => task.status === 'success').length, CircleCheck],
    ['失败任务', tasks.data?.filter((task) => task.status === 'failed').length, CircleX],
  ] as const
  return (
    <div className="page dashboard">
      <header className="page-header">
        <h1>工作台</h1>
        <div className="row">
          {onOpenOnboarding && <button type="button" className="btn" onClick={onOpenOnboarding}><Layers /> 新手指导</button>}
          <Link className="btn primary" to="/builder"><Plus /> 新建会话</Link>
        </div>
      </header>
      <div className="panel metrics">
        {stats.map(([name, count, Icon]) => (
          <div key={name}>
            <Icon />
            <div>
              {name}
              <strong>{count ?? '—'}</strong>
            </div>
          </div>
        ))}
      </div>
      {(projects.isError || templates.isError) && (
        <Failure
          error={projects.error || templates.error}
          retry={() => {
            projects.refetch()
            templates.refetch()
          }}
        />
      )}
      <section>
        <h2>快速开始</h2>
        <div className="quick-start">
          {actions.map(([to, Icon, title, hint]) => (
            <Link to={to} key={to} className="panel">
              <ArrowUpRight className="corner" />
              <span>
                <Icon />
              </span>
              <h3>{title}</h3>
              <p>{hint}</p>
            </Link>
          ))}
        </div>
      </section>
      <TaskList projectId={projectId} compact />
    </div>
  )
}
