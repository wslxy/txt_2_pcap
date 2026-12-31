import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  ArrowRight,
  ArrowUpRight,
  CircleCheck,
  CircleX,
  TriangleAlert,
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
import { request, useProjects, useTasks, useTemplateSummaries } from './api'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { dateTime, kindNames, statusNames, type Task } from './model'
import { Failure, Loading, Modal, SafeDownload, Status, Tabs } from './ui'

const actions = [
  ['/builder', SlidersHorizontal, '手动构造', '按协议字段逐步构造报文，生成自定义 PCAP'],
  ['/templates', Layers, '模板中心', '使用内置或自定义模板，快速生成常见流量'],
  ['/batch', Files, '批量制作', '用 CSV、JSONL 或参数矩阵批量生成 PCAP 文件'],
  ['/validate', ShieldCheck, 'PCAP 验证', '一次检查多份抓包，定位异常并对比会话'],
] as const

function taskLink(task: Task) {
  return (task.kind === 'batch' ? '/batch/' : '/tasks/') + task.id
}

function TaskRows({
  tasks,
  duplicates,
  showGroup,
}: {
  tasks: Task[]
  duplicates?: Map<string, number>
  showGroup: (digest: string) => void
}) {
  return (
    <div className="table-wrap">
      <table className="task-table">
        <caption className="sr-only">任务列表</caption>
        <thead>
          <tr>
            <th scope="col">任务名称</th>
            <th scope="col">类型</th>
            <th scope="col">状态</th>
            <th scope="col">数据包</th>
            <th scope="col">创建时间</th>
            <th scope="col">下载</th>
          </tr>
        </thead>
        <tbody>
          {tasks.map((task) => {
            const file = task.downloads.pcap || task.downloads.zip || task.downloads.report
            const count = task.capture_sha256 && duplicates?.get(task.capture_sha256)
            return (
              <tr key={task.id}>
                <td>
                  <Link className="file-link" title={task.filename || task.name} to={taskLink(task)}>
                    <File />
                    <span>{task.name}</span>
                  </Link>
                  {!!count && count > 1 && (
                    <button
                      type="button"
                      className="link duplicate-link"
                      title="按完整 SHA-256 查看本项目中的所有相同抓包"
                      onClick={() => showGroup(task.capture_sha256!)}
                    >
                      相同抓包 × {count} · {task.capture_sha256?.slice(0, 8)}
                    </button>
                  )}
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
                  <div className="task-outcome">
                    <div className="row compact">
                      <Status value={task.status} />
                      {task.status === 'success' && task.validation_status === 'warning' && (
                        <Status value="warning" />
                      )}
                    </div>
                    {['success', 'failed', 'partial', 'cancelled'].includes(task.status) && (
                      <small className="muted">
                        结构{task.wire_status ? statusNames[task.wire_status] : '未记录'} ·{' '}
                        <span className={task.semantic_status === 'partial' ? 'partial-note' : undefined}>
                          语义
                          {task.semantic_status === 'partial'
                            ? '部分检查'
                            : task.semantic_status
                              ? statusNames[task.semantic_status]
                              : '未记录'}
                        </span>
                      </small>
                    )}
                  </div>
                </td>
                <td>{task.packet_count ?? '—'}</td>
                <td>{dateTime(task.started_at)}</td>
                <td>
                  {file ? (
                    <SafeDownload
                      className="link"
                      href={file}
                      filename={task.filename || task.name}
                      title={task.filename || task.name}
                    >
                      <Download />
                      {task.downloads.pcap ? '下载' : task.downloads.zip ? 'ZIP' : '报告'}
                    </SafeDownload>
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

interface CleanupResult {
  task_ids: string[]
  count: number
  bytes: number
  deleted: boolean
}

function Cleanup({ projectId, close }: { projectId: string; close: () => void }) {
  const [days, setDays] = useState('30')
  const cache = useQueryClient()
  const cleanup = useMutation({
    mutationFn: (ids?: string[]) =>
      request<CleanupResult>('/projects/' + encodeURIComponent(projectId) + '/cleanup', {
        method: 'POST',
        body: JSON.stringify({ days: Number(days), confirmed_ids: ids }),
      }),
    onSuccess: (result) => {
      if (result.deleted) {
        for (const id of result.task_ids) {
          for (const key of ['batch', 'task', 'packet']) cache.removeQueries({ queryKey: [key, id] })
        }
        cache.invalidateQueries({ queryKey: ['tasks', projectId] })
        cache.invalidateQueries({ queryKey: ['ready'] })
      }
    },
  })
  const result = cleanup.data
  return (
    <Modal
      title="清理历史任务"
      close={() => {
        if (!cleanup.isPending) close()
      }}
    >
      <div className="stack">
        <p>清理当前项目中已结束的任务及其文件。运行中和下载中的任务会保留。</p>
        <label className="field">
          保留最近几天的记录
          <input
            type="number"
            min={0}
            max={36500}
            value={days}
            disabled={cleanup.isPending}
            onChange={(e) => {
              setDays(e.target.value)
              cleanup.reset()
            }}
          />
          <small>填 0 可预览全部已结束的任务。</small>
        </label>
        <Failure error={cleanup.error} />
        {result && (
          <p role="status">
            {result.deleted ? '已清理' : '将永久删除'} {result.count} 个任务，文件共{' '}
            {result.bytes.toLocaleString()} 字节。
          </p>
        )}
        <div className="row end">
          <button className="btn" disabled={cleanup.isPending} onClick={close}>
            关闭
          </button>
          {!result && (
            <button
              className="btn primary"
              disabled={cleanup.isPending || !days}
              onClick={() => cleanup.mutate(undefined)}
            >
              预览清理
            </button>
          )}
          {!!result?.count && !result.deleted && (
            <button
              className="btn danger"
              disabled={cleanup.isPending}
              onClick={() => cleanup.mutate(result.task_ids)}
            >
              确认永久删除
            </button>
          )}
        </div>
      </div>
    </Modal>
  )
}

export function TaskList({ projectId, compact = false }: { projectId: string; compact?: boolean }) {
  const [cleaning, setCleaning] = useState(false)
  const tasks = useTasks(projectId)
  const [tab, setTab] = useState('全部')
  const [query, setQuery] = useState('')
  const [status, setStatus] = useState('')
  const [coverage, setCoverage] = useState('')
  const [onlyDuplicates, setOnlyDuplicates] = useState(false)
  const [group, setGroup] = useState('')
  const duplicates = useMemo(() => {
    const counts = new Map<string, number>()
    if (!compact)
      for (const t of tasks.data || []) {
        if (!t.downloads.pcap || !t.capture_sha256) continue
        counts.set(t.capture_sha256, (counts.get(t.capture_sha256) || 0) + 1)
      }
    return counts
  }, [tasks.data, compact])
  const [limit, setLimit] = useState(30)
  function showGroup(digest: string) {
    setGroup(digest)
    setTab('全部')
    setStatus('')
    setCoverage('')
    setOnlyDuplicates(false)
    setQuery('')
    setLimit(30)
  }
  const matches =
    tasks.data?.filter(
      (task) =>
        (tab === '全部' ||
          kindNames[task.kind] === tab ||
          (compact && tab === '生成' && task.kind === 'batch')) &&
        (!status || task.status === status) &&
        (!coverage || (task.semantic_status || 'unknown') === coverage) &&
        (!onlyDuplicates || (duplicates.get(task.capture_sha256 || '') || 0) > 1) &&
        (!group || group === task.capture_sha256) &&
        [task.name, task.filename, task.protocol, task.id, task.capture_sha256]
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
            placeholder="任务、文件名、协议、ID 或 SHA-256"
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
          <select aria-label="按语义覆盖筛选" value={coverage} onChange={(e) => setCoverage(e.target.value)}>
            <option value="">全部语义检查</option>
            <option value="partial">部分检查</option>
            <option value="passed">语义通过</option>
            <option value="failed">语义失败</option>
            <option value="unknown">未记录</option>
          </select>
          <label className="check-row">
            <input
              type="checkbox"
              checked={onlyDuplicates}
              onChange={(event) => setOnlyDuplicates(event.target.checked)}
            />
            仅重复抓包
          </label>
          {group && (
            <div className="row duplicate-group">
              <span>
                同一抓包 · SHA-256 <code>{group}</code>
              </span>
              <button type="button" className="link" onClick={() => setGroup('')}>
                退出分组
              </button>
            </div>
          )}
          {onlyDuplicates && (
            <p className="muted duplicate-group">
              按本项目保存的完整 SHA-256 识别。未记录摘要的旧任务不参与分组。
            </p>
          )}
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
        {!!matches.length && (
          <TaskRows
            tasks={matches.slice(0, compact ? 6 : limit)}
            duplicates={duplicates}
            showGroup={showGroup}
          />
        )}
        {!compact && matches.length > limit && (
          <button type="button" className="btn more" onClick={() => setLimit(limit + 30)}>
            显示更多
          </button>
        )}
        {tasks.isSuccess && !matches.length && (
          <div className="empty">
            {tab === '全部' && !query && !status && !coverage && !group && !onlyDuplicates
              ? '当前项目暂无任务'
              : '暂无匹配任务'}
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
        <div className="row">
          <button className="btn" onClick={() => setCleaning(true)}>
            清理历史
          </button>
          <button type="button" className="btn" disabled={tasks.isFetching} onClick={() => tasks.refetch()}>
            <RefreshCw />
            刷新
          </button>
        </div>
      </header>
      {panel}
      {cleaning && <Cleanup projectId={projectId} close={() => setCleaning(false)} />}
    </div>
  )
}

export function Dashboard({
  projectId,
  onOpenOnboarding,
}: {
  projectId: string
  onOpenOnboarding?: () => void
}) {
  const projects = useProjects()
  const templates = useTemplateSummaries(projectId)
  const tasks = useTasks(projectId)
  const stats = [
    ['项目', projects.data?.length, Folder],
    ['模板', templates.data?.length, Layers],
    ['成功任务', tasks.data?.filter((task) => task.status === 'success').length, CircleCheck],
    ['部分完成', tasks.data?.filter((task) => task.status === 'partial').length, TriangleAlert],
    ['失败任务', tasks.data?.filter((task) => task.status === 'failed').length, CircleX],
    ['已取消', tasks.data?.filter((task) => task.status === 'cancelled').length, CircleX],
  ] as const
  return (
    <div className="page dashboard">
      <header className="page-header">
        <h1>工作台</h1>
        <div className="row">
          {onOpenOnboarding && (
            <button id="open-guide" type="button" className="btn" onClick={onOpenOnboarding}>
              <Layers /> 新手指导
            </button>
          )}
          <Link className="btn primary" to="/builder">
            <Plus /> 新建会话
          </Link>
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
        {tasks.data?.some((t) => ['running', 'queued', 'paused', 'cancelling'].includes(t.status)) && (
          <footer className="task-breakdown row">
            {(['running', 'queued', 'paused', 'cancelling'] as const).map((status) => {
              const count = tasks.data.filter((t) => t.status === status).length
              return count ? (
                <span key={status}>
                  {statusNames[status]} <b>{count}</b>
                </span>
              ) : null
            })}
          </footer>
        )}
      </div>
      {(projects.isError || templates.isError || tasks.isError) && (
        <Failure
          error={projects.error || templates.error || tasks.error}
          retry={() => {
            projects.refetch()
            templates.refetch()
            tasks.refetch()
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
