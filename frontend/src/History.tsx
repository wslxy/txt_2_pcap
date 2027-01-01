import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowRight, Download, File, RefreshCw, Star, Trash2, Undo2, Settings } from 'lucide-react'
import { request, useTasks } from './api'
import { dateTime, kindNames, statusNames, type Task } from './model'
import { Failure, Loading, Modal, SafeDownload, Status, Tabs } from './ui'
import './history.css'
import { useLanguage } from './language'

interface HistoryTask extends Task {
  favorite?: boolean
  config_only?: boolean
}
interface RecordInfo {
  id: string
  name: string
  kind: Task['kind']
  bytes: number
  filename: string | null
  finished_at: string | null
  trashed_at: string | null
  config_only: boolean
}
interface Inventory {
  retention_days: number
  busy: boolean
  bytes: number
  trash_bytes: number
  sizes: Record<string, number>
  trash: RecordInfo[]
  protected_ids: string[]
}
const operations = {
  trash: ['移入回收站', '确认移入回收站', '已移入回收站'],
  restore: ['恢复任务', '确认恢复', '已恢复'],
  purge: ['从回收站永久删除', '确认永久删除', '已永久删除'],
  files: ['只保留生成配置', '确认移除文件', '已移除制品'],
  deduplicate: ['重复抓包整理', '确认移入回收站', '已移入回收站'],
  cleanup: ['清理历史任务', '确认永久删除', '已清理'],
  retention: ['自动保留设置', '保存设置', '已保存设置，移入回收站'],
} as const
interface Action {
  kind: keyof typeof operations
  ids?: string[]
  scope: string
}
interface Review {
  action: Action['kind']
  applied: boolean
  tasks: RecordInfo[]
  skipped: { id: string; name: string; reason: string }[]
  count: number
  task_ids: string[]
  bytes: number
  fingerprint: string
  pending?: number
}
function size(value?: number) {
  if (value == null) return '—'
  if (value < 1024) return value.toLocaleString() + ' B'
  if (value < 1024 * 1024) return (value / 1024).toFixed(1) + ' KiB'
  return (value / 1024 / 1024).toFixed(1) + ' MiB'
}
const ended = (task: Task) => ['success', 'failed', 'partial', 'cancelled'].includes(task.status)

function Cleanup({
  endpoint,
  action,
  retention,
  close,
  applied,
}: {
  endpoint: string
  action: Action
  retention: number
  close: () => void
  applied: (result: Review) => void
}) {
  const { kind, ids, scope } = action
  const policy = kind === 'retention'
  const [days, setDays] = useState(policy ? String(retention) : '30')
  const [title, confirm, success] = operations[kind]
  const permanent = kind === 'purge' || kind === 'cleanup'
  const effect = permanent
    ? '永久删除'
    : kind === 'restore'
      ? '恢复'
      : kind === 'files'
        ? '移除制品'
        : '移入回收站'
  const cleanup = useMutation({
    mutationFn: (fingerprint?: string) =>
      request<Review>(endpoint + (policy ? '/retention' : ''), {
        method: 'POST',
        body: JSON.stringify(
          policy
            ? { days: Number(days), fingerprint }
            : {
                action: kind,
                task_ids: ids,
                days: kind === 'cleanup' ? Number(days) : undefined,
                fingerprint,
              },
        ),
      }),
    onSuccess: (result) => {
      if (result.applied) applied(result)
    },
  })
  const result = cleanup.data
  const disabled = cleanup.isPending || !!result?.applied
  return (
    <Modal
      title={title}
      close={() => {
        if (!cleanup.isPending) close()
      }}
    >
      <div className="stack history-dialog">
        <strong>{scope}</strong>
        {kind === 'cleanup' && (
          <>
            <p className="scope-note">
              此操作永久删除本项目中符合天数的历史及文件，不经过回收站。要保留恢复机会，请先勾选任务再移入回收站。
            </p>
            <label className="field">
              保留最近几天的记录
              <input
                type="number"
                min={0}
                max={36500}
                value={days}
                disabled={disabled}
                onChange={(e) => {
                  setDays(e.target.value)
                  cleanup.reset()
                }}
              />
              <small>填 0 可预览全部符合条件的历史。收藏、正在使用及回收站中的任务会保留。</small>
            </label>
          </>
        )}
        {policy && (
          <>
            <label className="field">
              自动保留时间
              <select
                value={days}
                disabled={disabled}
                onChange={(e) => {
                  setDays(e.target.value)
                  cleanup.reset()
                }}
              >
                <option value="0">永久保留</option>
                {[7, 30, 90].map((d) => (
                  <option key={d} value={d}>
                    {d} 天
                  </option>
                ))}
              </select>
            </label>
            <p>
              保存后、服务启动时和本项目创建任务时检查到期记录。超过保留天数的已结束任务只移入回收站。收藏和使用中的任务受保护。恢复后重新计时。
            </p>
          </>
        )}
        {kind === 'deduplicate' && (
          <p>
            只在选定范围内按完整 SHA-256
            分组。优先保留受保护的抓包，其次保留可重新构造的生成任务，再按最新记录保留。受保护的副本都不会被移除。
          </p>
        )}
        {kind === 'files' && (
          <p className="scope-note">
            仅适用于成功的单次生成任务。永久移除抓包、报告和时间线，配置及日志仍保留，可能包含明文。可从任务详情重新载入构造器。
          </p>
        )}
        {kind === 'purge' && <p className="scope-note">永久删除所列任务及所有文件。此操作无法恢复。</p>}
        {['trash', 'deduplicate', 'retention'].includes(kind) && (
          <p className="muted">
            回收站不释放磁盘空间。可在此项目中恢复，清空或删除项目后无法找回。项目 ZIP 不包含回收站。
          </p>
        )}
        <Failure error={cleanup.error} />
        {result && (
          <>
            <p role="status" className={permanent && !result.applied ? 'history-danger' : ''}>
              {result.applied ? success : '将' + effect} {result.count} 个任务，涉及 {size(result.bytes)}{' '}
              文件。
              {!!result.pending && '部分文件暂时被占用，服务重启时会重试清理。'}
            </p>
            {!!result.tasks.length && (
              <ul className="history-items" aria-label="任务预览" tabIndex={0}>
                {result.tasks.map((t) => (
                  <li key={t.id}>
                    <div>
                      <strong>{t.name}</strong>
                      <small>
                        {kindNames[t.kind]} · {dateTime(t.finished_at || undefined)} · {t.id.slice(0, 8)}
                      </small>
                      {t.filename && <code>{t.filename}</code>}
                    </div>
                    <span>{size(t.bytes)}</span>
                  </li>
                ))}
              </ul>
            )}
            {!!result.skipped.length && (
              <details className="history-skipped">
                <summary>保留 {result.skipped.length} 个任务，查看原因</summary>
                {result.skipped.map((t) => (
                  <p key={t.id}>
                    {t.name} · {t.reason}
                  </p>
                ))}
              </details>
            )}
          </>
        )}
        <div className="row end">
          <button type="button" className="btn" onClick={close} disabled={cleanup.isPending}>
            关闭
          </button>
          {!result && (
            <button
              type="button"
              className="btn primary"
              onClick={() => cleanup.mutate(undefined)}
              disabled={
                disabled ||
                !days ||
                !Number.isInteger(Number(days)) ||
                Number(days) < 0 ||
                Number(days) > 36500
              }
            >
              {cleanup.isPending ? '正在核对…' : policy ? '预览影响' : '预览清理'}
            </button>
          )}
          {result && !result.applied && (!!result.count || policy) && (
            <button
              type="button"
              className={'btn ' + (permanent || kind === 'files' ? 'danger' : 'primary')}
              disabled={disabled}
              onClick={() => cleanup.mutate(result.fingerprint)}
            >
              {confirm}
            </button>
          )}
        </div>
      </div>
    </Modal>
  )
}

interface RowActions {
  sizes?: Record<string, number>
  selected: Set<string>
  locked: Set<string>
  pending: boolean
  toggle: (id: string) => void
  favorite: (task: HistoryTask) => void
  remove: (task: HistoryTask) => void
}

function taskLink(task: Task) {
  return (task.kind === 'batch' ? '/batch/' : '/tasks/') + task.id
}

function TaskRows({
  tasks,
  duplicates,
  showGroup,
  actions,
}: {
  actions?: RowActions
  tasks: HistoryTask[]
  duplicates?: Map<string, number>
  showGroup: (digest: string) => void
}) {
  const en = useLanguage() === 'en'
  return (
    <div className="table-wrap">
      <table className="task-table">
        <caption className="sr-only">任务列表</caption>
        <thead>
          <tr>
            {(en
              ? ['Task', 'Type', 'Status', 'Packets', 'Created', 'Download']
              : ['任务名称', '类型', '状态', '数据包', '创建时间', '下载']
            ).map((h) => (
              <th scope="col" key={h}>
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {tasks.map((task) => {
            const file = task.downloads.pcap || task.downloads.zip || task.downloads.report
            const locked = !ended(task) || !!task.favorite || actions?.locked.has(task.id)
            const count = task.capture_sha256 && duplicates?.get(task.capture_sha256)
            return (
              <tr key={task.id}>
                <td>
                  <div className="history-name">
                    {actions && (
                      <input
                        type="checkbox"
                        aria-label={'勾选任务 ' + task.name}
                        checked={!locked && actions.selected.has(task.id)}
                        disabled={locked}
                        onChange={() => actions.toggle(task.id)}
                      />
                    )}
                    <Link className="file-link" title={task.filename || task.name} to={taskLink(task)}>
                      <File />
                      <span>{task.name}</span>
                    </Link>
                    {actions && (
                      <button
                        type="button"
                        className="icon-btn history-pin"
                        title={task.favorite ? '取消收藏后可清理' : '收藏并保护任务'}
                        aria-label={(task.favorite ? '取消收藏 ' : '收藏任务 ') + task.name}
                        aria-pressed={!!task.favorite}
                        disabled={actions.pending}
                        onClick={() => actions.favorite(task)}
                      >
                        <Star fill={task.favorite ? 'currentColor' : 'none'} />
                      </button>
                    )}
                  </div>
                  {task.config_only && <span className="chip">仅保留配置</span>}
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
                    <span className="chip">{en ? task.kind : kindNames[task.kind]}</span>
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
                        {en ? (
                          'Structure ' +
                          (task.wire_status || 'unknown') +
                          ' · Semantic ' +
                          (task.semantic_status || 'unknown')
                        ) : (
                          <>
                            结构{task.wire_status ? statusNames[task.wire_status] : '未记录'} ·{' '}
                            <span className={task.semantic_status === 'partial' ? 'partial-note' : undefined}>
                              语义
                              {task.semantic_status === 'partial'
                                ? '部分检查'
                                : task.semantic_status
                                  ? statusNames[task.semantic_status]
                                  : '未记录'}
                            </span>
                          </>
                        )}
                      </small>
                    )}
                  </div>
                </td>
                <td>{task.packet_count ?? '—'}</td>
                <td>
                  {dateTime(task.started_at)}
                  {actions && <small className="history-size muted">{size(actions.sizes?.[task.id])}</small>}
                </td>
                <td>
                  <div className="history-row-actions">
                    {file ? (
                      <SafeDownload
                        className="link"
                        href={file}
                        filename={task.filename || task.name}
                        title={task.filename || task.name}
                      >
                        <Download />
                        {task.downloads.pcap
                          ? en
                            ? 'Get'
                            : '下载'
                          : task.downloads.zip
                            ? 'ZIP'
                            : en
                              ? 'Report'
                              : '报告'}
                      </SafeDownload>
                    ) : (
                      '—'
                    )}
                    {actions && (
                      <button
                        type="button"
                        className="icon-btn danger"
                        disabled={locked}
                        title={locked ? '收藏或正在使用，已保护' : '移入回收站'}
                        aria-label={'移入回收站 ' + task.name}
                        onClick={() => actions.remove(task)}
                      >
                        <Trash2 />
                      </button>
                    )}
                  </div>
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
  const en = useLanguage() === 'en'
  const [review, setReview] = useState<Action>()
  const [trash, setTrash] = useState(false)
  const [picked, setPicked] = useState(new Set<string>())
  const [favorites, setFavorites] = useState(false)
  const endpoint = '/projects/' + encodeURIComponent(projectId) + '/history'
  const cache = useQueryClient()
  const tasks = useTasks(projectId)
  const history = useQuery({
    queryKey: ['history', projectId],
    enabled: !compact,
    queryFn: ({ signal }) => request<Inventory>(endpoint, { signal }),
    refetchOnMount: 'always',
    refetchInterval: (query) => (query.state.data?.busy || tasks.data?.some((t) => !ended(t)) ? 5000 : false),
  })
  const inventory = history.data
  const bin = inventory?.trash || []
  const policy = inventory?.retention_days || 0
  const locked = useMemo(() => new Set(inventory?.protected_ids || []), [inventory])
  function refresh() {
    void cache.invalidateQueries({ queryKey: ['tasks', projectId] })
    void cache.invalidateQueries({ queryKey: ['history', projectId] })
  }
  function applied(result: Review) {
    setPicked(new Set())
    const ids = new Set(result.task_ids)
    cache.removeQueries({
      predicate: ({ queryKey }) =>
        ['batch', 'batch-item', 'task', 'packet', 'builder-source', 'analysis'].includes(
          String(queryKey[0]),
        ) &&
        (queryKey[0] === 'analysis' ||
          queryKey[0] === 'batch-item' ||
          queryKey.some((k) => typeof k === 'string' && ids.has(k))),
    })
    refresh()
    void cache.invalidateQueries({ queryKey: ['ready'] })
    if (result.action === 'retention') void cache.invalidateQueries({ queryKey: ['projects'] })
  }
  const favorite = useMutation({
    mutationFn: (task: HistoryTask) =>
      request(endpoint + '/favorite', {
        method: 'POST',
        body: JSON.stringify({ task_id: task.id, favorite: !task.favorite }),
      }),
    onSuccess: (_, task) => {
      setPicked((current) => {
        const next = new Set(current)
        next.delete(task.id)
        return next
      })
      void cache.invalidateQueries({ queryKey: ['task', task.id] })
      refresh()
    },
  })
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
    setFavorites(false)
    setQuery('')
    setLimit(30)
  }
  const matches: HistoryTask[] =
    tasks.data?.filter(
      (task) =>
        (tab === '全部' ||
          kindNames[task.kind] === tab ||
          (compact && tab === '生成' && task.kind === 'batch')) &&
        (!status || task.status === status) &&
        (!coverage || (task.semantic_status || 'unknown') === coverage) &&
        (!favorites || (task as HistoryTask).favorite) &&
        (!onlyDuplicates || (duplicates.get(task.capture_sha256 || '') || 0) > 1) &&
        (!group || group === task.capture_sha256) &&
        [task.name, task.filename, task.protocol, task.id, task.capture_sha256]
          .join(' ')
          .toLowerCase()
          .includes(query.toLowerCase().trim()),
    ) || []
  const filtered =
    tab !== '全部' || !!query.trim() || !!status || !!coverage || onlyDuplicates || !!group || favorites
  const candidates = matches.filter((t) => ended(t) && !t.favorite && !locked.has(t.id))
  const checked = candidates.filter((t) => picked.has(t.id))
  const selection = checked.length ? checked : matches
  const manage = (kind: Action['kind'], chosen: HistoryTask[], scope: string) =>
    setReview({ kind, ids: chosen.map((t) => t.id), scope })
  const groupCount = new Map<string, number>()
  for (const t of selection)
    if (t.capture_sha256 && t.downloads.pcap)
      groupCount.set(t.capture_sha256, (groupCount.get(t.capture_sha256) || 0) + 1)
  const canDedupe = [...groupCount.values()].some((n) => n > 1)
  const selectedScope = checked.length
    ? '已勾选 ' + checked.length + ' 个任务'
    : (filtered ? '当前筛选结果' : '当前项目全部任务') + ' · ' + matches.length + ' 个任务'
  function clearSelection() {
    setPicked(new Set())
    setLimit(30)
  }
  const panel = (
    <section className="panel">
      {compact ? (
        <header className="panel-header">
          <h2>{en ? 'Recent tasks' : '最近任务'}</h2>
          <Link className="link" to="/tasks">
            {en ? 'View all' : '全部任务'}
            <ArrowRight />
          </Link>
        </header>
      ) : (
        <div className="panel-header filters" onChangeCapture={clearSelection}>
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
          <label className="check-row">
            <input
              type="checkbox"
              checked={favorites}
              onChange={(event) => setFavorites(event.target.checked)}
            />
            仅收藏
          </label>
          {group && (
            <div className="row duplicate-group">
              <span>
                同一抓包 · SHA-256 <code>{group}</code>
              </span>
              <button
                type="button"
                className="link"
                onClick={() => {
                  clearSelection()
                  setGroup('')
                }}
              >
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
        change={(value) => {
          clearSelection()
          setTab(value)
        }}
      />
      <div className="panel-body task-body">
        {!compact && (
          <>
            <Failure error={history.error} retry={history.refetch} />
            <Failure error={favorite.error} />
            <div className="row history-tools">
              <label className="check-row">
                <input
                  type="checkbox"
                  disabled={!candidates.length}
                  checked={!!candidates.length && candidates.length === checked.length}
                  onChange={(e) => setPicked(new Set(e.target.checked ? candidates.map((t) => t.id) : []))}
                />
                全选可操作项
              </label>
              <span className="muted">
                已选 {checked.length} / {matches.length}
              </span>
              {checked.length > 0 && (
                <button className="btn small" onClick={() => manage('trash', checked, selectedScope)}>
                  <Trash2 />
                  移入回收站
                </button>
              )}
              {checked.length > 0 &&
                checked.every((t) => t.kind === 'generate' && t.downloads.pcap && t.status === 'success') && (
                  <button className="btn small" onClick={() => manage('files', checked, selectedScope)}>
                    只保留生成配置
                  </button>
                )}
              {canDedupe && (
                <button className="btn small" onClick={() => manage('deduplicate', selection, selectedScope)}>
                  每组保留一份
                </button>
              )}
              {filtered && !checked.length && (
                <button
                  className="btn small"
                  disabled={!candidates.length}
                  onClick={() => manage('trash', matches, selectedScope)}
                >
                  清理筛选结果
                </button>
              )}
            </div>
          </>
        )}
        <Failure error={tasks.error} retry={tasks.refetch} />
        {tasks.isPending && <Loading />}
        {!!matches.length && (
          <TaskRows
            tasks={matches.slice(0, compact ? 6 : limit)}
            duplicates={duplicates}
            showGroup={(s) => {
              clearSelection()
              showGroup(s)
            }}
            actions={
              compact
                ? undefined
                : {
                    sizes: inventory?.sizes,
                    locked,
                    selected: picked,
                    pending: favorite.isPending,
                    toggle: (id) =>
                      setPicked((current) => {
                        const next = new Set(current)
                        if (next.has(id)) next.delete(id)
                        else next.add(id)
                        return next
                      }),
                    favorite: (task) => favorite.mutate(task),
                    remove: (task) => manage('trash', [task], '单个任务'),
                  }
            }
          />
        )}
        {!compact && matches.length > limit && (
          <button type="button" className="btn more" onClick={() => setLimit(limit + 30)}>
            显示更多
          </button>
        )}
        {tasks.isSuccess && !matches.length && (
          <div className="empty">
            {en
              ? !filtered
                ? 'No tasks yet'
                : 'No matching tasks'
              : !filtered
                ? '当前项目暂无任务'
                : '暂无匹配任务'}
            <Link to={tab === '验证' ? '/validate' : tab === '批量' ? '/batch' : '/builder'} className="link">
              {en
                ? tab === '验证'
                  ? 'Check a capture'
                  : tab === '批量'
                    ? 'Batch'
                    : 'New session'
                : tab === '验证'
                  ? '验证文件'
                  : tab === '批量'
                    ? '批量制作'
                    : '新建会话'}
              <ArrowRight />
            </Link>
          </div>
        )}
      </div>
    </section>
  )
  if (compact) return panel
  return (
    <div className="page history-page">
      <header className="page-header">
        <h1>任务中心</h1>
        <div className="row">
          <button
            className="btn"
            disabled={!inventory}
            onClick={() => {
              setTrash(!trash)
              clearSelection()
            }}
          >
            {trash ? '返回任务列表' : '回收站（' + bin.length + '）'}
          </button>
          {!trash && !filtered && !checked.length && (
            <button
              className="btn"
              onClick={() => setReview({ kind: 'cleanup', scope: '当前项目全部历史 · 按保留天数清理' })}
            >
              清理历史
            </button>
          )}
          <button
            type="button"
            className="btn"
            disabled={tasks.isFetching || history.isFetching}
            onClick={refresh}
          >
            <RefreshCw />
            刷新
          </button>
        </div>
      </header>
      {inventory && (
        <div className="row history-space">
          <span>
            已结束任务 {size(inventory.bytes)}　回收站 {size(inventory.trash_bytes)}
          </span>
          <button
            type="button"
            className="link"
            onClick={() => setReview({ kind: 'retention', scope: '当前项目 · 历史任务' })}
          >
            <Settings />
            {policy ? '保留 ' + policy + ' 天' : '永久保留'}
          </button>
        </div>
      )}
      {trash ? (
        <section className="panel panel-body stack">
          <div className="panel-header">
            <h2>回收站</h2>
            <button
              className="btn small danger"
              disabled={!bin.length}
              onClick={() => setReview({ kind: 'purge', ids: bin.map((t) => t.id), scope: '回收站全部任务' })}
            >
              清空回收站
            </button>
          </div>
          <p className="muted">
            此处任务及文件仍占用本机空间，不随项目 ZIP 导出。恢复后重新计算自动保留时间。
          </p>
          <Failure error={history.error} retry={history.refetch} />
          {!bin.length && <div className="empty">回收站为空</div>}
          <ul className="history-items history-trash">
            {bin.map((t) => (
              <li key={t.id}>
                <div>
                  <strong>{t.name}</strong>
                  <small>
                    {kindNames[t.kind]} · {size(t.bytes)} · 移入时间 {dateTime(t.trashed_at || undefined)} ·{' '}
                    {t.id.slice(0, 8)}
                  </small>
                  {t.filename && <code>{t.filename}</code>}
                </div>
                <div className="row">
                  <button
                    className="btn small"
                    onClick={() => setReview({ kind: 'restore', ids: [t.id], scope: '回收站 · 单个任务' })}
                  >
                    <Undo2 />
                    恢复
                  </button>
                  <button
                    className="btn small danger"
                    onClick={() => setReview({ kind: 'purge', ids: [t.id], scope: '回收站 · 单个任务' })}
                  >
                    永久删除
                  </button>
                </div>
              </li>
            ))}
          </ul>
        </section>
      ) : (
        panel
      )}
      {review && (
        <Cleanup
          endpoint={endpoint}
          action={review}
          close={() => setReview(undefined)}
          retention={policy}
          applied={applied}
        />
      )}
    </div>
  )
}
