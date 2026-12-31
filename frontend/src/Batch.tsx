import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { ArrowLeft, Download, ListChecks, Pause, Play, RotateCw, Square } from 'lucide-react'
import { request, useTasks, useTemplateSummaries } from './api'
import { dateTime, type Packet, type Report, type Task } from './model'
import Timeline from './Timeline'
import { Downloads, Failure, ImportFile, Loading, SafeDownload, Status, Tabs } from './ui'
import { Coverage, RowEditor, usePreflight, type Corrections, type Item, type Preview } from './BatchReview'

const examples = {
  CSV: 'template_id,client_ip,server_ip,url,response_status,response_body,seed,capture_profile\nhttp-get,192.0.2.10,203.0.113.10,/welcome,200,你好,12,lan\nhttp-404,192.0.2.11,203.0.113.10,/missing,404,未找到页面,13,fixed',
  JSONL:
    '{"template_id":"http-post","seed":10,"capture_profile":"lan","rtt_ms":2,"server_delay_ms":5}\n{"protocol":"dns","dns_name":"example.test","capture_profile":"fixed","interval":0.1}\n{"protocol":"icmp","request_body":"ping"}',
  参数矩阵:
    '{\n  "client_ip": ["192.0.2.10", "192.0.2.11"],\n  "method": ["GET", "POST"],\n  "response_status": [200, 404],\n  "capture_profile": ["lan"]\n}',
}
const formats = { CSV: 'csv', JSONL: 'jsonl', 参数矩阵: 'matrix' }
const extensions = { CSV: 'csv', JSONL: 'jsonl', 参数矩阵: 'json' }
const instructions = {
  CSV: '首行填写字段名，每行一条会话。带换行的字段用双引号包裹。',
  JSONL: '每行写一个 JSON 会话对象，支持 template_id、seed 和 overrides。',
  参数矩阵: '每个字段使用非空数组。系统按笛卡尔积展开组合，最多 500 条。',
}
const inProgress = ['queued', 'running', 'paused', 'cancelling']
type Mode = keyof typeof formats
interface BatchTask extends Task {
  completed: number
  succeeded: number
  failed_count: number
  total: number
  items: Item[]
  logs: { time: string; message: string }[]
  input_snapshot: {
    request: { format: string; concurrency: number; fail_fast: boolean }
    rows: { scenario?: object | null; unresolved?: object | null }[]
    revision?: { parent_task_id: string; retry_indices: number[]; edited_indices: number[] }
  }
}

function BatchCapture({ url, line, close }: { url: string; line: number; close: () => void }) {
  const panel = useRef<HTMLElement>(null)
  useEffect(() => {
    panel.current?.scrollIntoView({ block: 'start' })
  }, [url])
  const capture = useQuery({
    queryKey: ['batch-item', url],
    queryFn: ({ signal }) => request<Report & { packets: Packet[] }>(url, { signal }),
    gcTime: 0,
  })
  return (
    <section ref={panel} className="stack batch-capture">
      <header className="page-header">
        <h3>输入行 {line} 的数据包</h3>
        <div className="row">
          <SafeDownload className="btn small primary" href={url + '/pcap'} filename={'row-' + line + '.pcap'}>
            <Download />
            下载 PCAP
          </SafeDownload>
          <button className="btn small" onClick={close}>
            收起详情
          </button>
        </div>
      </header>
      <Failure error={capture.error} retry={capture.refetch} />
      {capture.isPending && <Loading>正在重新读取文件…</Loading>}
      {capture.data && <Timeline packets={capture.data.packets} report={capture.data} />}
    </section>
  )
}

function Items({
  items,
  taskId,
  selection,
  toggle,
  editRow,
  edits,
  enabled = true,
  includeSkipped,
}: {
  items: Item[]
  taskId?: string
  selection?: number[]
  toggle?: (index: number) => void
  editRow?: (item: Item) => void
  edits?: Corrections
  enabled?: boolean
  includeSkipped?: boolean
}) {
  const [failedOnly, setFailedOnly] = useState(false)
  const [selected, setSelected] = useState<Item>()
  const rows = failedOnly
    ? items.filter(
        (i) =>
          i.status === 'failed' ||
          i.status === 'skipped' ||
          i.error ||
          i.checks?.warning ||
          i.semantic_status === 'partial',
      )
    : items
  return (
    <div className="stack">
      <label className="check-row">
        <input
          type="checkbox"
          checked={failedOnly}
          onChange={(e) => {
            setFailedOnly(e.target.checked)
            setSelected(undefined)
          }}
        />
        仅显示异常和跳过项
      </label>
      <div className="table-wrap batch-table">
        <table>
          <caption className="sr-only">批量逐行结果</caption>
          <thead>
            <tr>
              {toggle && <th scope="col">选择</th>}
              <th scope="col">输入行</th>
              <th scope="col">协议</th>
              <th scope="col">种子</th>
              <th scope="col">包数</th>
              <th scope="col">状态</th>
              <th scope="col">检查范围</th>
              <th scope="col">文件或说明</th>
              {editRow && <th scope="col">修订</th>}
            </tr>
          </thead>
          <tbody>
            {rows.map((item) => (
              <tr key={item.line}>
                {toggle && (
                  <td className="batch-select">
                    <input
                      type="checkbox"
                      aria-label={'选择输入行 ' + item.line}
                      checked={selection?.includes(item.index) ?? false}
                      disabled={!enabled}
                      onChange={() => toggle(item.index)}
                    />
                  </td>
                )}
                <td className="batch-line">{item.line}</td>
                <td className="batch-proto">{item.protocol?.toUpperCase() || '—'}</td>
                <td className="batch-seed">{item.seed ?? '—'}</td>
                <td className="batch-count">{item.packet_count}</td>
                <td className="batch-state">
                  {item.status === 'skipped' ? (
                    '已跳过'
                  ) : !item.status && !item.error ? (
                    '可构造'
                  ) : !taskId && item.status === 'success' ? (
                    <Status value="passed" />
                  ) : (
                    <Status value={item.status || 'failed'} />
                  )}
                  {!!item.checks?.warning && <Status value="warning" />}
                  {item.reused && <span className="muted"> · 已复用</span>}
                </td>
                <td className="batch-scope">
                  {item.wire_status || item.semantic_status ? <Coverage row={item} /> : '未检查'}
                </td>
                <td className="batch-message">
                  {taskId && item.file && item.status === 'success' ? (
                    <button
                      className="link"
                      aria-pressed={selected?.index === item.index}
                      onClick={() => setSelected(item)}
                    >
                      {item.file}
                    </button>
                  ) : (
                    item.error || item.file || (item.status ? '已回读验证' : '尚未回读验证')
                  )}
                  {item.issue && (
                    <span className="batch-issue muted">
                      {item.issue.packet ? '第 ' + item.issue.packet + ' 包 · ' : ''}
                      <code>{item.issue.field}</code>　{item.issue.suggestion || item.issue.message}
                    </span>
                  )}
                </td>
                {editRow && (
                  <td className="batch-action">
                    {(!taskId ||
                      item.status === 'failed' ||
                      (includeSkipped && item.status === 'skipped')) && (
                      <button
                        className="link"
                        disabled={!enabled}
                        aria-label={'修正输入行 ' + item.line}
                        onClick={() => editRow(item)}
                      >
                        {edits?.[item.index] ? '已修订' : '修正'}
                      </button>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
        {!rows.length && <p className="empty">暂无符合条件的记录</p>}
      </div>
      {taskId && selected && (
        <BatchCapture
          key={selected.index}
          url={'/batches/' + taskId + '/items/' + selected.index}
          line={selected.line}
          close={() => setSelected(undefined)}
        />
      )}
    </div>
  )
}

function BatchDetails({ id }: { id: string }) {
  const navigate = useNavigate()
  const cache = useQueryClient()
  const [editing, setEditing] = useState<Item>()
  const [edits, setEdits] = useState<Corrections>({})
  const [includeSkipped, setIncludeSkipped] = useState(false)
  const query = useQuery({
    queryKey: ['batch', id],
    queryFn: () => request<BatchTask>('/batches/' + id),
    refetchInterval: (q) => (inProgress.includes(q.state.data?.status || '') ? 750 : false),
  })
  const action = useMutation({
    mutationFn: (name: string) =>
      request<BatchTask>('/batches/' + id + '/' + name, {
        method: 'POST',
        body: name === 'repair' ? JSON.stringify({ edits, include_skipped: includeSkipped }) : undefined,
      }),
    onSuccess: (task) => {
      cache.setQueryData(['batch', task.id], task)
      cache.invalidateQueries({ queryKey: ['tasks'] })
      if (task.id !== id) navigate('/batch/' + task.id)
      else query.refetch()
    },
  })
  const task = query.data
  useEffect(() => {
    if (task && !inProgress.includes(task.status)) {
      cache.invalidateQueries({ queryKey: ['tasks', task.project_id] })
    }
  }, [cache, task?.status, task?.project_id])
  if (query.isPending) return <Loading />
  if (!task) return <Failure error={query.error} retry={query.refetch} />
  const active = inProgress.includes(task.status)
  const paused = task.status === 'paused'
  const job = task.input_snapshot?.request
  const revision = task.input_snapshot?.revision
  const skipped = task.items.filter((item) => item.status === 'skipped').length
  const repairable = !active && !!task.downloads.zip && !!(task.failed_count || skipped)
  return (
    <div className="page">
      <header className="page-header">
        <h1>批量任务</h1>
        <Link to="/batch" className="btn">
          <ArrowLeft />
          返回批量制作
        </Link>
      </header>
      <Failure error={action.error || query.error} retry={query.isError ? query.refetch : undefined} />
      <section className="panel">
        <header className="panel-header">
          <div className="row">
            <h2>{task.name}</h2>
            <Status value={task.status} />
          </div>
          <div className="row">
            {active && task.status !== 'cancelling' ? (
              <>
                <button
                  className="btn"
                  disabled={action.isPending}
                  onClick={() => action.mutate(paused ? 'resume' : 'pause')}
                >
                  {paused ? <Play /> : <Pause />}
                  {paused ? '继续' : '暂停'}
                </button>
                <button
                  className="btn danger"
                  disabled={action.isPending}
                  onClick={() => action.mutate('cancel')}
                >
                  <Square />
                  取消任务
                </button>
              </>
            ) : (
              !active && (
                <button className="btn" disabled={action.isPending} onClick={() => action.mutate('retry')}>
                  <RotateCw />
                  {task.error_code === 'INTERRUPTED' ? '从中断处重试' : '按原配置重试'}
                </button>
              )
            )}
          </div>
        </header>
        <div className="panel-body stack">
          <p className="muted">
            {dateTime(task.started_at)} · 全局种子 {task.random_seed} ·{' '}
            {job?.fail_fast ? '遇错停止' : '遇错继续'} · 并发上限 {job?.fail_fast ? 1 : job?.concurrency}
          </p>
          <div className="batch-progress">
            <progress max={task.total} value={task.completed} />
            <strong>
              {task.completed} / {task.total}
            </strong>
          </div>
          <p aria-live="polite">
            已成功 {task.succeeded} 条，失败 {task.failed_count} 条，共 {task.packet_count}{' '}
            个通过校验的数据包。
          </p>
          {!active && <Coverage row={task} />}
          {!active && skipped > 0 && <p className="muted">另有 {skipped} 行已跳过，未计入完成数量。</p>}
          {revision && (
            <p className="muted">
              来源批次 {revision.parent_task_id.slice(0, 8)} · 计划重做 {revision.retry_indices.length} 条 ·
              已修订 {revision.edited_indices.length} 条 · 已复用{' '}
              {task.items.filter((item) => item.reused).length} 条
            </p>
          )}
          {paused && <p className="muted">已暂停分配新记录，正在处理的行会继续完成。</p>}
          {task.error_message && <div className="error">{task.error_message}</div>}
          {task.error_code === 'INTERRUPTED' && (
            <p className="muted">重试会复核已完成的文件，缺失或校验失败的记录会重新生成。</p>
          )}
          <Downloads task={task} />
        </div>
      </section>
      <section className="panel">
        <div className="panel-header">
          <h2>逐行结果</h2>
        </div>
        <div className="panel-body">
          {repairable && (
            <div className="stack">
              <div className="batch-review-actions">
                {!!skipped && (
                  <label className="check-row">
                    <input
                      type="checkbox"
                      checked={includeSkipped}
                      disabled={action.isPending}
                      onChange={(event) => {
                        setIncludeSkipped(event.target.checked)
                        if (!event.target.checked)
                          setEdits(
                            Object.fromEntries(
                              Object.entries(edits).filter(
                                ([i]) => task.items[Number(i) - 1]?.status === 'failed',
                              ),
                            ),
                          )
                      }}
                    />
                    包含跳过行（{skipped}）
                  </label>
                )}
                <button
                  className="btn primary small"
                  disabled={action.isPending || (!task.failed_count && !includeSkipped)}
                  onClick={() => action.mutate('repair')}
                >
                  {includeSkipped ? '重试失败及跳过行' : '仅重试失败行'}
                </button>
              </div>
              <p className="muted">先在表格中修正问题行。新批次会复核并复用成功文件，原批次保持不变。</p>
              {editing && (
                <RowEditor
                  item={editing}
                  value={edits[editing.index] || {}}
                  current={task.input_snapshot.rows[editing.index - 1]}
                  repair
                  close={() => setEditing(undefined)}
                  save={(record) => setEdits((old) => ({ ...old, [editing.index]: record }))}
                />
              )}
            </div>
          )}
          {task.items.length ? (
            <Items
              items={task.items}
              taskId={task.downloads.zip ? task.id : undefined}
              editRow={repairable ? setEditing : undefined}
              enabled={!action.isPending}
              edits={edits}
              includeSkipped={includeSkipped}
            />
          ) : active ? (
            <Loading>等待处理记录</Loading>
          ) : (
            <p className="empty">无已处理记录</p>
          )}
        </div>
      </section>
      <section className="panel">
        <header className="panel-header">
          <h2>任务日志</h2>
        </header>
        <div className="panel-body stack">
          {task.logs.map((line, i) => (
            <p key={i}>
              <span className="muted mono">{dateTime(line.time)}</span>　{line.message}
            </p>
          ))}
        </div>
      </section>
    </div>
  )
}

function BatchForm({ projectId }: { projectId: string }) {
  const navigate = useNavigate()
  const cache = useQueryClient()
  const templates = useTemplateSummaries(projectId)
  const tasks = useTasks(projectId)
  const [mode, setMode] = useState<Mode>('CSV')
  const [sources, setSources] = useState(examples)
  const [options, setOptions] = useState({
    name: '批量制作',
    seed: '42',
    start_time: '',
    concurrency: 2,
    fail_fast: false,
    filename: 'case-{index}-{protocol}',
    template_id: '',
  })
  const [fileError, setFileError] = useState('')
  const [reading, setReading] = useState(false)
  const [editing, setEditing] = useState<Item>()
  const [edits, setEdits] = useState<Corrections>({})
  const [selection, setSelection] = useState<number[]>([])
  const inspect = usePreflight()
  const job = {
    ...options,
    edits,
    project_id: projectId,
    format: formats[mode],
    source: sources[mode],
    template_id: options.template_id || null,
    seed: options.seed === '' ? null : Number(options.seed),
    start_time: options.start_time === '' ? null : Number(options.start_time),
  }
  const preview = useMutation({
    mutationFn: (input: typeof job) =>
      request<Preview>('/batches/preview', { method: 'POST', body: JSON.stringify(input) }),
  })
  const launch = useMutation({
    mutationFn: (data: Preview) =>
      request<BatchTask>('/batches?fingerprint=' + data.fingerprint, {
        method: 'POST',
        body: JSON.stringify({ ...job, seed: data.seed, start_time: data.start_time }),
      }),
    onSuccess: (task) => {
      cache.invalidateQueries({ queryKey: ['tasks'] })
      navigate('/batch/' + task.id)
    },
  })
  function reset() {
    preview.reset()
    inspect.reset()
    setSelection([])
    launch.reset()
    setFileError('')
  }
  function edit(patch: Partial<typeof options>) {
    setOptions({ ...options, ...patch })
    reset()
  }
  function load(text: string) {
    setSources({ ...sources, [mode]: text })
    setEdits({})
    reset()
  }
  async function readFile(file: File) {
    setReading(true)
    reset()
    try {
      if (file.size > 2 * 1024 * 1024) throw new Error('上传的批量配置请控制在 2 MiB 内')
      const data = await file.arrayBuffer()
      try {
        load(new TextDecoder('utf-8', { fatal: true }).decode(data))
      } catch {
        try {
          load(new TextDecoder('gb18030', { fatal: true }).decode(data))
        } catch {
          load(new TextDecoder('iso-8859-1').decode(data))
          setFileError('文件不是 UTF-8 或 GB18030，已按 Latin-1 读取。请核对中文字段后再预览。')
        }
      }
    } catch (error) {
      setFileError(error instanceof Error ? error.message : '无法读取文件')
    } finally {
      setReading(false)
    }
  }
  const recent = tasks.data?.filter((t) => t.kind === 'batch').slice(0, 5)
  const check = preview.data
  const busy = reading || preview.isPending || launch.isPending || inspect.busy
  const evaluated =
    inspect.result?.status === 'completed' && inspect.result.fingerprint === check?.fingerprint
      ? new Map(inspect.result.items.map((item) => [item.index, item]))
      : undefined
  const visibleItems = check?.items.map((item) => ({ ...item, ...evaluated?.get(item.index) })) ?? []
  const checked = inspect.result
  const frozen = { ...job, seed: check?.seed ?? job.seed, start_time: check?.start_time ?? job.start_time }
  return (
    <div className="page">
      <header className="page-header">
        <h1>批量制作</h1>
        <Link className="btn" to="/tasks">
          任务中心
        </Link>
      </header>
      <Failure error={fileError || preview.error || launch.error} />
      <fieldset className="batch-grid" disabled={busy}>
        <section className="panel">
          <Tabs
            items={['CSV', 'JSONL', '参数矩阵'] as const}
            value={mode}
            change={(m) => {
              setMode(m)
              setEdits({})
              reset()
            }}
          />
          <div className="panel-body stack">
            <div className="row">
              <ImportFile disabled={busy} onSelect={readFile} accept={'.' + extensions[mode] + ',.txt'}>
                导入文件
              </ImportFile>
              <a
                className="link"
                href={'data:text/plain;charset=utf-8,' + encodeURIComponent(examples[mode])}
                download={'studio-example.' + extensions[mode]}
              >
                <Download />
                下载示例
              </a>
              <button className="link" type="button" onClick={() => load(examples[mode])}>
                载入示例
              </button>
            </div>
            {!!Object.keys(edits).length && (
              <div className="scope-note">
                已修订 {Object.keys(edits).length} 条。切换格式或修改原文会清空修订。
                <button
                  className="link"
                  onClick={() => {
                    setEdits({})
                    reset()
                  }}
                >
                  撤销全部修订
                </button>
              </div>
            )}
            <label className="field">
              {mode} 内容<small>{instructions[mode]}</small>
              <textarea
                className="mono batch-input"
                spellCheck={false}
                value={sources[mode]}
                onChange={(e) => load(e.target.value)}
              />
            </label>
            <p className="muted">
              行内 seed 优先。省略时按全局种子和记录次序生成。每个结果文件单独回读验证。
            </p>
            <p className="muted">
              capture_profile 可选 lan（局域网模拟）或 fixed（固定间隔）。lan 使用 rtt_ms 和
              server_delay_ms（毫秒），fixed 使用 interval（秒）。行内设置优先于项目默认值。
            </p>
          </div>
        </section>
        <section className="panel">
          <header className="panel-header">
            <h2>任务设置</h2>
          </header>
          <div className="panel-body stack">
            <label className="field">
              任务名称
              <input maxLength={120} value={options.name} onChange={(e) => edit({ name: e.target.value })} />
            </label>
            <label className="field">
              默认模板
              <select value={options.template_id} onChange={(e) => edit({ template_id: e.target.value })}>
                <option value="">按行指定或使用默认会话</option>
                {templates.data?.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} · {t.id.slice(0, 16)}
                  </option>
                ))}
              </select>
            </label>
            <Failure error={templates.error} retry={templates.refetch} />
            <div className="extra-pair">
              <label className="field">
                全局种子
                <input
                  type="number"
                  min={0}
                  placeholder="随机"
                  value={options.seed}
                  onChange={(e) => edit({ seed: e.target.value })}
                />
              </label>
              <label className="field">
                并发上限
                <select
                  disabled={options.fail_fast}
                  value={options.fail_fast ? 1 : options.concurrency}
                  onChange={(e) => edit({ concurrency: Number(e.target.value) })}
                >
                  {[1, 2, 3, 4].map((n) => (
                    <option key={n}>{n}</option>
                  ))}
                </select>
              </label>
            </div>
            <label className="field">
              起始时间（Unix 秒）
              <input
                type="number"
                min={0}
                step="any"
                placeholder="当前时间"
                value={options.start_time}
                onChange={(e) => edit({ start_time: e.target.value })}
              />
            </label>
            <label className="field">
              输出文件名
              <input
                className="mono"
                value={options.filename}
                onChange={(e) => edit({ filename: e.target.value })}
              />
              <small>支持 {'{index}、{protocol}、{seed}'}，自动添加 .pcap</small>
            </label>
            <label className="check-row">
              <input
                type="checkbox"
                checked={options.fail_fast}
                onChange={(e) => edit({ fail_fast: e.target.checked })}
              />
              遇到错误后停止（顺序处理）
            </label>
            <button
              type="button"
              className="btn primary"
              disabled={!sources[mode].trim() || !options.name.trim()}
              onClick={() => {
                reset()
                preview.mutate(job)
              }}
            >
              <ListChecks />
              {preview.isPending ? '检查中…' : '预览并检查'}
            </button>
          </div>
        </section>
      </fieldset>
      {check && (
        <section className="panel" aria-live="polite">
          <header className="panel-header">
            <h2>预览结果</h2>
            <button
              className="btn primary"
              onClick={() => launch.mutate(check)}
              disabled={busy || !check.valid || !!inspect.error}
            >
              <Play />
              {launch.isPending ? '正在提交…' : '开始制作'}
            </button>
          </header>
          <div className="panel-body stack">
            <p>
              共 {check.total} 条，快速检查可构造 {check.valid} 条，输入异常 {check.total - check.valid} 条。
              预计 {check.packet_count} 个包。正式制作时仍会逐行回读验证。
            </p>
            <div className="batch-review-actions">
              <button
                className="btn small"
                disabled={busy}
                onClick={() => inspect.begin(frozen, check.fingerprint)}
              >
                完整预检全部
              </button>
              <button
                className="btn small"
                disabled={busy || !selection.length}
                onClick={() => inspect.begin({ ...frozen, indices: selection }, check.fingerprint)}
              >
                预检选中行（{selection.length}）
              </button>
              {!!selection.length && (
                <button className="link" disabled={busy} onClick={() => setSelection([])}>
                  清空选择
                </button>
              )}
              {inspect.busy && (
                <>
                  <progress max={checked?.total || 1} value={checked?.completed ?? 0} />
                  <span>
                    {checked?.status === 'cancelling' ? '正在取消' : '正在预检'} {checked?.completed ?? 0} /{' '}
                    {checked?.total || '…'}
                  </span>
                </>
              )}
              {inspect.cancel && (
                <button className="btn small danger" onClick={inspect.cancel}>
                  取消预检
                </button>
              )}
            </div>
            <Failure error={inspect.error} />
            {checked?.status === 'cancelled' && <p className="muted">已取消预检，未发布文件。</p>}
            {evaluated && checked && (
              <p className="scope-note">
                完整预检 {checked.total} 条，通过 {checked.items.filter((i) => i.status === 'success').length}{' '}
                条，失败 {checked.items.filter((i) => i.status === 'failed').length} 条，未选{' '}
                {check.total - checked.total} 条。
              </p>
            )}
            {check.total !== check.valid && (
              <p className="muted">
                {options.fail_fast ? '将在第一条错误处停止。' : '错误行将写入清单，其余记录继续生成。'}
              </p>
            )}
            <Items
              items={visibleItems}
              enabled={!busy}
              editRow={setEditing}
              edits={edits}
              selection={selection}
              toggle={(index) =>
                setSelection((prev) =>
                  prev.includes(index) ? prev.filter((n) => n !== index) : [...prev, index],
                )
              }
            />
            {editing && (
              <RowEditor
                item={editing}
                value={editing.record || {}}
                close={() => setEditing(undefined)}
                save={(record) => {
                  const revised = { ...edits, [editing.index]: record }
                  setEdits(revised)
                  reset()
                  preview.mutate({ ...frozen, edits: revised })
                }}
              />
            )}
          </div>
        </section>
      )}
      <Failure error={tasks.error} retry={tasks.refetch} />
      {!!recent?.length && (
        <section className="panel">
          <div className="panel-header">
            <h2>最近批量任务</h2>
          </div>
          <div className="panel-body stack">
            {recent.map((task) => (
              <Link className="row" to={'/batch/' + task.id} key={task.id}>
                <Status value={task.status} />
                <strong>{task.name}</strong>
                <span className="muted">{dateTime(task.started_at)}</span>
              </Link>
            ))}
          </div>
        </section>
      )}
    </div>
  )
}

export default function Batch({ projectId }: { projectId: string }) {
  const { id } = useParams()
  return id ? <BatchDetails key={id} id={id} /> : <BatchForm projectId={projectId} />
}
