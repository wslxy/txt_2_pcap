import { useEffect, useState } from 'react'
import { Link, Navigate, useLocation } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { useCaptureJob } from './useCaptureJob'
import {
  ArrowRight,
  ChevronDown,
  Eye,
  FileText,
  Layers,
  Play,
  Redo2,
  RotateCcw,
  Settings,
  Undo2,
} from 'lucide-react'
import { request } from './api'
import {
  protocols,
  scenarioWithDefaults,
  type Packet,
  type PacketSpec,
  type Preview,
  type Project,
  type Scenario,
  type TaskDetail,
  type Template,
} from './model'
import { Downloads, Failure, Loading, Status, TsharkOption } from './ui'
import { NumberField, ScenarioEditor } from './Fields'
import PacketEdit from './PacketEdit'
import SaveTemplate from './SaveTemplate'
import Timeline from './Timeline'
import BuilderRawHttp from './BuilderRawHttp'
import { useBuilderHistory, type EditorState } from './builderHistory'
import { DraftControls, getDraft, type DraftDetail } from './Drafts'
import { readDraftLink } from './handoff'
import './builder.css'

interface Draft {
  stored?: DraftDetail
  compareId?: string
  compareFlow?: number
  notes?: string[]
  template?: Template
  editTemplate?: boolean
  scenario?: Partial<Scenario>
  name?: string
}
function initialValues(draft: Draft, project?: Project): EditorState {
  const spec = scenarioWithDefaults(draft.template?.scenario, project?.defaults, draft.scenario)
  // Preview and export must resolve implicit times and random values identically.
  if (spec.seed == null) spec.seed = crypto.getRandomValues(new Uint32Array(1))[0]
  if (spec.start_time == null) spec.start_time = Date.now() / 1000
  return {
    spec,
    name:
      draft.name ||
      draft.template?.name ||
      (spec.protocol === 'http' ? 'HTTP ' + spec.method : spec.protocol.toUpperCase() + ' 会话'),
    origin: draft.template,
    editTemplate: draft.editTemplate,
    expert: !!spec.overrides.length || !!draft.stored?.expert,
  }
}

async function fetchPreview(projectId: string, spec: Scenario, tshark: boolean, signal?: AbortSignal) {
  const result = await request<Preview>('/preview?compact=true', {
    method: 'POST',
    signal,
    body: JSON.stringify({ project_id: projectId, scenario: spec, tshark }),
  })
  // Compact previews return just the resolved seed and start time. Always combine
  // them with the exact submitted spec, including its full headers and bodies.
  return { ...result, scenario: { ...spec, ...result.scenario } }
}

interface BuilderProps {
  projectId: string
  project?: Project
}

interface Source {
  projectId: string
  draftId?: string
  revision?: number
  templateId?: string
  taskId?: string
  editTemplate?: boolean
}

export default function Builder(props: BuilderProps) {
  const { state, key } = useLocation()
  const [transfer] = useState(() =>
    typeof state?.transferId === 'string' ? readDraftLink(props.projectId, state.transferId) : null,
  )
  if (state == null) return <Editor {...props} draft={{}} />
  if (state.projectId === props.projectId && typeof state.transferId === 'string') {
    return transfer ? (
      <Editor {...props} draft={transfer} />
    ) : (
      <Navigate replace to="/builder" state={{ blocked: true }} />
    )
  }
  if (state.fromKnowledge === true && state.scenario && typeof state.scenario === 'object') {
    return <Editor {...props} draft={{ scenario: state.scenario, name: state.name }} />
  }
  if (state.blocked === true) {
    return (
      <div className="page">
        <h1>手动构造</h1>
        <p role="alert" className="scope-note">
          来源项目已切换或旧链接已失效。请在对应项目重新打开任务或模板。
        </p>
        <Link className="link" to="/builder" replace>
          新建当前项目会话
        </Link>
      </div>
    )
  }
  // Older navigation entries embedded complete snapshots, occasionally from
  // another project. Never hydrate a form or start a preview from those values.
  if (
    state.projectId !== props.projectId ||
    state.scenario ||
    state.template ||
    !(
      typeof state.taskId === 'string' ||
      typeof state.templateId === 'string' ||
      typeof state.draftId === 'string'
    )
  ) {
    return <Navigate replace to="/builder" state={{ blocked: true }} />
  }
  return <LoadSource {...props} source={state} entry={key} />
}

function LoadSource({ source, entry, ...props }: BuilderProps & { source: Source; entry: string }) {
  const { taskId, templateId, projectId, editTemplate } = source
  const load = useQuery({
    queryKey: ['builder-source', projectId, taskId, templateId, entry, source.draftId, source.revision],
    gcTime: 0,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    queryFn: async ({ signal }): Promise<Draft> => {
      if (source.draftId) {
        const stored = await getDraft(projectId, source.draftId, source.revision, signal)
        return { stored, scenario: stored.scenario, name: stored.name }
      }
      if (taskId) {
        const task = await request<TaskDetail>('/tasks/' + encodeURIComponent(taskId) + '?compact=true', {
          signal,
        })
        if (task.kind !== 'generate' || task.project_id !== projectId)
          throw new Error('当前项目没有此生成任务。')
        return {
          scenario: task.input_snapshot,
          name: task.name,
          compareId: task.downloads.pcap ? task.id : undefined,
        }
      }
      const template = await request<Template>(
        '/templates/' + encodeURIComponent(templateId!) + '?project_id=' + encodeURIComponent(projectId),
        { signal },
      )
      if (!template.builtin && template.project_id !== projectId) throw new Error('当前项目没有此模板。')
      return { template, editTemplate, scenario: editTemplate ? template.scenario : undefined }
    },
  })
  if (load.isPending) return <Loading>正在载入构造器…</Loading>
  if (!load.data) return <Failure error={load.error} retry={load.refetch} />
  return <Editor {...props} draft={load.data} />
}

function Editor({ projectId, project, draft }: BuilderProps & { draft: Draft }) {
  const [detached, setDetached] = useState(0)
  const history = useBuilderHistory(projectId, () => initialValues(draft, project))
  const { spec, name, origin, expert } = history.current
  const [raw, setRaw] = useState(false)
  const [more, setMore] = useState(false)
  const [tshark, setTshark] = useState(false)
  const [edit, setEdit] = useState<Packet>()
  const [saving, setSaving] = useState(false)
  const [saved, setSaved] = useState('')
  const [preview, setPreview] = useState<Preview>()
  const [problem, setProblem] = useState<Error>()
  const [intent, setIntent] = useState<{ manual: boolean; enhanced: boolean; frozen?: Scenario }>({
    manual: false,
    enhanced: false,
  })
  const generate = useCaptureJob((scenario: Scenario) =>
    request<TaskDetail>('/jobs', {
      method: 'POST',
      body: JSON.stringify({ project_id: projectId, name, template_id: origin?.id, scenario, tshark }),
    }),
  )

  function refresh(manual = false, frozen?: Scenario) {
    generate.reset()
    setSaved('')
    setProblem(undefined)
    setPreview(undefined)
    setIntent({ manual, enhanced: manual && tshark, frozen })
  }
  function update(next: Partial<Scenario>) {
    const fields = Object.keys(next) as (keyof Scenario)[]
    const field = fields[0]
    const grouped = fields.length === 1 && ['string', 'number'].includes(typeof next[field])
    history.change({}, next, grouped ? field : '')
    refresh()
  }
  function travel(direction: 'undo' | 'redo') {
    history.travel(direction)
    refresh()
  }
  function replaceEditor(value: EditorState) {
    history.change({ origin: undefined, editTemplate: false, ...value })
    refresh()
  }
  useEffect(() => {
    const controller = new AbortController()
    const timer = setTimeout(
      async () => {
        try {
          const result = await fetchPreview(
            projectId,
            intent.frozen ?? spec,
            intent.enhanced,
            controller.signal,
          )
          if (!controller.signal.aborted) setPreview(result)
        } catch (error) {
          if (!controller.signal.aborted) setProblem(error as Error)
        }
      },
      intent.manual ? 0 : 280,
    )
    return () => {
      clearTimeout(timer)
      controller.abort()
    }
  }, [projectId, spec, intent])

  async function applyEdit(next: PacketSpec) {
    const overrides = spec.overrides.filter((item) => item.index !== next.index)
    if (Object.keys(next).length > 1) overrides.push(next)
    const newSpec = { ...(preview?.scenario || spec), overrides }
    const result = await fetchPreview(projectId, newSpec, false)
    if (!result.report.passed) {
      const check = result.report.checks.find((c) => c.status === 'failed')
      throw new Error([check?.message || '结构检查未通过', check?.suggestion].filter(Boolean).join('。'))
    }
    update(result.scenario)
  }
  function changeProtocol(value: Scenario['protocol']) {
    if (
      (spec.overrides.length || spec.exchanges.length) &&
      !window.confirm('切换协议会清空逐包编辑和附加 HTTP 轮次，继续切换？')
    )
      return
    history.change({
      origin: history.current.editTemplate ? origin : undefined,
      name: value === 'http' ? 'HTTP GET' : value.toUpperCase() + ' 会话',
      // Only network and timing settings cross protocol boundaries. In particular,
      // never carry hidden HTTP headers and bodies into a UDP packet or template.
      spec: scenarioWithDefaults({
        protocol: value,
        client_ip: spec.client_ip,
        server_ip: spec.server_ip,
        client_mac: spec.client_mac,
        server_mac: spec.server_mac,
        client_port: spec.client_port,
        server_port: project?.defaults.server_port ?? null,
        vlan: spec.vlan,
        vlan_priority: spec.vlan_priority,
        ttl: spec.ttl,
        seed: spec.seed,
        start_time: spec.start_time,
        interval: spec.interval,
        capture_profile: spec.capture_profile,
        rtt_ms: spec.rtt_ms,
        server_delay_ms: spec.server_delay_ms,
      }),
    })
    refresh()
  }
  function switchMode(value: boolean) {
    if (!value && spec.overrides.length) {
      if (!window.confirm('切换到自动模式会清空逐包编辑，继续切换？')) return
      history.change({ expert: false }, { overrides: [] })
      refresh()
    } else if (value !== expert) {
      history.change({ expert: value })
    }
  }
  const task = generate.data
  const ready = !!name.trim() && !!preview?.report.passed && !generate.isPending
  const editTemplate = history.current.editTemplate && origin && !origin.builtin ? origin : undefined
  return (
    <div className="page builder">
      <header className="page-header">
        <h1>手动构造</h1>
        <div className="row">
          {generate.cancel && (
            <button className="btn danger" onClick={generate.cancel}>
              取消生成
            </button>
          )}
          <button className="btn" disabled={!ready} onClick={() => setSaving(true)}>
            <Layers />
            {editTemplate ? '更新模板' : '保存为模板'}
          </button>
          <button className="btn" disabled={generate.isPending} onClick={() => refresh(true)}>
            <Eye />
            预览
          </button>
          <button
            className="btn primary"
            disabled={!ready}
            onClick={() => preview && generate.mutate(preview.scenario)}
          >
            <Play />
            {generate.isPending ? '生成中…' : '生成 PCAP'}
          </button>
        </div>
      </header>
      <fieldset disabled={generate.isPending} className="builder-fields">
        <div className="panel">
          <div className="config-bar">
            <label>
              任务名称
              <input
                required
                maxLength={120}
                value={name}
                onChange={(e) => {
                  history.change({ name: e.target.value }, undefined, 'name')
                  generate.reset()
                }}
              />
            </label>
            <label>
              协议
              <select
                value={spec.protocol}
                onChange={(e) => changeProtocol(e.target.value as Scenario['protocol'])}
              >
                {protocols.map((p) => (
                  <option value={p} key={p}>
                    {p.toUpperCase()}
                  </option>
                ))}
              </select>
            </label>
            <div>
              模式
              <div className="segments">
                {['自动', '专家'].map((mode, i) => (
                  <button
                    key={mode}
                    aria-pressed={expert === !!i}
                    type="button"
                    onClick={() => switchMode(!!i)}
                  >
                    {mode}
                  </button>
                ))}
              </div>
            </div>
            <button className="link" type="button" aria-expanded={more} onClick={() => setMore(!more)}>
              <Settings />
              更多参数
              <ChevronDown />
            </button>
          </div>
          {more && (
            <div className="advanced row">
              <NumberField
                label="随机种子"
                placeholder="自动"
                min={Number.MIN_SAFE_INTEGER}
                max={Number.MAX_SAFE_INTEGER}
                value={spec.seed}
                change={(seed) => update({ seed })}
              />
              <NumberField
                label="起始 Unix 时间（秒）"
                min={0}
                step="any"
                placeholder="自动"
                value={spec.start_time}
                change={(start_time) => update({ start_time })}
              />
              <TsharkOption
                checked={tshark}
                change={(value) => {
                  setTshark(value)
                  refresh()
                }}
              />
              {tshark && <small className="muted">仅在点击「预览」或「生成 PCAP」时运行增强验证。</small>}
            </div>
          )}
          <div className="builder-tools row">
            {spec.protocol === 'http' && (
              <button className="btn small" type="button" onClick={() => setRaw(true)}>
                <FileText /> 原始 HTTP
              </button>
            )}
            <button className="link" type="button" disabled={!history.canUndo} onClick={() => travel('undo')}>
              <Undo2 /> 撤销
            </button>
            <button className="link" type="button" disabled={!history.canRedo} onClick={() => travel('redo')}>
              <Redo2 /> 重做
            </button>
            <button className="link" type="button" onClick={() => replaceEditor(initialValues({}, project))}>
              <RotateCcw /> 恢复默认
            </button>
            <DraftControls
              key={detached}
              projectId={projectId}
              value={history.current}
              dirty={history.dirty}
              initial={detached ? undefined : draft.stored}
              disabled={generate.isPending}
              frozen={!!(saving || edit || raw)}
              undo={() => history.canUndo && travel('undo')}
              redo={() => history.canRedo && travel('redo')}
            />
            <div className="builder-draft row">
              <span
                className="muted"
                title="临时副本只保留在当前标签页。刷新或关闭后清除，主动保存到本机的版本仍可打开。"
              >
                {history.previous
                  ? history.dirty
                    ? '旧稿和本次编辑暂存于内存'
                    : '此项目有未恢复草稿'
                  : history.dirty
                    ? '临时副本'
                    : '临时草稿'}{' '}
                · 刷新后清除
              </span>
              {history.previous && (
                <button
                  className="link"
                  type="button"
                  onClick={() => {
                    setDetached((n) => n + 1)
                    history.clear()
                    replaceEditor(history.previous!)
                  }}
                >
                  恢复草稿
                </button>
              )}
              {history.previous && history.dirty && (
                <button className="link" type="button" onClick={history.overwrite}>
                  覆盖旧草稿
                </button>
              )}
              {history.alternate && !history.dirty && (
                <button
                  type="button"
                  className="link"
                  onClick={() => {
                    setDetached((n) => n + 1)
                    replaceEditor(history.alternate!)
                  }}
                >
                  恢复最近编辑
                </button>
              )}
              {(history.previous || history.dirty) && (
                <button
                  className="link"
                  type="button"
                  title="清除暂存副本，保留当前表单"
                  onClick={history.clear}
                >
                  清除草稿
                </button>
              )}
            </div>
          </div>
        </div>
        {!detached && draft.compareId && (
          <p className="scope-note row">
            正在编辑副本，原文件会保留。{draft.notes?.join('。')}
            <Link className="link" to={'/tasks/' + draft.compareId}>
              查看原件
            </Link>
            {task?.downloads.pcap && (
              <Link
                className="btn small"
                to={
                  '/analysis?task=' +
                  draft.compareId +
                  '&right=' +
                  task.id +
                  (draft.compareFlow ? '&left_flow=' + draft.compareFlow : '')
                }
              >
                对比修改前后
              </Link>
            )}
          </p>
        )}
        {saved && (
          <div role="status" className="notice">
            已保存模板「{saved}」{'　'}
            <Link to="/templates" className="link">
              前往模板中心
              <ArrowRight />
            </Link>
          </div>
        )}
        {expert && (
          <div className="row">
            选择数据包后可单独编辑字段。已修改 {spec.overrides.length} 个包。
            {!!spec.overrides.length && (
              <button type="button" className="btn small" onClick={() => update({ overrides: [] })}>
                清空逐包编辑
              </button>
            )}
          </div>
        )}
        <Failure error={generate.error} retry={generate.retry} />
        {task && (
          <section className="panel panel-body stack">
            <div className="row">
              <Status value={task.status} />
              <strong className="truncate">{task.filename || task.error_message}</strong>
              <Link className="link" to={'/tasks/' + task.id}>
                任务详情
                <ArrowRight />
              </Link>
            </div>
            <Downloads task={task} />
          </section>
        )}
        <div className="builder-grid">
          <ScenarioEditor key={spec.protocol} spec={spec} update={update} />
          {problem ? (
            <div>
              <Failure error={problem} retry={() => refresh(true)} />
            </div>
          ) : !preview ? (
            <section className="panel">
              <Loading>正在构造并校验数据包…</Loading>
            </section>
          ) : (
            <Timeline
              key={task?.id || 'preview'}
              taskId={task?.compact && task.report ? task.id : undefined}
              subset={task?.downloads.pcap && task.report ? { taskId: task.id, projectId } : undefined}
              previewId={task?.report ? undefined : preview.preview_id}
              refreshPreview={() => refresh(false, preview.scenario)}
              packets={task?.report ? task.packets : preview.packets}
              report={task?.report || preview.report}
              edit={expert ? setEdit : undefined}
            />
          )}
        </div>
      </fieldset>
      {raw && <BuilderRawHttp spec={spec} apply={update} close={() => setRaw(false)} />}
      {edit && (
        <PacketEdit
          packet={edit}
          edit={spec.overrides.find((o) => o.index === edit.index)}
          close={() => setEdit(undefined)}
          apply={applyEdit}
        />
      )}
      {saving && (
        <SaveTemplate
          projectId={projectId}
          name={name}
          scenario={preview?.scenario || spec}
          existing={editTemplate}
          close={() => setSaving(false)}
          saved={(template) => {
            history.change({ origin: template })
            setSaved(template.name)
            setSaving(false)
          }}
        />
      )}
    </div>
  )
}
