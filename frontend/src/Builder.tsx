import { useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { useCaptureJob } from './useCaptureJob'
import { ArrowRight, ChevronDown, Eye, Layers, Play, Settings } from 'lucide-react'
import { request } from './api'
import {
  defaults,
  protocols,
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

interface Draft {
  template?: Template
  editTemplate?: boolean
  scenario?: Partial<Scenario>
  name?: string
}
function initialValues(draft: Draft, project?: Project) {
  const spec = { ...defaults, ...draft.template?.scenario, ...project?.defaults, ...draft.scenario }
  // Preview and export must resolve implicit times and random values identically.
  if (spec.seed == null) spec.seed = crypto.getRandomValues(new Uint32Array(1))[0]
  if (spec.start_time == null) spec.start_time = Date.now() / 1000
  return spec
}

export default function Builder({ projectId, project }: { projectId: string; project?: Project }) {
  const draft: Draft = useLocation().state || {}
  const [spec, setSpec] = useState(() => initialValues(draft, project))
  const [name, setName] = useState(draft.name || draft.template?.name || 'HTTP GET')
  const [origin, setOrigin] = useState(draft.template)
  const [expert, setExpert] = useState(!!spec.overrides.length)
  const [more, setMore] = useState(false)
  const [tshark, setTshark] = useState(false)
  const [edit, setEdit] = useState<Packet>()
  const [saving, setSaving] = useState(false)
  const [saved, setSaved] = useState('')
  const [preview, setPreview] = useState<Preview>()
  const [problem, setProblem] = useState<Error>()
  const [reload, setReload] = useState(0)
  const generate = useCaptureJob((scenario: Scenario) =>
    request<TaskDetail>('/jobs', {
      method: 'POST',
      body: JSON.stringify({ project_id: projectId, name, template_id: origin?.id, scenario, tshark }),
    }),
  )

  function resetResult() {
    generate.reset()
    setSaved('')
    setProblem(undefined)
    setPreview(undefined)
  }
  function update(next: Partial<Scenario>) {
    resetResult()
    setSpec((prev) => ({ ...prev, ...next }))
  }
  function retryPreview() {
    resetResult()
    setReload((v) => v + 1)
  }
  useEffect(() => {
    const controller = new AbortController()
    const timer = setTimeout(async () => {
      try {
        const result = await request<Preview>('/preview', {
          method: 'POST',
          signal: controller.signal,
          body: JSON.stringify({ project_id: projectId, scenario: spec, tshark }),
        })
        if (!controller.signal.aborted) setPreview(result)
      } catch (error) {
        if (!controller.signal.aborted) setProblem(error as Error)
      }
    }, 280)
    return () => {
      clearTimeout(timer)
      controller.abort()
    }
  }, [projectId, spec, reload, tshark])

  async function applyEdit(next: PacketSpec) {
    const overrides = spec.overrides.filter((item) => item.index !== next.index)
    if (Object.keys(next).length > 1) overrides.push(next)
    const newSpec = { ...(preview?.scenario || spec), overrides }
    const result = await request<Preview>('/preview', {
      method: 'POST',
      body: JSON.stringify({ project_id: projectId, scenario: newSpec }),
    })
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
    if (!draft.editTemplate) setOrigin(undefined)
    setName(value === 'http' ? 'HTTP ' + spec.method : value.toUpperCase() + ' 会话')
    update({
      protocol: value,
      tcp_mode: 'full',
      exchanges: [],
      server_port: project?.defaults.server_port ?? null,
      overrides: [],
    })
  }
  function switchMode(value: boolean) {
    if (!value && spec.overrides.length) {
      if (!window.confirm('切换到自动模式会清空逐包编辑，继续切换？')) return
      update({ overrides: [] })
    }
    setExpert(value)
  }
  const task = generate.data
  const ready = !!name.trim() && !!preview?.report.passed && !generate.isPending
  const editTemplate = draft.editTemplate && origin && !origin.builtin ? origin : undefined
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
          <button className="btn" disabled={generate.isPending} onClick={retryPreview}>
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
                  setName(e.target.value)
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
                  resetResult()
                }}
              />
              {spec.protocol === 'http' && spec.exchanges.length > 1 && (
                <label className="check-row">
                  <input
                    type="checkbox"
                    checked={spec.http_pipelining}
                    onChange={(event) => update({ http_pipelining: event.target.checked })}
                  />
                  HTTP 流水线
                  <span className="muted">先发送多轮请求，再按顺序返回响应</span>
                </label>
              )}
            </div>
          )}
        </div>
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
              <Failure error={problem} retry={retryPreview} />
            </div>
          ) : !preview ? (
            <section className="panel">
              <Loading>正在构造并校验数据包…</Loading>
            </section>
          ) : (
            <Timeline
              key={task?.id || 'preview'}
              taskId={task?.compact ? task.id : undefined}
              packets={task?.report ? task.packets : preview.packets}
              report={task?.report || preview.report}
              edit={expert ? setEdit : undefined}
            />
          )}
        </div>
      </fieldset>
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
            setOrigin(template)
            setSaved(template.name)
            setSaving(false)
          }}
        />
      )}
    </div>
  )
}
