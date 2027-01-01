import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { ArrowRight, Copy, Download, Layers, Pencil, Plus, Trash2 } from 'lucide-react'
import { request, upload, useTemplates } from './api'
import type { Template } from './model'
import { Failure, ImportFile, Loading, Modal, SafeDownload, Tabs } from './ui'
import { Star } from 'lucide-react'
import { useTemplatePins } from './Workspace'

type Action = { type: 'copy' | 'delete'; id: string } | { type: 'import'; file: File }
export default function Templates({ projectId }: { projectId: string }) {
  const [filter, setFilter] = useState('全部')
  const [category, setCategory] = useState('')
  const { pins, toggle } = useTemplatePins(projectId)
  const [text, setText] = useState('')
  const [active, setActive] = useState<Template>()
  const [removing, setRemoving] = useState<Template>()
  const templates = useTemplates(projectId)
  const client = useQueryClient()
  const query = '?project_id=' + encodeURIComponent(projectId)
  const manage = useMutation({
    mutationFn: async (action: Action) => {
      if (action.type === 'import') return upload<Template>('/templates/import' + query, action.file)
      if (action.type === 'copy')
        return request<Template>('/templates/' + action.id + '/copy' + query, { method: 'POST' })
      await request('/templates/' + action.id, { method: 'DELETE' })
      return null
    },
    onSuccess: (result) => {
      client.invalidateQueries({ queryKey: ['templates', projectId] })
      if (result) {
        setFilter('自定义')
        setCategory('')
        setText('')
        setActive(result)
      } else setActive(undefined)
      setRemoving(undefined)
    },
  })
  const entries = templates.data || []
  const matches = entries.filter(
    (t) =>
      (!category || t.category === category) &&
      (filter === '全部' || (filter === '收藏' ? pins.includes(t.id) : (filter === '内置') === t.builtin)) &&
      [t.name, t.description, t.expected_protocol]
        .join(' ')
        .toLowerCase()
        .includes(text.trim().toLowerCase()),
  )
  return (
    <div className="page">
      <header className="page-header">
        <h1>模板中心</h1>
        <div className="row">
          <ImportFile
            accept=".json"
            disabled={manage.isPending}
            onSelect={(file) => manage.mutate({ type: 'import', file })}
          >
            导入 JSON
          </ImportFile>
          <Link className="btn primary" to="/builder">
            <Plus />
            新建模板
          </Link>
        </div>
      </header>
      {manage.isError && !removing && <Failure error={manage.error} />}
      <section className="panel">
        <div className="panel-header filters">
          <input
            type="search"
            placeholder="搜索模板或协议"
            aria-label="搜索模板或协议"
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
          <select aria-label="按分类筛选" value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="">全部分类</option>
            {[...new Set(entries.map((t) => t.category))].map((c) => (
              <option key={c}>{c}</option>
            ))}
          </select>
        </div>
        <Tabs items={['全部', '内置', '自定义', '收藏']} value={filter} change={setFilter} />
        <Failure error={templates.error} retry={templates.refetch} />
        {templates.isPending && <Loading />}
        {templates.isSuccess && !matches.length && <p className="empty">暂无匹配模板</p>}
        {matches.map((item) => (
          <article key={item.id} className="library-row">
            <button type="button" className="library-title" onClick={() => setActive(item)}>
              <Layers />
              <div>
                <strong>{item.name}</strong>
                <p className="muted">{item.description || item.rule}</p>
              </div>
            </button>
            <div className="row compact">
              <span className="chip">{item.expected_protocol}</span>
              <span className="muted">
                {item.expected_packets} 个包 · {item.builtin ? '内置' : '自定义'}
              </span>
            </div>
            <div className="row compact">
              <button
                type="button"
                className="icon-btn"
                aria-pressed={pins.includes(item.id)}
                aria-label={'收藏模板 ' + item.name}
                title={pins.includes(item.id) ? '取消收藏' : '收藏模板'}
                onClick={() => toggle(item.id)}
              >
                <Star fill={pins.includes(item.id) ? '#ffcd33' : 'none'} />
              </button>
              <button
                type="button"
                className="icon-btn"
                title="复制到当前项目"
                disabled={manage.isPending}
                onClick={() => manage.mutate({ type: 'copy', id: item.id })}
              >
                <Copy />
              </button>
              <SafeDownload
                className="icon-btn"
                title="导出模板"
                href={'/templates/' + item.id + '/export' + query}
                filename={'template-' + item.id + '.json'}
              >
                <Download />
              </SafeDownload>
              {!item.builtin && (
                <>
                  <Link
                    title="编辑模板"
                    className="icon-btn"
                    to="/builder"
                    state={{ projectId, templateId: item.id, editTemplate: true }}
                  >
                    <Pencil />
                  </Link>
                  <button
                    type="button"
                    className="icon-btn danger"
                    title="删除模板"
                    onClick={() => {
                      manage.reset()
                      setRemoving(item)
                    }}
                  >
                    <Trash2 />
                  </button>
                </>
              )}
              <Link className="btn small" to="/builder" state={{ projectId, templateId: item.id }}>
                使用模板
                <ArrowRight />
              </Link>
            </div>
          </article>
        ))}
      </section>
      {active && (
        <Modal title={active.name} close={() => setActive(undefined)}>
          <div className="stack">
            <p>{active.description}</p>
            <div className="row">
              <span className="chip">{active.category}</span>
              <span>{active.difficulty}</span>
              <span>v{active.version}</span>
            </div>
            <dl className="pairs">
              <div>
                <dt>生成规则</dt>
                <dd>{active.rule}</dd>
              </div>
              <div>
                <dt>预期结果</dt>
                <dd>
                  {active.expected_protocol} · {active.expected_packets} 个包 ·{' '}
                  {active.expected_result === 'passed' ? '校验通过' : active.expected_result}
                </dd>
              </div>
              <div>
                <dt>教学说明</dt>
                <dd>{active.lesson || '—'}</dd>
              </div>
              <div>
                <dt>参数</dt>
                <dd className="mono">{active.parameters.join(', ')}</dd>
              </div>
            </dl>
            <details className="disclosure">
              <summary>查看默认配置</summary>
              <pre>{JSON.stringify(active.scenario, null, 2)}</pre>
            </details>
            <div className="row end">
              <Link to="/builder" state={{ projectId, templateId: active.id }} className="btn primary">
                使用模板
                <ArrowRight />
              </Link>
            </div>
          </div>
        </Modal>
      )}
      {removing && (
        <Modal title="删除模板" close={() => setRemoving(undefined)}>
          <div className="stack">
            <p>确认删除「{removing.name}」？</p>
            <Failure error={manage.error} />
            <div className="row end">
              <button className="btn" type="button" onClick={() => setRemoving(undefined)}>
                取消
              </button>
              <button
                className="btn danger"
                disabled={manage.isPending}
                type="button"
                onClick={() => manage.mutate({ type: 'delete', id: removing.id })}
              >
                确认删除
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  )
}
