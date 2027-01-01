import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { ChevronDown, Copy, Download, Folder, Pencil, Plus, Trash2 } from 'lucide-react'
import { request, upload, useProjects } from './api'
import { dateTime, scenarioWithDefaults, type Project, type Scenario } from './model'
import { NetworkFields, TextField } from './Fields'
import { Failure, ImportFile, Loading, Modal, SafeDownload, ShareSummary } from './ui'
import { ExportParts } from './ExportParts'
import { discardTemporary } from './builderHistory'
import { forgetTransfers } from './handoff'

interface Props {
  projectId: string
  selectProject: (id: string) => void
}
interface EditorProps {
  current?: Project
  close: () => void
  saved: (project: Project) => void
}
function ProjectEditor({ current, close, saved }: EditorProps) {
  const [name, setName] = useState(current?.name || '')
  const [description, setDescription] = useState(current?.description || '')
  const [tags, setTags] = useState(current?.tags.join('，') || '')
  const [network, setNetwork] = useState<Partial<Scenario>>(current?.defaults || {})
  const save = useMutation({
    mutationFn: () =>
      request<Project>(current ? '/projects/' + current.id : '/projects', {
        method: current ? 'PUT' : 'POST',
        body: JSON.stringify({
          name,
          description,
          tags: tags
            .split(/[,，]/)
            .map((t) => t.trim())
            .filter(Boolean),
          defaults: network,
        }),
      }),
    onSuccess: saved,
  })
  function submit(e: FormEvent) {
    e.preventDefault()
    save.mutate()
  }
  return (
    <Modal
      title={current ? '编辑项目' : '新建项目'}
      close={() => {
        if (!save.isPending) close()
      }}
    >
      <form className="stack" onSubmit={submit}>
        <TextField label="项目名称" value={name} change={setName} required maxLength={120} />
        <TextField label="标签" placeholder="用逗号分隔多个标签" value={tags} change={setTags} />
        <label className="field">
          项目描述
          <textarea
            value={description}
            onChange={(event) => setDescription(event.target.value)}
            maxLength={2000}
          />
        </label>
        <details className="disclosure">
          <summary>
            默认网络配置
            <ChevronDown />
          </summary>
          <div className="stack panel-body">
            <NetworkFields
              spec={scenarioWithDefaults(network)}
              update={(next) => setNetwork((v) => ({ ...v, ...next }))}
              project
            />
            <div className="row">
              <button type="button" className="btn small" onClick={() => setNetwork({})}>
                恢复默认配置
              </button>
              <span className="muted">仅保存手动修改的默认值</span>
            </div>
          </div>
        </details>
        <Failure error={save.error} />
        <div className="row end">
          <button type="button" className="btn" onClick={close} disabled={save.isPending}>
            取消
          </button>
          <button className="btn primary" type="submit" disabled={save.isPending}>
            保存项目
          </button>
        </div>
      </form>
    </Modal>
  )
}

type Action = { type: 'copy' | 'delete'; id: string } | { type: 'import'; file: File }
export default function Projects({ projectId, selectProject }: Props) {
  const [editor, setEditor] = useState<Project | 'new'>()
  const [removing, setRemoving] = useState<Project>()
  const projects = useProjects()
  const client = useQueryClient()
  function saved(project: Project) {
    setEditor(undefined)
    client.setQueryData<Project[]>(['projects'], (previous) => [
      project,
      ...(previous || []).filter((p) => p.id !== project.id),
    ])
    client.invalidateQueries({ queryKey: ['projects'] })
    selectProject(project.id)
  }
  const manage = useMutation({
    mutationFn: async (action: Action) => {
      if (action.type === 'import') return upload<Project>('/projects/import', action.file)
      if (action.type === 'copy')
        return request<Project>('/projects/' + action.id + '/copy', { method: 'POST' })
      await request('/projects/' + action.id, { method: 'DELETE' })
      return null
    },
    onSuccess: (result, action) => {
      if (result) saved(result)
      if (action.type === 'delete') {
        discardTemporary(action.id)
        forgetTransfers(action.id)
        client.removeQueries({ queryKey: ['drafts', action.id] })
        if (action.id === projectId) selectProject('default')
        setRemoving(undefined)
        client.invalidateQueries({ queryKey: ['projects'] })
      }
    },
  })
  return (
    <div className="page">
      <header className="page-header">
        <h1>项目管理</h1>
        <div className="row">
          <ImportFile
            accept=".zip"
            disabled={manage.isPending}
            onSelect={(file) => manage.mutate({ type: 'import', file })}
          >
            导入 ZIP
          </ImportFile>
          <button type="button" className="btn primary" onClick={() => setEditor('new')}>
            <Plus />
            新建项目
          </button>
        </div>
      </header>
      <p className="scope-note">
        项目 ZIP
        包含原始抓包和明文配置，不含本机草稿与回收站。对外提供统计请使用「分享摘要」。项目较大时可分组导出。
      </p>
      {manage.isPending && <Loading>正在处理项目…</Loading>}
      {!removing && <Failure error={manage.error} />}
      <Failure error={projects.error} retry={projects.refetch} />
      {projects.isPending && <Loading />}
      {projects.data && (
        <section className="panel">
          {projects.data.map((p) => (
            <article className="project-row" key={p.id}>
              <div className="panel-header">
                <div className="row">
                  <Folder />
                  <h3>{p.name}</h3>
                  {p.id === projectId ? (
                    <span className="chip current">当前项目</span>
                  ) : (
                    <button className="btn small" type="button" onClick={() => selectProject(p.id)}>
                      切换项目
                    </button>
                  )}
                </div>
                <div className="row compact">
                  <button type="button" className="btn small" onClick={() => setEditor(p)}>
                    <Pencil />
                    编辑
                  </button>
                  <button
                    type="button"
                    className="btn small"
                    disabled={manage.isPending}
                    onClick={() => manage.mutate({ type: 'copy', id: p.id })}
                  >
                    <Copy />
                    复制
                  </button>
                  <SafeDownload
                    href={'/projects/' + p.id + '/export'}
                    filename={'project-' + p.id + '.zip'}
                    className="btn small"
                  >
                    <Download />
                    导出 ZIP
                  </SafeDownload>
                  <ExportParts projectId={p.id} />
                  <ShareSummary path={'/projects/' + p.id} />
                  {p.id !== 'default' && (
                    <button
                      type="button"
                      title="删除项目"
                      className="icon-btn danger"
                      onClick={() => {
                        manage.reset()
                        setRemoving(p)
                      }}
                    >
                      <Trash2 />
                    </button>
                  )}
                </div>
              </div>
              <div className="panel-body stack">
                {p.description && <p>{p.description}</p>}
                <div className="row">
                  {p.tags.map((tag, i) => (
                    <span key={i} className="chip">
                      {tag}
                    </span>
                  ))}
                  <span className="muted">更新于 {dateTime(p.updated_at)}</span>
                </div>
                {p.id === projectId && (
                  <div className="row">
                    <Link to="/templates" className="btn small">
                      项目模板
                    </Link>
                    <Link to="/tasks" className="btn small">
                      任务历史
                    </Link>
                  </div>
                )}
              </div>
            </article>
          ))}
        </section>
      )}
      {editor && (
        <ProjectEditor
          current={editor === 'new' ? undefined : editor}
          close={() => setEditor(undefined)}
          saved={saved}
        />
      )}
      {removing && (
        <Modal title="删除项目" close={() => setRemoving(undefined)}>
          <div className="stack">
            <p>
              确认永久删除「{removing.name}
              」及其模板、本机草稿、全部任务、回收站和文件？收藏保护中的任务需先取消收藏。
            </p>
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
