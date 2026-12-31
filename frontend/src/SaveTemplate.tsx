import { useState, type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { request } from './api'
import { TextField } from './Fields'
import { Failure, Modal } from './ui'
import type { Template, Scenario } from './model'

interface Props {
  projectId: string
  name: string
  scenario: Scenario
  existing?: Template
  close: () => void
  saved: (template: Template) => void
}
export default function SaveTemplate({ projectId, name, scenario, existing, close, saved }: Props) {
  const client = useQueryClient()
  const [title, setTitle] = useState(existing?.name || name)
  const [category, setCategory] = useState(existing?.category || '自定义')
  const [difficulty, setDifficulty] = useState(existing?.difficulty || '入门')
  const [description, setDescription] = useState(existing?.description || '')
  const [lesson, setLesson] = useState(existing?.lesson || '')
  const save = useMutation({
    mutationFn: () =>
      request<Template>(existing ? '/templates/' + existing.id : '/templates', {
        method: existing ? 'PUT' : 'POST',
        body: JSON.stringify({
          project_id: projectId,
          name: title,
          category,
          difficulty,
          description,
          lesson,
          scenario,
        }),
      }),
    onSuccess: (template) => {
      client.invalidateQueries({ queryKey: ['templates', projectId] })
      saved(template)
    },
  })
  function submit(e: FormEvent) {
    e.preventDefault()
    save.mutate()
  }
  return (
    <Modal
      title={existing ? '更新模板' : '保存为模板'}
      close={() => {
        if (!save.isPending) close()
      }}
    >
      <form className="stack" onSubmit={submit}>
        <p className="scope-note">模板按明文保存在本机。请先检查请求头、正文和逐包载荷中的敏感信息。</p>
        <TextField label="模板名称" value={title} change={setTitle} required maxLength={120} />
        <div className="form-grid">
          <TextField label="分类" value={category} change={setCategory} required maxLength={120} />
          <TextField label="难度" value={difficulty} change={setDifficulty} required maxLength={120} />
        </div>
        <label className="field">
          描述
          <textarea value={description} maxLength={2000} onChange={(e) => setDescription(e.target.value)} />
        </label>
        <label className="field">
          教学说明
          <textarea value={lesson} maxLength={4000} onChange={(e) => setLesson(e.target.value)} />
        </label>
        <Failure error={save.error} />
        <div className="row end">
          <button className="btn" type="button" onClick={close} disabled={save.isPending}>
            取消
          </button>
          <button className="btn primary" type="submit" disabled={save.isPending}>
            {save.isPending ? '保存中…' : '保存模板'}
          </button>
        </div>
      </form>
    </Modal>
  )
}
