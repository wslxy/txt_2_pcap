import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Clock3, Save, Trash2 } from 'lucide-react'
import { Link } from 'react-router-dom'
import { request } from './api'
import { dateTime, type Scenario } from './model'
import { Failure, Modal } from './ui'
import type { EditorState } from './builderHistory'

export interface DraftRef {
  id: string
  revision: number
  name: string
  updated_at: string
}
export interface DraftDetail extends DraftRef {
  scenario: Scenario
  expert: boolean
  versions: DraftRef[]
}
const path = (project: string) => '/projects/' + encodeURIComponent(project) + '/drafts'
export function getDraft(project: string, id: string, revision?: number, signal?: AbortSignal) {
  return request<DraftDetail>(
    path(project) + '/' + encodeURIComponent(id) + (revision ? '?revision=' + revision : ''),
    { signal },
  )
}
export function useDrafts(projectId: string) {
  return useQuery({
    queryKey: ['drafts', projectId],
    queryFn: ({ signal }) => request<DraftRef[]>(path(projectId), { signal }),
    refetchOnMount: 'always',
  })
}
export function resumeDraft(projectId: string, item: DraftRef) {
  return { projectId, draftId: item.id }
}
export function DraftLibrary({
  projectId,
  close,
  current,
  onRemove,
}: {
  projectId: string
  close: () => void
  current?: string
  onRemove?: () => void
}) {
  const drafts = useDrafts(projectId)
  const [focus, setFocus] = useState('')
  const [confirm, setConfirm] = useState<DraftRef>()
  const client = useQueryClient()
  const detail = useQuery({
    queryKey: ['draftDetail', projectId, focus],
    enabled: !!focus,
    gcTime: 0,
    queryFn: ({ signal }) => getDraft(projectId, focus, undefined, signal),
  })
  const remove = useMutation({
    mutationFn: (item: DraftRef) =>
      request(path(projectId) + '/' + item.id + '?revision=' + item.revision, { method: 'DELETE' }),
    onSuccess: (_, item) => {
      setConfirm(undefined)
      setFocus('')
      if (current === item.id) onRemove?.()
      void client.invalidateQueries({ queryKey: ['drafts', projectId] })
    },
  })
  return (
    <Modal title="本机草稿" close={close}>
      <div className="stack">
        <p className="muted">
          每个项目可保存 50 份草稿，每份保留最近 10 个版本。打开旧版本后可另存副本，列表不会自动清空。
        </p>
        <Failure
          error={drafts.error || detail.error || remove.error}
          retry={() => {
            void drafts.refetch()
            if (focus) void detail.refetch()
          }}
        />
        {drafts.data?.length === 0 && <p>还没有本机草稿。编辑后使用 Ctrl + S 保存。</p>}
        {drafts.data?.map((d) => (
          <div className="draft-entry" key={d.id}>
            <div className="row">
              <strong>{d.name}</strong>
              <small className="muted">
                v{d.revision} · {dateTime(d.updated_at)}
              </small>
            </div>
            <div className="row">
              <Link className="btn small" onClick={close} to="/builder" state={resumeDraft(projectId, d)}>
                打开草稿
              </Link>
              <button className="link" type="button" onClick={() => setFocus(focus === d.id ? '' : d.id)}>
                历史版本
              </button>
              <button
                type="button"
                className="icon-btn danger"
                title="删除草稿"
                aria-label={'删除草稿 ' + d.name}
                onClick={() => setConfirm(d)}
              >
                <Trash2 />
              </button>
            </div>
            {confirm?.id === d.id && (
              <div className="scope-note row">
                将永久删除此草稿及所有版本（至 v{confirm.revision}）。
                <button className="btn small" onClick={() => setConfirm(undefined)}>
                  取消
                </button>
                <button
                  className="btn small danger"
                  disabled={remove.isPending}
                  onClick={() => remove.mutate(confirm)}
                >
                  删除全部版本
                </button>
              </div>
            )}
            {focus === d.id &&
              detail.data?.versions.map((item) => (
                <Link
                  key={item.revision}
                  className="draft-revision"
                  to="/builder"
                  onClick={close}
                  state={{ ...resumeDraft(projectId, d), revision: item.revision }}
                >
                  打开 v{item.revision} · {item.name} · {dateTime(item.updated_at)}
                </Link>
              ))}
          </div>
        ))}
      </div>
    </Modal>
  )
}

interface Props {
  projectId: string
  value: EditorState
  initial?: DraftDetail
  dirty: boolean
  frozen: boolean
  disabled: boolean
  undo: () => void
  redo: () => void
}
export function DraftControls({ projectId, value, initial, dirty, frozen, disabled, undo, redo }: Props) {
  const client = useQueryClient()
  const drafts = useDrafts(projectId)
  const [active, setActive] = useState<DraftRef | undefined>(() =>
    initial?.revision === initial?.versions[0]?.revision ? initial : undefined,
  )
  const [write, setWrite] = useState(false)
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [auto, setAuto] = useState(false)
  const [opt, setOpt] = useState(false)
  const saved = useRef<EditorState | null>(active ? value : null)
  const changed = active ? saved.current !== value : dirty
  const commit = useMutation({
    gcTime: 0,
    mutationFn: async (input: { entry: EditorState; title: string; record?: DraftRef; auto: boolean }) => {
      const { entry, title, record } = input
      return request<DraftRef>(path(projectId) + (record ? '/' + record.id : ''), {
        method: record ? 'PUT' : 'POST',
        body: JSON.stringify({
          name: title,
          revision: record?.revision ?? 0,
          scenario: entry.spec,
          expert: entry.expert,
        }),
      })
    },
    onSuccess: (info, input) => {
      saved.current = input.entry
      setActive(info)
      setAuto(input.auto)
      setWrite(false)
      void client.invalidateQueries({ queryKey: ['drafts', projectId] })
      void client.invalidateQueries({ queryKey: ['draftDetail', projectId, info.id] })
    },
    onError: () => setAuto(false),
  })
  function promptSave() {
    setName(active?.name || value.name)
    setOpt(auto)
    setWrite(true)
  }
  function save(record?: DraftRef) {
    if (!commit.isPending) commit.mutate({ entry: value, title: name.trim(), record, auto: opt })
  }
  useEffect(() => {
    if (!auto || !active || !changed || disabled || commit.isPending || write || open || frozen) return
    const timer = setTimeout(
      () => commit.mutate({ entry: value, title: active.name, record: active, auto: true }),
      1200,
    )
    return () => clearTimeout(timer)
  }, [value, active, auto, changed, disabled, commit.isPending, commit.mutate, write, open, frozen])
  useEffect(() => {
    if (!changed) return
    const warn = (e: BeforeUnloadEvent) => {
      e.preventDefault()
      e.returnValue = true
    }
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [changed])
  useEffect(() => {
    function key(event: KeyboardEvent) {
      if (
        !(event.ctrlKey || event.metaKey) ||
        event.isComposing ||
        disabled ||
        document.querySelector('dialog[open]')
      )
        return
      const k = event.key.toLowerCase()
      if (k === 's') {
        event.preventDefault()
        if (active && !commit.isPending)
          commit.mutate({ entry: value, title: active.name, record: active, auto })
        else if (!commit.isPending) promptSave()
        return
      }
      if (k === 'z' || k === 'y') {
        event.preventDefault()
        if (k === 'y' || event.shiftKey) redo()
        else undo()
      }
    }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
  })
  const latest = drafts.data?.[0]
  return (
    <>
      <button
        type="button"
        className="link"
        onClick={promptSave}
        disabled={commit.isPending || disabled}
        title="Ctrl + S"
      >
        <Save />
        保存草稿
      </button>
      <button
        type="button"
        className="link"
        onClick={() => setOpen(true)}
        disabled={commit.isPending || disabled}
      >
        <Clock3 />
        本机草稿{drafts.data?.length ? ' (' + drafts.data.length + ')' : ''}
      </button>
      {active ? (
        <div className="draft-status row">
          <small>
            {active.name} · v{active.revision} ·{' '}
            {commit.isPending ? '正在保存' : changed ? '有未保存的修改' : '已保存到本机'}
            {auto ? ' · 自动保存已开启' : ''}
          </small>
          {auto && (
            <button type="button" disabled={commit.isPending} className="link" onClick={() => setAuto(false)}>
              停止自动保存
            </button>
          )}
        </div>
      ) : initial ? (
        <small>历史版本 · 保存时新建副本</small>
      ) : (
        latest &&
        !dirty && (
          <Link className="link" to="/builder" state={resumeDraft(projectId, latest)}>
            继续上次编辑
          </Link>
        )
      )}
      {!write && <Failure error={commit.error} />}
      {open && (
        <DraftLibrary
          projectId={projectId}
          close={() => setOpen(false)}
          current={active?.id}
          onRemove={() => {
            setAuto(false)
            setActive(undefined)
            saved.current = null
          }}
        />
      )}
      {write && (
        <Modal title="保存到本机" close={() => setWrite(false)}>
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault()
              save(active)
            }}
          >
            <label className="field">
              草稿名称
              <input
                autoFocus
                required
                maxLength={120}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </label>
            <p className="scope-note">
              草稿会在本机数据库明文保存，可能包含 Cookie、令牌或正文。项目 ZIP
              不包含草稿。关闭此窗口可继续临时编辑。
            </p>
            <label className="check-row">
              <input type="checkbox" checked={opt} onChange={(e) => setOpt(e.target.checked)} />
              本次编辑期间，停止输入 1.2 秒后自动保存
            </label>
            <Failure error={commit.error} />
            <div className="row end">
              <button type="button" className="btn" onClick={() => setWrite(false)}>
                取消
              </button>
              {active && (
                <button
                  type="button"
                  className="btn"
                  disabled={!name.trim() || commit.isPending}
                  onClick={() => save()}
                >
                  另存副本
                </button>
              )}
              <button type="submit" className="btn primary" disabled={!name.trim() || commit.isPending}>
                {active ? '保存新版本' : '确认保存'}
              </button>
            </div>
          </form>
        </Modal>
      )}
    </>
  )
}
