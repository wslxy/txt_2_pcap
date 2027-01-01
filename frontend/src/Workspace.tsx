import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ArrowRight, Star } from 'lucide-react'
import { dateTime } from './model'
import { useTasks, useTemplateSummaries } from './api'
import { safeGet, safeSet } from './storage'
import { Modal } from './ui'
import { setLanguage, useLanguage } from './language'
import { resumeDraft, useDrafts } from './Drafts'

type Options = {
  theme: 'light' | 'dark' | 'system'
  compact: boolean
  layout: 'default' | 'reverse' | 'stack'
}
const standard: Options = { theme: 'light', compact: false, layout: 'default' }
function savedOptions(): Options {
  try {
    const p = JSON.parse(safeGet('studio.appearance') || '{}')
    return {
      theme: ['light', 'dark', 'system'].includes(p.theme) ? p.theme : 'light',
      compact: p.compact === true,
      layout: ['reverse', 'stack'].includes(p.layout) ? p.layout : 'default',
    }
  } catch {
    return standard
  }
}
export function usePreferences() {
  const [prefs, set] = useState(savedOptions)
  useEffect(() => {
    const system = matchMedia('(prefers-color-scheme: dark)')
    const apply = () => {
      const ds = document.documentElement.dataset
      ds.theme = prefs.theme === 'system' ? (system.matches ? 'dark' : 'light') : prefs.theme
      ds.density = prefs.compact ? 'compact' : 'regular'
      ds.editor = prefs.layout
    }
    apply()
    system.addEventListener('change', apply)
    return () => system.removeEventListener('change', apply)
  }, [prefs])
  return [
    prefs,
    (newValue: Options) => {
      set(newValue)
      safeSet('studio.appearance', JSON.stringify(newValue))
    },
  ] as const
}
export function Preferences({
  value,
  change,
  close,
}: {
  value: Options
  change: (p: Options) => void
  close: () => void
}) {
  const en = useLanguage() === 'en'
  return (
    <Modal title={en ? 'Preferences' : '外观与偏好'} close={close}>
      <div className="stack">
        <label className="field">
          语言 · Language
          <select
            aria-label="语言 · Language"
            value={en ? 'en' : 'zh'}
            onChange={(e) => setLanguage(e.target.value === 'en' ? 'en' : 'zh')}
          >
            <option value="zh">简体中文</option>
            <option value="en">English (preview)</option>
          </select>
        </label>
        <small className="muted">
          {en
            ? 'English covers navigation, onboarding and the main conversion and inspection controls. Advanced screens and diagnostics still use Chinese.'
            : '英文预览覆盖导航、引导、转换和验证的主要操作，部分专业页面与诊断保留中文。'}
        </small>
        <label className="field">
          {en ? 'Theme' : '配色'}
          <select
            aria-label={en ? 'Theme' : '配色'}
            value={value.theme}
            onChange={(e) => change({ ...value, theme: e.target.value as Options['theme'] })}
          >
            <option value="light">{en ? 'Light' : '浅色'}</option>
            <option value="dark">{en ? 'Dark' : '深色'}</option>
            <option value="system">{en ? 'System' : '跟随系统'}</option>
          </select>
        </label>
        <label className="field">
          {en ? 'Builder layout' : '构造器布局'}
          <select
            aria-label={en ? 'Builder layout' : '构造器布局'}
            value={value.layout}
            onChange={(e) => change({ ...value, layout: e.target.value as Options['layout'] })}
          >
            <option value="default">{en ? 'Editor on the left' : '左侧编辑，右侧时间线'}</option>
            <option value="reverse">{en ? 'Timeline on the left' : '左侧时间线，右侧编辑'}</option>
            <option value="stack">{en ? 'Stacked' : '上下排列'}</option>
          </select>
        </label>
        <label className="check-row">
          <input
            type="checkbox"
            checked={value.compact}
            onChange={(e) => change({ ...value, compact: e.target.checked })}
          />
          {en ? 'Compact spacing' : '紧凑间距'}
        </label>
        <p className="muted">
          {en
            ? 'Small screens use a stacked layout. Ctrl + K to search. In Builder, Ctrl + S saves, Ctrl + Z undoes and Ctrl + Y redoes.'
            : '偏好保存在本机。小屏使用上下布局。Ctrl + K 搜索，构造器内 Ctrl + S 保存，Ctrl + Z 撤销，Ctrl + Y 重做。'}
        </p>
        <div className="row end">
          <button type="button" className="link" onClick={() => change(standard)}>
            {en ? 'Reset appearance' : '恢复外观默认值'}
          </button>
          <button className="btn primary" onClick={close}>
            {en ? 'Done' : '完成'}
          </button>
        </div>
      </div>
    </Modal>
  )
}

export function useTemplatePins(projectId: string) {
  const key = 'studio.templates.' + projectId
  const [pins, setPins] = useState<string[]>(() => {
    try {
      const ids = JSON.parse(safeGet(key) || '[]')
      return Array.isArray(ids) ? ids.filter((i) => typeof i === 'string') : []
    } catch {
      return []
    }
  })
  function toggle(id: string) {
    const next = pins.includes(id) ? pins.filter((p) => p !== id) : [id, ...pins]
    safeSet(key, JSON.stringify(next))
    setPins(next)
  }
  return { pins, toggle }
}
export function Resume({ projectId }: { projectId: string }) {
  const en = useLanguage() === 'en'
  const drafts = useDrafts(projectId)
  const tasks = useTasks(projectId)
  const templates = useTemplateSummaries(projectId)
  const { pins } = useTemplatePins(projectId)
  const d = drafts.data?.[0]
  const saved = templates.data?.filter((t) => pins.includes(t.id)).slice(0, 3) || []
  const last = tasks.data?.find((t) => t.kind === 'generate' && t.status === 'success')
  if (!d && !last && !saved.length) return null
  return (
    <section className="row resume-actions">
      <strong>{en ? 'Resume' : '继续使用'}</strong>
      {d && (
        <Link className="btn small" to="/builder" state={resumeDraft(projectId, d)}>
          {en ? 'Draft' : '草稿'} · <span className="truncate">{d.name}</span>
        </Link>
      )}
      {last && (
        <Link className="btn small" to="/builder" state={{ projectId, taskId: last.id }}>
          {en ? 'Last capture' : '上次生成'} · <span className="truncate">{last.name}</span>
        </Link>
      )}
      {saved.map((t) => (
        <Link key={t.id} className="btn small" to="/builder" state={{ projectId, templateId: t.id }}>
          <Star size={15} />
          <span className="truncate">{t.name}</span>
        </Link>
      ))}
    </section>
  )
}
interface SearchItem {
  name: string
  path: string
  kind: string
  state?: object
  extra?: string
}
export function SearchDialog({
  projectId,
  pages,
  close,
}: {
  projectId: string
  pages: { name: string; path: string }[]
  close: () => void
}) {
  const [needle, setNeedle] = useState('')
  const en = useLanguage() === 'en'
  const tasks = useTasks(projectId),
    templates = useTemplateSummaries(projectId),
    drafts = useDrafts(projectId)
  const navigate = useNavigate()
  const hits: SearchItem[] = [
    ...[
      ...pages,
      { name: en ? 'First capture' : '首次实验', path: '/learn' },
      { name: en ? 'Merge, split or extract PCAP' : '合并、拆分、提取 PCAP', path: '/validate?tools=1' },
      { name: en ? 'Temporary check' : '临时验证', path: '/validate?privacy=temporary' },
      { name: 'HTTP / cURL / HAR / Base64', path: '/quick' },
      { name: en ? 'JSON, encoding, time and file hashes' : 'JSON、编码、时间与文件摘要', path: '/tools' },
    ].map((item) => ({ ...item, kind: en ? 'Action' : '功能' })),
    ...(drafts.data || []).map((d) => ({
      name: d.name,
      kind: en ? 'Draft' : '草稿',
      path: '/builder',
      state: resumeDraft(projectId, d),
    })),
    ...(templates.data || []).map((t) => ({
      name: t.name,
      kind: en ? 'Template' : '模板',
      path: '/builder',
      state: { projectId, templateId: t.id },
      extra: t.expected_protocol,
    })),
    ...(tasks.data || []).map((t) => ({
      name: t.name,
      kind: (en ? 'Task · ' : '任务 · ') + dateTime(t.started_at),
      path: (t.kind === 'batch' ? '/batch/' : '/tasks/') + t.id,
      extra: [t.id, t.filename, t.protocol, t.capture_sha256].join(' '),
    })),
  ].filter((r) =>
    [r.name, r.kind, 'extra' in r ? r.extra : '']
      .join(' ')
      .toLowerCase()
      .includes(needle.toLowerCase().trim()),
  )
  return (
    <Modal title={en ? 'Search this project and tools' : '搜索功能与当前项目'} close={close}>
      <div className="stack">
        <input
          type="search"
          autoFocus
          placeholder={en ? 'Tasks, drafts, templates or tools' : '输入任务、草稿、模板或功能名'}
          aria-label={en ? 'Search' : '全局搜索'}
          value={needle}
          onChange={(e) => setNeedle(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.nativeEvent.isComposing && hits[0]) {
              navigate(hits[0].path, { state: hits[0].state })
              close()
            }
          }}
        />
        <small className="muted">
          {en
            ? hits.length + ' results · First 50 shown · Enter to open the first result'
            : hits.length +
              ' 个结果' +
              (hits.length > 50 ? '，只显示前 50 个' : '') +
              ' · Enter 打开首项，Tab 逐项选择'}
        </small>
        <div className="search-results">
          {hits.slice(0, 50).map((item, i) => (
            <Link key={i} to={item.path} state={item.state} onClick={close}>
              <small>{item.kind}</small>
              <span className="truncate">{item.name}</span>
              <ArrowRight size={15} />
            </Link>
          ))}
        </div>
      </div>
    </Modal>
  )
}
