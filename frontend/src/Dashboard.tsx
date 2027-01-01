import { Link } from 'react-router-dom'
import {
  ArrowUpRight,
  CircleCheck,
  CircleX,
  TriangleAlert,
  Files,
  Folder,
  Layers,
  Plus,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react'
import { useProjects, useTasks, useTemplateSummaries } from './api'
import { TaskList } from './History'
export { TaskList }
import { statusNames } from './model'
import { Failure } from './ui'
import { Resume } from './Workspace'
import { useLanguage } from './language'
import { ArrowRight, GraduationCap, ScanLine, Zap } from 'lucide-react'

const actions = [
  ['/builder', SlidersHorizontal, '手动构造', '按协议字段逐步构造报文，生成自定义 PCAP'],
  ['/templates', Layers, '模板中心', '使用内置或自定义模板，快速生成常见流量'],
  ['/batch', Files, '批量制作', '用 CSV、JSONL 或参数矩阵批量生成 PCAP 文件'],
  ['/validate', ShieldCheck, 'PCAP 验证', '一次检查多份抓包，定位异常并对比会话'],
] as const

export function Dashboard({
  projectId,
  onOpenOnboarding,
}: {
  projectId: string
  onOpenOnboarding?: () => void
}) {
  const projects = useProjects()
  const en = useLanguage() === 'en'
  const names = ['Projects', 'Templates', 'Successful', 'Partial', 'Failed', 'Cancelled']
  const cards = [
    ['Build a session', 'Set packet fields and preview the timeline'],
    ['Use a template', 'Start with a common protocol'],
    ['Generate a batch', 'Import CSV or JSONL, or vary parameters'],
    ['Check captures', 'Inspect local files and compare sessions'],
  ]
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
        <h1>{en ? 'Workbench' : '工作台'}</h1>
        <div className="row">
          {onOpenOnboarding && (
            <button id="open-guide" type="button" className="btn" onClick={onOpenOnboarding}>
              <Layers /> {en ? 'Getting started' : '新手指导'}
            </button>
          )}
          <Link className="btn primary" to="/builder">
            <Plus /> {en ? 'New session' : '新建会话'}
          </Link>
        </div>
      </header>
      <section className="launch-pad panel">
        <div className="start-text">
          <span className="launch-label">
            <Zap size={17} /> {en ? 'Quick conversion' : '快速转换'}
          </span>
          <h2>{en ? 'Turn text into a capture' : '把一段文本变成抓包'}</h2>
          <p>
            {en
              ? 'Paste HTTP, cURL or HEX, or import TXT and HAR files. Everything stays local. URLs are never contacted.'
              : '粘贴 HTTP、cURL、HEX 或导入 TXT、HAR。全程本机处理，不访问报文里的地址。'}
          </p>
          <div className="row">
            <Link className="btn primary" to="/quick">
              {en ? 'Paste or import' : '粘贴或导入'} <ArrowRight />
            </Link>
            <Link className="btn" to="/quick?example=http">
              {en ? 'Try HTTP example' : '试用 HTTP 示例'}
            </Link>
          </div>
        </div>
        <div className="start-links">
          <Link to="/learn">
            <GraduationCap />
            <span>
              {en ? '60-second tutorial' : '60 秒入门实验'}
              <small>
                {en ? 'Edit a URL, inspect packet 4 and download' : '修改网址，检查第 4 包并下载'}
              </small>
            </span>
            <ArrowRight />
          </Link>
          <Link to="/validate?privacy=temporary">
            <ShieldCheck />
            <span>
              {en ? 'Temporary check' : '临时检查抓包'}
              <small>{en ? 'Keep files out of task history' : '不把文件加入任务历史'}</small>
            </span>
            <ArrowRight />
          </Link>
          <Link to="/validate?tools=1">
            <ScanLine />
            <span>
              {en ? 'Merge, split or extract' : '合并、拆分与提取'}
              <small>{en ? 'Select part of a large capture' : '先截取大文件中的一段'}</small>
            </span>
            <ArrowRight />
          </Link>
        </div>
      </section>
      <Resume projectId={projectId} />
      <div className={'panel metrics' + (!tasks.data?.length ? ' fresh-project' : '')}>
        {stats.slice(0, tasks.data?.length ? stats.length : 2).map(([name, count, Icon], i) => (
          <div key={name}>
            <Icon />
            <div>
              {en ? names[i] : name}
              <strong>{count ?? '—'}</strong>
            </div>
          </div>
        ))}
        {!tasks.data?.length && (
          <span className="muted">
            {en
              ? 'Try an HTTP example, or pick a DNS or Ping template.'
              : '第一次使用可以从 HTTP 示例开始，或在模板中心选择 DNS 和 Ping。'}
          </span>
        )}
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
        <h2>{en ? 'Quick start' : '快速开始'}</h2>
        <div className="quick-start">
          {actions.map(([to, Icon, title, hint], i) => (
            <Link to={to} key={to} className="panel">
              <ArrowUpRight className="corner" />
              <span>
                <Icon />
              </span>
              <h3>{en ? cards[i][0] : title}</h3>
              <p>{en ? cards[i][1] : hint}</p>
            </Link>
          ))}
        </div>
      </section>
      <TaskList projectId={projectId} compact />
    </div>
  )
}
