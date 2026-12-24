import { lazy, Suspense, useEffect, useState } from 'react'
import { Link, NavLink, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import {
  BookOpen,
  ChevronDown,
  ClipboardList,
  Files,
  Folder,
  House,
  Layers,
  Menu,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react'
import { useHealth, useProjects } from './api'
import { Loading } from './ui'
import { Dashboard, TaskList } from './Dashboard'
import Onboarding, { ONBOARDING_STORAGE_KEY } from './Onboarding'

const Builder = lazy(() => import('./Builder'))
const Templates = lazy(() => import('./Templates'))
const Batch = lazy(() => import('./Batch'))
const Validate = lazy(() => import('./Validate'))
const TaskView = lazy(() => import('./TaskView'))
const Projects = lazy(() => import('./Projects'))
const Knowledge = lazy(() => import('./Knowledge'))

const links = [
  ['/', '工作台', House],
  ['/builder', '手动构造', SlidersHorizontal],
  ['/templates', '模板中心', Layers],
  ['/batch', '批量制作', Files],
  ['/validate', 'PCAP 验证', ShieldCheck],
  ['/tasks', '任务中心', ClipboardList],
  ['/projects', '项目管理', Folder],
  ['/knowledge', '网络知识库', BookOpen],
] as const

function Brand() {
  return (
    <Link className="brand" to="/">
      <span>
        <Layers />
      </span>
      <strong>Txt2Pcap</strong> Studio
    </Link>
  )
}

export default function App() {
  const projects = useProjects()
  const health = useHealth()
  const navigate = useNavigate()
  const location = useLocation()
  const [selected, setSelected] = useState(() => localStorage.getItem('studio.project') || 'default')
  const [expanded, setExpanded] = useState(false)
  const [onboardingOpen, setOnboardingOpen] = useState(() => localStorage.getItem(ONBOARDING_STORAGE_KEY) !== 'done')
  const project = projects.data?.find((p) => p.id === selected) || projects.data?.[0]
  const projectId = project?.id || selected
  function switchProject(id: string) {
    localStorage.setItem('studio.project', id)
    setSelected(id)
    setExpanded(false)
    if (location.pathname.startsWith('/tasks/')) navigate('/tasks')
    else if (location.pathname.startsWith('/batch/')) navigate('/batch')
    else if (location.pathname === '/builder') navigate('/builder', { replace: true, state: null })
  }
  function completeOnboarding() {
    localStorage.setItem(ONBOARDING_STORAGE_KEY, 'done')
    setOnboardingOpen(false)
  }
  function navigateFromOnboarding(route: string) {
    completeOnboarding()
    navigate(route)
  }
  useEffect(() => {
    setExpanded(false)
    window.scrollTo(0, 0)
    const active = links.find(
      ([path]) => path === location.pathname || location.pathname.startsWith(path + '/'),
    )
    document.title = (active?.[1] || '工作台') + ' · Txt2Pcap Studio'
  }, [location])
  useEffect(() => {
    if (!expanded) return
    function close(event: KeyboardEvent) {
      if (event.key === 'Escape') setExpanded(false)
    }
    window.addEventListener('keydown', close)
    return () => window.removeEventListener('keydown', close)
  }, [expanded])
  return (
    <>
      <header className="mobile-bar">
        <Brand />
        <button type="button" aria-label="展开导航" className="icon-btn" onClick={() => setExpanded(true)}>
          <Menu />
        </button>
      </header>
      {expanded && (
        <button type="button" aria-label="收起导航" className="backdrop" onClick={() => setExpanded(false)} />
      )}
      <aside className={'sidebar' + (expanded ? ' open' : '')}>
        <div className="sidebar-top">
          <Brand />
          <button type="button" className="icon-btn" aria-label="关闭导航" onClick={() => setExpanded(false)}>
            <X />
          </button>
        </div>
        <label className="project-picker">
          <Folder />
          <select
            aria-label="当前项目"
            value={projectId}
            onChange={(event) => switchProject(event.target.value)}
          >
            {projects.data?.map((p) => (
              <option value={p.id} key={p.id}>
                {p.name}
              </option>
            )) || <option value={selected}>{projects.isError ? '项目加载失败' : '加载项目…'}</option>}
          </select>
          <ChevronDown />
        </label>
        <nav>
          {links.map(([path, label, Icon]) => (
            <NavLink key={path} to={path} end={path === '/'} onClick={() => setExpanded(false)}>
              <Icon />
              {label}
            </NavLink>
          ))}
        </nav>
        <button
          type="button"
          title="重新检查服务状态"
          className="connection"
          onClick={() => {
            health.refetch()
            projects.refetch()
          }}
        >
          <span className={health.isSuccess ? 'online' : health.isError ? 'offline' : ''} />
          {health.isSuccess ? '本地服务已连接' : health.isError ? '服务离线 · 点击重试' : '正在连接本地服务…'}
        </button>
      </aside>
      <main key={projectId}>
        <Suspense fallback={<Loading />}>
          <Routes>
            <Route path="/" element={<Dashboard projectId={projectId} onOpenOnboarding={() => setOnboardingOpen(true)} />} />
            <Route
              path="/builder"
              element={
                projects.isPending ? (
                  <Loading />
                ) : (
                  <Builder key={location.key} projectId={projectId} project={project} />
                )
              }
            />
            <Route path="/templates" element={<Templates projectId={projectId} />} />
            <Route path="/batch/:id?" element={<Batch projectId={projectId} />} />
            <Route path="/validate" element={<Validate projectId={projectId} />} />
            <Route path="/tasks" element={<TaskList projectId={projectId} />} />
            <Route
              path="/tasks/:id"
              element={<TaskView projectId={projectId} selectProject={switchProject} />}
            />
            <Route
              path="/projects"
              element={<Projects projectId={projectId} selectProject={switchProject} />}
            />
            <Route path="/knowledge" element={<Knowledge />} />
            <Route path="*" element={<Navigate replace to="/" />} />
          </Routes>
        </Suspense>
      </main>
      <Onboarding open={onboardingOpen} onComplete={completeOnboarding} onNavigate={navigateFromOnboarding} />
    </>
  )
}
