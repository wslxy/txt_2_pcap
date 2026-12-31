import { lazy, Suspense, useEffect, useRef, useState } from 'react'
import { Link, NavLink, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import {
  BookOpen,
  ChevronDown,
  ClipboardList,
  Files,
  Folder,
  GitCompareArrows,
  House,
  Layers,
  Menu,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react'
import { ApiError, useHealth, useProjects, useReadiness } from './api'
import { Loading } from './ui'
import { Dashboard, TaskList } from './Dashboard'
import Onboarding, { ONBOARDING_STORAGE_KEY } from './Onboarding'
import AppErrorBoundary from './AppErrorBoundary'
import { safeGet, safeSet } from './storage'
import { version as uiVersion } from '../package.json'

const Builder = lazy(() => import('./Builder'))
const Analysis = lazy(() => import('./Analysis'))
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
  ['/analysis', '会话与对比', GitCompareArrows],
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
  const readiness = useReadiness()
  const lowDisk = readiness.error instanceof ApiError && readiness.error.code === 'LOW_DISK_SPACE'
  const online = health.isSuccess && readiness.isSuccess && projects.isSuccess
  const state = health.isError
    ? '服务离线 · 点击重试'
    : projects.isError
      ? '项目接口异常 · 点击重试'
      : lowDisk
        ? '磁盘空间不足 · 重新检查'
        : readiness.isError
          ? '服务未就绪 · 点击重试'
          : online
            ? '本地服务已连接'
            : '正在连接本地服务…'
  const navigate = useNavigate()
  const location = useLocation()
  const [selected, setSelected] = useState(() => safeGet('studio.project') || 'default')
  const [expanded, setExpanded] = useState(false)
  const [onboardingOpen, setOnboardingOpen] = useState(() => safeGet(ONBOARDING_STORAGE_KEY) !== 'done')
  const navToggleRef = useRef<HTMLButtonElement>(null)
  const sidebarRef = useRef<HTMLElement>(null)
  const project = projects.data?.find((p) => p.id === selected) || projects.data?.[0]
  const projectId = project?.id || selected
  function switchProject(id: string) {
    safeSet('studio.project', id)
    setSelected(id)
    setExpanded(false)
    if (location.pathname.startsWith('/tasks/')) navigate('/tasks')
    else if (location.pathname === '/analysis') navigate('/analysis', { replace: true })
    else if (location.pathname.startsWith('/batch/')) navigate('/batch')
    else if (location.pathname === '/builder') navigate('/builder', { replace: true, state: null })
  }
  function completeOnboarding() {
    safeSet(ONBOARDING_STORAGE_KEY, 'done')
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
    const opener = navToggleRef.current
    const desktop = window.matchMedia('(min-width: 931px)')
    const onResize = () => {
      if (desktop.matches) setExpanded(false)
    }
    sidebarRef.current?.querySelector<HTMLElement>('[aria-label="关闭导航"]')?.focus()
    function close(event: KeyboardEvent) {
      if (event.key === 'Escape') setExpanded(false)
    }
    desktop.addEventListener('change', onResize)
    window.addEventListener('keydown', close)
    return () => {
      desktop.removeEventListener('change', onResize)
      window.removeEventListener('keydown', close)
      opener?.focus()
    }
  }, [expanded])
  return (
    <>
      <header className="mobile-bar" inert={expanded || onboardingOpen}>
        <Brand />
        <button
          ref={navToggleRef}
          type="button"
          aria-label="展开导航"
          aria-expanded={expanded}
          aria-controls="studio-sidebar"
          className="icon-btn"
          onClick={() => setExpanded(true)}
        >
          <Menu />
        </button>
      </header>
      {expanded && (
        <button
          type="button"
          tabIndex={-1}
          aria-label="收起导航"
          className="backdrop"
          onClick={() => setExpanded(false)}
        />
      )}
      <aside
        id="studio-sidebar"
        ref={sidebarRef}
        inert={onboardingOpen}
        className={'sidebar' + (expanded ? ' open' : '')}
        aria-label="主导航"
      >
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
        <nav aria-label="产品模块">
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
            readiness.refetch()
            projects.refetch()
          }}
        >
          <span
            className={
              online ? 'online' : health.isError || readiness.isError || projects.isError ? 'offline' : ''
            }
          />
          {state}
        </button>
      </aside>
      <main key={projectId} inert={expanded || onboardingOpen}>
        {health.data?.version && health.data.version !== uiVersion && (
          <div className="scope-note row disk-warning" role="alert">
            <span>
              当前页面为 {uiVersion}，本地服务为 {health.data.version}。部分功能可能不可用。
              请先保存草稿，刷新页面。若提示仍在，请使用相同版本的服务和页面。
            </span>
            <button className="btn small" disabled={health.isFetching} onClick={() => health.refetch()}>
              重新检查版本
            </button>
          </div>
        )}
        {lowDisk && (
          <div className="scope-note row disk-warning" role="alert">
            <span>磁盘空间不足，已暂停接收新任务。请先导出需要保留的项目，再清理历史。</span>
            <Link className="link" to="/projects">
              导出项目
            </Link>
            <Link className="link" to="/tasks">
              前往任务中心
            </Link>
            <button className="btn small" disabled={readiness.isFetching} onClick={() => readiness.refetch()}>
              重新检查空间
            </button>
          </div>
        )}
        <AppErrorBoundary key={location.pathname}>
          <Suspense fallback={<Loading />}>
            <Routes>
              <Route
                path="/"
                element={<Dashboard projectId={projectId} onOpenOnboarding={() => setOnboardingOpen(true)} />}
              />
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
              <Route path="/analysis" element={<Analysis projectId={projectId} />} />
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
        </AppErrorBoundary>
      </main>
      {onboardingOpen && <Onboarding onComplete={completeOnboarding} onNavigate={navigateFromOnboarding} />}
    </>
  )
}
