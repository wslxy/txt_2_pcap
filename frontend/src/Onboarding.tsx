import { useEffect, useRef, useState } from 'react'
import {
  ArrowRight,
  BookOpen,
  Check,
  ChevronLeft,
  ChevronRight,
  Files,
  Folder,
  Layers,
  Lightbulb,
  Play,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react'
import { useLanguage, setLanguage } from './language'
import { tourText } from './guideText'
import './guide-language.css'

export const ONBOARDING_STORAGE_KEY = 'studio.onboarding.v1'

type OnboardingStep = {
  title: string
  description: string
  detail: string
  icon: typeof Lightbulb
  route?: string
  action?: string
}

const chineseSteps: OnboardingStep[] = [
  {
    title: '欢迎来到 Txt2Pcap Studio',
    description: '这是一个本机离线的网络报文构造与 PCAP 验证工作台。',
    detail:
      '你可以从模板开始，也可以逐字段构造 TCP、UDP、ICMP、HTTP、DNS、ARP、MQTT 和 Modbus TCP 报文。所有生成内容都会重新从磁盘读取并验证。',
    icon: Lightbulb,
    route: '/learn',
    action: '动手做第一个 PCAP',
  },
  {
    title: '选择一个项目',
    description: '可以直接使用默认项目，或为不同实验创建独立项目。',
    detail:
      '在项目管理中设置网络地址、描述和标签。项目 ZIP 包含任务与原件，草稿和回收站不随项目导出。分享摘要只保留统计与检查分类。',
    icon: Folder,
    route: '/projects',
    action: '打开项目管理',
  },
  {
    title: '从预制模板开始',
    description: '模板中心提供常见网络场景，适合快速学习和生成样本。',
    detail: '选择 HTTP GET、DNS、Ping、TCP 握手或 Modbus TCP 等模板，复制后可以保存为项目自己的版本。',
    icon: Layers,
    route: '/templates',
    action: '打开模板中心',
  },
  {
    title: '手动构造和逐包编辑',
    description: '从自动模式开始，先观察一条 HTTP 会话的 9 个包。',
    detail:
      '可以粘贴原始 HTTP 或编辑请求和响应。临时副本刷新后清除。按 Ctrl + S 可保存到本机，也可选择自动保存。',
    icon: SlidersHorizontal,
    route: '/builder',
    action: '打开手动构造',
  },
  {
    title: '批量制作测试集合',
    description: '批量页面支持 CSV、JSONL 和参数矩阵。',
    detail:
      '快速检查用于发现输入错误，完整预检会生成临时文件并逐包回读。制作后可修订失败行，复用已验证的成功文件。',
    icon: Files,
    route: '/batch',
    action: '打开批量制作',
  },
  {
    title: '验证已有 PCAP',
    description: '可一次拖入多份 PCAP 或 PCAPNG，按顺序验证。',
    detail:
      '点击报告中的包号定位问题，在时间线选择「选包导出」。打开「会话与对比」可以跨页查找文本和 HEX 字节，比较两份抓包的 TCP 数据流及 HTTP 消息。',
    icon: ShieldCheck,
    route: '/validate',
    action: '打开 PCAP 验证',
  },
  {
    title: '在任务中心追踪结果',
    description: '任务中心保存每次生成、验证和批量制作的结果。',
    detail:
      '这里可以查看配置快照、随机种子、引擎版本、日志、PCAP、JSON 报告和 Markdown 报告。固定配置后可以重新生成可比较的文件。',
    icon: Check,
    route: '/tasks',
    action: '打开任务中心',
  },
  {
    title: '边学边构造',
    description: '网络知识库用交互实验解释抓包字段。',
    detail:
      '可以分步播放 TCP 握手和 HTTP 交互，计算 Seq/Ack、划分 IPv4 子网、转换 HEX/ASCII、检查 HTTP Header 和生成 Wireshark 过滤器。',
    icon: BookOpen,
    route: '/knowledge',
    action: '打开网络知识库',
  },
]

const englishSteps = chineseSteps.map((item, index) => ({ ...item, ...tourText[index] }))

type OnboardingProps = { onComplete: () => void; onNavigate: (route: string) => void }

export default function Onboarding({ onComplete, onNavigate }: OnboardingProps) {
  const en = useLanguage() === 'en'
  const steps = en ? englishSteps : chineseSteps
  const [step, setStep] = useState(0)
  const dialogRef = useRef<HTMLElement>(null)
  const activeElement = document.activeElement
  const openerRef = useRef<HTMLElement | null>(
    activeElement instanceof HTMLElement && activeElement !== document.body ? activeElement : null,
  )
  const current = steps[step]
  const Icon = current.icon

  useEffect(() => {
    dialogRef.current?.querySelector<HTMLElement>('button')?.focus()
    const previousOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => {
      document.body.style.overflow = previousOverflow
      const opener = openerRef.current || document.getElementById('open-guide')
      window.setTimeout(() => {
        if (opener && document.contains(opener)) opener.focus({ preventScroll: true })
      }, 0)
    }
  }, [])

  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') onComplete()
      if (event.key === 'ArrowLeft' && step > 0) setStep((value) => value - 1)
      if (event.key === 'ArrowRight' && step < steps.length - 1) setStep((value) => value + 1)
      if (event.key === 'Tab' && dialogRef.current) {
        const focusable = Array.from(
          dialogRef.current.querySelectorAll<HTMLElement>('button:not([disabled])'),
        )
        if (!focusable.length) return
        const first = focusable[0]
        const last = focusable[focusable.length - 1]
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault()
          last.focus()
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault()
          first.focus()
        }
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [onComplete, step, steps])

  const last = step === steps.length - 1
  return (
    <div className="onboarding-backdrop" role="presentation">
      <section
        ref={dialogRef}
        className="onboarding-card"
        role="dialog"
        lang={en ? 'en' : 'zh-CN'}
        aria-label={en ? 'Getting started' : '新手指导'}
        aria-modal="true"
        aria-describedby="onboarding-detail"
      >
        <div className="onboarding-topline">
          <span className="onboarding-brand">
            <span>
              <Lightbulb />
            </span>
            Txt2Pcap Studio
          </span>
          <div className="guide-options">
            <button type="button" className="onboarding-skip" onClick={onComplete}>
              {en ? 'Skip tour' : '跳过指导'}
            </button>
            <button
              type="button"
              className="btn small"
              lang={en ? 'zh-CN' : 'en'}
              onClick={() => setLanguage(en ? 'zh' : 'en')}
            >
              {en ? '简体中文' : 'English'}
            </button>
          </div>
        </div>
        <div
          className="onboarding-progress"
          role="group"
          aria-label={
            en
              ? 'Step ' + (step + 1) + ' of ' + steps.length
              : '第 ' + (step + 1) + ' 步，共 ' + steps.length + ' 步'
          }
        >
          {steps.map((item, index) => (
            <button
              type="button"
              key={item.route}
              className={index === step ? 'active' : index < step ? 'done' : ''}
              aria-label={
                en ? 'Step ' + (index + 1) + ' · ' + item.title : '第 ' + (index + 1) + ' 步：' + item.title
              }
              aria-current={index === step ? 'step' : undefined}
              onClick={() => setStep(index)}
            />
          ))}
        </div>
        <div className="onboarding-content">
          <div className="onboarding-icon">
            <Icon />
          </div>
          <p className="onboarding-kicker" aria-live="polite">
            {en ? 'Getting started' : '快速上手'} · {step + 1} / {steps.length}
          </p>
          <h1 id="onboarding-title" aria-live="polite">
            {current.title}
          </h1>
          <p className="onboarding-description">{current.description}</p>
          <p id="onboarding-detail" className="onboarding-detail">
            {current.detail}
          </p>
        </div>
        <div className="onboarding-actions">
          <button
            type="button"
            className="btn onboarding-back"
            disabled={step === 0}
            onClick={() => setStep((value) => value - 1)}
          >
            <ChevronLeft /> {en ? 'Back' : '上一步'}
          </button>
          <div className="onboarding-actions-right">
            {current.route && (
              <button
                type="button"
                className="btn onboarding-module"
                onClick={() => onNavigate(current.route!)}
              >
                {current.action} <ArrowRight />
              </button>
            )}
            {last ? (
              <button type="button" className="btn primary" onClick={onComplete}>
                <Check /> {en ? 'Finish' : '开始使用'}
              </button>
            ) : (
              <button type="button" className="btn primary" onClick={() => setStep((value) => value + 1)}>
                {en ? 'Next' : '下一步'} <ChevronRight />
              </button>
            )}
          </div>
        </div>
        <p className="onboarding-hint">
          <Play size={14} />{' '}
          {en
            ? 'Use the left and right arrow keys to browse. Press Esc to close.'
            : '可以使用键盘左右方向键浏览，Esc 关闭指导'}
        </p>
      </section>
    </div>
  )
}
