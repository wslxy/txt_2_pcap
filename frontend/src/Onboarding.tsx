import { useEffect, useState } from 'react'
import { ArrowRight, BookOpen, Check, ChevronLeft, ChevronRight, Files, Folder, Layers, Lightbulb, Play, ShieldCheck, SlidersHorizontal } from 'lucide-react'

export const ONBOARDING_STORAGE_KEY = 'studio.onboarding.v1'

type OnboardingStep = {
  title: string
  description: string
  detail: string
  icon: typeof Lightbulb
  route?: string
  action?: string
}

const steps: OnboardingStep[] = [
  { title: '欢迎来到 Txt2Pcap Studio', description: '这是一个本机离线的网络报文构造与 PCAP 验证工作台。', detail: '你可以从模板开始，也可以逐字段构造 TCP、UDP、ICMP、HTTP、DNS、ARP、MQTT 和 Modbus TCP 报文。所有生成内容都会重新从磁盘读取并验证。', icon: Lightbulb },
  { title: '先建立一个项目', description: '项目保存默认网络参数、模板和任务历史。', detail: '在项目管理中设置标签、描述、客户端和服务端地址。项目可以导出为 ZIP，也可以在另一台本机环境中导入恢复。', icon: Folder, route: '/projects', action: '打开项目管理' },
  { title: '从预制模板开始', description: '模板中心提供常见网络场景，适合快速学习和生成样本。', detail: '选择 HTTP GET、DNS、Ping、TCP 握手或 Modbus TCP 等模板，复制后可以保存为项目自己的版本。', icon: Layers, route: '/templates', action: '打开模板中心' },
  { title: '手动构造和逐包编辑', description: '构造器会实时预览包时间线和协议字段。', detail: '自动模式会计算 Seq、Ack、Content-Length 和时间戳。切换到专家模式后，可以修改某一个包的 TTL、端口、Flags、序列号或原始载荷。', icon: SlidersHorizontal, route: '/builder', action: '打开手动构造' },
  { title: '批量制作测试集合', description: '批量页面支持 CSV、JSONL 和参数矩阵。', detail: '先预览检查输入，再开始生成。每条记录会单独回读验证，任务支持暂停、继续、取消、重试和整批 ZIP 下载。', icon: Files, route: '/batch', action: '打开批量制作' },
  { title: '验证已有 PCAP', description: '把刚生成的文件或已有抓包拖入验证中心。', detail: '验证器会检查 PCAP 头、帧长度、IP、TCP、UDP、HTTP、Seq/Ack、校验和、重组及时间顺序。检测到 TShark 时，还可以启用增强校验。', icon: ShieldCheck, route: '/validate', action: '打开 PCAP 验证' },
  { title: '在任务中心追踪结果', description: '任务中心保存每次生成、验证和批量制作的结果。', detail: '这里可以查看配置快照、随机种子、引擎版本、日志、PCAP、JSON 报告和 Markdown 报告。固定配置后可以重新生成可比较的文件。', icon: Check, route: '/tasks', action: '打开任务中心' },
  { title: '边学边构造', description: '网络知识库用交互实验解释抓包字段。', detail: '可以分步播放 TCP 握手和 HTTP 交互，计算 Seq/Ack、划分 IPv4 子网、转换 HEX/ASCII、检查 HTTP Header 和生成 Wireshark 过滤器。', icon: BookOpen, route: '/knowledge', action: '打开网络知识库' },
]

type OnboardingProps = { open: boolean; onComplete: () => void; onNavigate: (route: string) => void }

export default function Onboarding({ open, onComplete, onNavigate }: OnboardingProps) {
  const [step, setStep] = useState(0)
  const current = steps[step]
  const Icon = current.icon

  useEffect(() => {
    if (!open) return
    const previousOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => { document.body.style.overflow = previousOverflow }
  }, [open])

  useEffect(() => {
    if (!open) return
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') onComplete()
      if (event.key === 'ArrowLeft' && step > 0) setStep((value) => value - 1)
      if (event.key === 'ArrowRight' && step < steps.length - 1) setStep((value) => value + 1)
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [onComplete, open, step])

  if (!open) return null
  const last = step === steps.length - 1
  return (
    <div className="onboarding-backdrop" role="presentation">
      <section className="onboarding-card" role="dialog" aria-label="新手指导" aria-modal="true" aria-describedby="onboarding-detail">
        <div className="onboarding-topline">
          <span className="onboarding-brand"><span><Lightbulb /></span>Txt2Pcap Studio</span>
          <button type="button" className="onboarding-skip" onClick={onComplete}>跳过指导</button>
        </div>
        <div className="onboarding-progress" aria-label={'第 ' + (step + 1) + ' 步，共 ' + steps.length + ' 步'}>
          {steps.map((item, index) => <button type="button" key={item.title} className={index === step ? 'active' : index < step ? 'done' : ''} aria-label={'第 ' + (index + 1) + ' 步：' + item.title} aria-current={index === step ? 'step' : undefined} onClick={() => setStep(index)} />)}
        </div>
        <div className="onboarding-content">
          <div className="onboarding-icon"><Icon /></div>
          <p className="onboarding-kicker">快速上手 · {step + 1} / {steps.length}</p>
          <h1 id="onboarding-title">{current.title}</h1>
          <p className="onboarding-description">{current.description}</p>
          <p id="onboarding-detail" className="onboarding-detail">{current.detail}</p>
        </div>
        <div className="onboarding-actions">
          <button type="button" className="btn onboarding-back" disabled={step === 0} onClick={() => setStep((value) => value - 1)}><ChevronLeft /> 上一步</button>
          <div className="onboarding-actions-right">
            {current.route && <button type="button" className="btn onboarding-module" onClick={() => onNavigate(current.route!)}>{current.action} <ArrowRight /></button>}
            {last ? <button type="button" className="btn primary" onClick={onComplete}><Check /> 开始使用</button> : <button type="button" className="btn primary" onClick={() => setStep((value) => value + 1)}>下一步 <ChevronRight /></button>}
          </div>
        </div>
        <p className="onboarding-hint"><Play size={14} /> 可以使用键盘左右方向键浏览，Esc 关闭指导</p>
      </section>
    </div>
  )
}
