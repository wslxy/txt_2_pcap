import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Check, Download, ArrowRight, Play } from 'lucide-react'
import { ApiError, apiUrl, request } from './api'
import { defaults, type Packet, type Scenario, type TaskDetail } from './model'
import { Failure, saveDownload } from './ui'
import { useCaptureJob } from './useCaptureJob'
import Timeline from './Timeline'
import { useLanguage } from './language'
import { lessonText } from './guideText'

const lessons = [
  {
    key: 'http',
    title: 'HTTP 访问',
    example: '/welcome',
    label: '请求路径',
    packet: 4,
    action: '在握手完成后，客户端把哪个路径发给了服务端？',
  },
  {
    key: 'dns',
    title: 'DNS 解析',
    example: 'learn.example.test',
    label: '查询域名',
    packet: 2,
    action: '响应中返回的地址是什么？',
  },
  {
    key: 'icmp',
    title: 'Ping 回显',
    example: 'hello',
    label: '回显正文',
    packet: 2,
    action: '请求和应答的载荷有多长？',
  },
] as const

function LabPackets({ task, initial }: { task: TaskDetail; initial: number }) {
  const [index, setIndex] = useState(initial)
  const packet = useQuery({
    queryKey: ['packet', task.id, index],
    queryFn: ({ signal }) => request<Packet>('/tasks/' + task.id + '/packets/' + index, { signal }),
    gcTime: 30000,
  })
  const row = packet.data
  return (
    <section className="panel panel-body stack lesson-inspector">
      <div className="row">
        <h2>Packets</h2>
        <Link className="link" to={'/tasks/' + task.id + '?packet=' + index}>
          Full report (Chinese) <ArrowRight />
        </Link>
      </div>
      <div className="row" role="group" aria-label="Select a packet">
        {task.packets.map((p) => (
          <button
            key={p.index}
            type="button"
            aria-label={'Choose packet ' + p.index}
            aria-pressed={index === p.index}
            className={'btn small' + (index === p.index ? ' primary' : '')}
            onClick={() => setIndex(p.index)}
          >
            #{p.index} {p.protocol}
          </button>
        ))}
      </div>
      {packet.isPending && <p role="status">Reading packet…</p>}
      {packet.isError && (
        <p role="alert">
          Could not read this packet.{' '}
          <button className="link" type="button" onClick={() => packet.refetch()}>
            Try again
          </button>
        </p>
      )}
      {row && (
        <>
          <p aria-live="polite">
            Packet {row.index} · {row.protocol} {row.flags} · {row.src} → {row.dst} · {row.length} bytes
          </p>
          <details className="disclosure" open>
            <summary>Protocol fields</summary>
            <pre className="panel-body">{JSON.stringify(row.layers, null, 2)}</pre>
          </details>
          <details className="disclosure">
            <summary>HEX and ASCII</summary>
            <pre className="panel-body">
              {row.hex}
              {'\n\n'}
              {row.ascii}
            </pre>
          </details>
        </>
      )}
    </section>
  )
}

export default function FirstCapture({ projectId }: { projectId: string }) {
  const en = useLanguage() === 'en'
  const [lesson, setLesson] = useState<number>(0)
  const lab = lessons[lesson]
  const copy = lessonText[lab.key]
  const [value, setValue] = useState<string>(lab.example)
  const [inspected, setInspected] = useState(false)
  const [sent, setSent] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<Error>()
  const job = useCaptureJob((spec: Scenario) =>
    request<TaskDetail>('/jobs', {
      method: 'POST',
      body: JSON.stringify({
        name: en ? 'First capture · ' + copy.title : '入门实验 · ' + lab.title,
        project_id: projectId,
        scenario: spec,
      }),
    }),
  )
  const task = job.data
  const complete = task?.status === 'success' && !!task.downloads.pcap
  const disabled = busy || job.isPending
  const valid = !!value.trim() && (lab.key !== 'http' || /^\/[^\s]*$/.test(value))
  function reset(input: string) {
    setValue(input)
    setInspected(false)
    setSent(false)
    job.reset()
    setError(undefined)
  }
  function start() {
    const scenario = {
      ...defaults,
      protocol: lab.key,
      host: 'example.test',
      url: lab.key === 'http' ? value : '/',
      dns_name: lab.key === 'dns' ? value : 'example.test',
      dns_answer: '192.0.2.15',
      request_body: lab.key === 'icmp' ? value : '',
      response_body: lab.key === 'http' ? (en ? 'Welcome to Studio' : '欢迎使用 Studio') : '',
    }
    job.mutate(scenario)
  }
  async function download() {
    if (!task || !complete || busy) return
    setBusy(true)
    setError(undefined)
    try {
      const response = await fetch(apiUrl(task.downloads.pcap), { signal: AbortSignal.timeout(45000) })
      await saveDownload(response, 'lesson.pcap')
      setSent(true)
    } catch (e) {
      setError(e instanceof Error ? e : new Error('下载失败'))
    } finally {
      setBusy(false)
    }
  }
  const answer = en
    ? copy.answer(value)
    : lab.key === 'http'
      ? '第 1–3 包完成 TCP 握手。第 4 包发送 GET ' + value + '，第 6 包是示例响应 200 OK，最后三包关闭连接。'
      : lab.key === 'dns'
        ? '第 1 包询问 ' + value + ' 的地址，第 2 包返回示例地址 192.0.2.15。这里没有向外部 DNS 发起请求。'
        : '回显请求和应答应原样带回 ' +
          new TextEncoder().encode(value).length +
          ' 字节。对照两包的方向、类型和 HEX 内容。'
  const stages = en
    ? ['Edit the example', 'Generate', 'Inspect packet ' + lab.packet, 'Download']
    : ['填写示例', '生成文件', '查看第 ' + lab.packet + ' 包', '保存到本机']
  const failure = error || job.error || task?.error_message
  const code = failure instanceof ApiError ? failure.code : task?.error_code
  return (
    <div className="page lab-first" lang={en ? 'en' : 'zh-CN'}>
      <header className="page-header">
        <h1>{en ? 'Your first capture in 60 seconds' : '60 秒入门实验'}</h1>
        <Link className="link" to="/knowledge">
          {en ? 'Explore protocols' : '了解原理'} <ArrowRight />
        </Link>
      </header>
      <div className="segments row" role="group" aria-label={en ? 'Choose a lab' : '选择实验'}>
        {lessons.map((l, i) => (
          <button
            type="button"
            key={l.key}
            disabled={disabled}
            aria-pressed={i === lesson}
            onClick={() => {
              setLesson(i)
              reset(l.example)
            }}
          >
            {en ? lessonText[l.key].title : l.title}
          </button>
        ))}
      </div>
      <div className="panel panel-body stack">
        <div className="lesson-steps">
          {stages.map((t, i) => {
            const done = [valid, complete, inspected, sent][i]
            return (
              <div key={t} data-done={!!done}>
                <b>{done ? <Check size={17} /> : i + 1}</b>
                {t}
              </div>
            )
          })}
        </div>
        <p>
          {en
            ? 'Change one field and inspect the generated packets. Studio saves this example in the current project on this device. It never contacts the target. Use sample data only.'
            : '修改一个字段，跟着提示检查生成的真实文件。示例仅在本机生成，不访问目标。实验会保存在当前项目的任务历史中。'}
        </p>
        <div className="row lesson-run">
          <label className="field">
            {en ? copy.label : lab.label}
            <input
              disabled={disabled}
              value={value}
              maxLength={lab.key === 'dns' ? 253 : 160}
              onChange={(e) => reset(e.target.value)}
            />
          </label>
          <button
            type="button"
            className="btn primary"
            disabled={!valid || disabled || !!complete}
            onClick={start}
          >
            <Play />
            {en ? (job.isPending ? 'Generating…' : 'Generate capture') : '生成实验抓包'}
          </button>
        </div>
        {!valid && (
          <p className="partial-note">
            {en
              ? lab.key === 'http'
                ? 'Enter a path starting with / and no spaces.'
                : 'Enter a value to continue.'
              : lab.key === 'http'
                ? '输入以 / 开头、不含空格的路径。'
                : '此项不能为空。'}
          </p>
        )}
        {en && failure ? (
          <p role="alert">
            {error
              ? 'Download failed. Try downloading the capture again.'
              : code === 'LOW_DISK_SPACE'
                ? 'Free up space on this device and try again.'
                : code === 'OFFLINE' || code === 'TIMEOUT'
                  ? 'Could not reach Studio. Check task history before trying again.'
                  : 'Could not finish the lab. Check your input and the task report.'}
            {code && <code> ({code})</code>}
          </p>
        ) : (
          <Failure error={failure} />
        )}
        {complete && (
          <>
            <strong>
              {en
                ? task.packet_count + ' packets read back · ' + copy.action
                : task.packet_count + ' 个包已回读 · ' + lab.action}
            </strong>
            <div className="row">
              <button type="button" className="btn" onClick={() => setInspected(true)}>
                {en ? 'Inspect packet ' + lab.packet : '查看第 ' + lab.packet + ' 包'}
              </button>
              <button
                type="button"
                className="btn primary"
                onClick={download}
                disabled={!inspected || disabled}
              >
                <Download />
                {en ? 'Download PCAP' : '下载实验 PCAP'}
              </button>
              <Link className="link" to="/builder" state={{ taskId: task.id, projectId }}>
                {en ? 'Open in builder' : '继续编辑'} <ArrowRight />
              </Link>
            </div>
            {inspected && <p className="scope-note">{answer}</p>}
            {sent && (
              <p role="status">
                {en ? (
                  <>
                    Lab complete. Open the file from your browser’s downloads in Wireshark. Use{' '}
                    <code>{lab.key}</code> as the display filter.
                  </>
                ) : (
                  <>
                    实验完成。请在浏览器下载列表中找到文件，用 Wireshark 打开，输入过滤器{' '}
                    <code>{lab.key}</code> 查看。
                  </>
                )}
              </p>
            )}
          </>
        )}
      </div>
      {inspected &&
        task?.report &&
        (en ? (
          <LabPackets key={task.id} task={task} initial={lab.packet} />
        ) : (
          <Timeline initialPacket={lab.packet} taskId={task.id} packets={task.packets} report={task.report} />
        ))}
    </div>
  )
}
