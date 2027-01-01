import { useState } from 'react'
import { ChevronDown } from 'lucide-react'
import {
  captureProfiles,
  statusNames,
  valueText,
  type CaptureSummary,
  type CheckState,
  type Packet,
  type Report,
} from './model'
import { Status } from './ui'

const states: CheckState[] = ['failed', 'warning', 'passed', 'skipped']
interface Props {
  report: Report
  packets: Packet[]
  select: (index: number) => void
}

function CaptureFeatures({ summary }: { summary: CaptureSummary }) {
  const { profile, interval_us: gaps, duration_ms: duration, link_type: link } = summary
  const origin =
    summary.source === 'synthetic'
      ? '合成流量' + (profile ? ' · ' + captureProfiles[profile] : '')
      : '来源未知'
  return (
    <details className="disclosure">
      <summary>
        <strong>抓包特征</strong>
        <span>{origin}</span>
        <ChevronDown />
      </summary>
      <dl className="pairs">
        <div>
          <dt>链路类型</dt>
          <dd>{link === 'NULL' || link === 'LOOP' ? link + '（回环）' : (link ?? '未识别')}</dd>
        </div>
        <div>
          <dt>抓包时长</dt>
          <dd>{duration == null ? '无法计算' : duration + ' 毫秒'}</dd>
        </div>
        {gaps && (
          <div>
            <dt>包间隔（微秒）</dt>
            <dd>
              最短 {gaps.min} · 中位数 {gaps.median} · 最长 {gaps.max}
            </dd>
          </div>
        )}
        {summary.ipv4_packets > 0 && (
          <div>
            <dt>IPv4 标识</dt>
            <dd>
              {summary.ipv4_packets} 个包，{summary.ipv4_id_unique} 个不同 ID
            </dd>
          </div>
        )}
        {summary.tcp_mss.length > 0 && (
          <div>
            <dt>TCP SYN 声明的 MSS</dt>
            <dd>{summary.tcp_mss.join('、')} 字节</dd>
          </div>
        )}
        {link === 'Ethernet' && (
          <div>
            <dt>不足 60 字节的帧</dt>
            <dd>{summary.short_ethernet_frames} 个</dd>
          </div>
        )}
        <div>
          <dt>超过 1500 字节的 IP 包</dt>
          <dd>{summary.over_mtu_packets} 个</dd>
        </div>
        {summary.notes.length > 0 && (
          <div>
            <dt>如何解读</dt>
            <dd className="stack">
              {summary.notes.map((note) => (
                <p key={note}>{note}</p>
              ))}
            </dd>
          </div>
        )}
      </dl>
    </details>
  )
}

export default function ReportView({ report, packets, select }: Props) {
  const available = new Set(packets.map((packet) => packet.index))
  const [filter, setFilter] = useState<CheckState | ''>('')
  const [limit, setLimit] = useState(40)
  const missing = report.checks.filter(
    (c) => c.status === 'skipped' && (c.field !== 'tshark' || report.tshark.requested),
  )
  const checks = report.checks
    .filter((check) => !filter || check.status === filter)
    .sort((a, b) => states.indexOf(a.status) - states.indexOf(b.status))
  const issue =
    report.checks.find((c) => c.status === 'failed') ||
    report.checks.find((c) => c.status === 'warning') ||
    missing[0]
  const bad = report.counts.failed > 0 || !report.passed
  const partial = report.semantic_status === 'partial'
  const result = bad
    ? report.packet_count
      ? '文件已读入，但有检查失败'
      : '文件未能读出有效报文'
    : partial
      ? '可以查看已解析的内容，部分协议尚未核实'
      : report.counts.warning
        ? '可以打开，建议复核警告'
        : '文件已读入，已执行的检查通过'
  const tshark = report.tshark
  return (
    <div className="panel-body stack">
      <div
        className="verdict"
        data-tone={bad ? 'bad' : partial || report.counts.warning ? 'partial' : 'good'}
      >
        <strong>{result}</strong>
        {issue && (
          <p>
            {issue.packet ? '第 ' + issue.packet + ' 包 · ' : ''}
            {issue.message || issue.field}
          </p>
        )}
        {issue?.suggestion && <p>{issue.suggestion}</p>}
        {issue?.packet && available.has(issue.packet) && (
          <button type="button" className="link" onClick={() => select(issue.packet!)}>
            检查原包 #{issue.packet}
          </button>
        )}
        <small>
          {tshark?.requested
            ? tshark.exit_code === 0
              ? tshark.mismatch_count
                ? 'TShark 已读取，存在字段差异'
                : 'TShark 已读取，请结合协议检查范围判断'
              : 'TShark 未完成外部复核'
            : '本次未请求 TShark 外部复核'}{' '}
          · {report.capture_summary?.source === 'synthetic' ? '离线合成样本' : '文件来源未核实'}
        </small>
      </div>
      <div className="row">
        <strong>校验结果</strong>
        {report.semantic_status === 'partial' ? (
          <span className="partial-note">部分检查</span>
        ) : (
          <Status value={report.status} />
        )}
        <span className="muted">{report.packet_count} 个数据包</span>
      </div>
      {!!report.sensitive_categories?.length && (
        <p className="scope-note">
          发现可能敏感的内容（{report.sensitive_categories.join('、')}）。对外分享请使用分享摘要。
        </p>
      )}
      {missing.length > 0 && (
        <div className="scope-note coverage-note">
          <strong>未完成的检查</strong>
          {missing.slice(0, 3).map((c, i) => (
            <div key={i}>
              {c.packet && available.has(c.packet) && (
                <button type="button" className="link" onClick={() => select(c.packet!)}>
                  定位 #{c.packet}
                </button>
              )}{' '}
              {c.message}
            </div>
          ))}
          {missing.length > 3 && (
            <button
              type="button"
              className="link"
              onClick={() => {
                setFilter('skipped')
                setLimit(40)
              }}
            >
              查看全部未检查项
            </button>
          )}
        </div>
      )}
      <div className="row report-filters">
        {states.map((key) => (
          <button
            type="button"
            key={key}
            className="btn small"
            aria-pressed={filter === key}
            onClick={() => {
              setFilter(filter === key ? '' : key)
              setLimit(40)
            }}
          >
            {statusNames[key]} {report.counts[key]}
          </button>
        ))}
      </div>
      <p className="muted">
        通过的检查按规则展示首个样本。{packets.length > 0 && '点击带下划线的包号可查看对应字段。'}
      </p>
      {report.wire_status && report.semantic_status && (
        <div className="row">
          <strong>{report.format?.toUpperCase()}</strong>
          <span>报文结构 {statusNames[report.wire_status]}</span>
          <span>
            协议语义 {report.semantic_status === 'partial' ? '部分检查' : statusNames[report.semantic_status]}
          </span>
        </div>
      )}
      {!!report.scope_warnings?.length && (
        <div className="scope-note" role="status">
          {report.scope_warnings.map((note) => (
            <p key={note}>{note}</p>
          ))}
        </div>
      )}
      {!!report.external_mismatches?.length && (
        <div className="error" role="alert">
          TShark 字段差异 {Number(report.tshark.mismatch_count ?? report.external_mismatches.length)}{' '}
          项，请查看失败的检查项。
        </div>
      )}
      {report.capture_summary && <CaptureFeatures summary={report.capture_summary} />}
      <div className="report-checks">
        {checks.slice(0, limit).map((row, i) => (
          <article className="report-check" key={row.field + '-' + i}>
            <div className="row">
              <Status value={row.status} />
              {row.packet && available.has(row.packet) ? (
                <button type="button" className="link" onClick={() => select(row.packet!)}>
                  #{row.packet}
                </button>
              ) : (
                <span className="muted">{row.packet ? '#' + row.packet : '文件'}</span>
              )}
              <code>{row.field}</code>
            </div>
            {row.status !== 'passed' && <p>{row.message}</p>}
            <div className="muted">
              期望 {valueText(row.expected)}　实际 {valueText(row.actual)}
            </div>
            {row.suggestion && <p>建议 {row.suggestion}</p>}
          </article>
        ))}
        {!checks.length && <div className="empty">此分类暂无检查项</div>}
        {checks.length > limit && (
          <button type="button" className="btn small more" onClick={() => setLimit(limit + 40)}>
            显示更多
          </button>
        )}
      </div>
      <details className="disclosure">
        <summary>
          tshark 运行信息
          <ChevronDown />
        </summary>
        <pre>{JSON.stringify(report.tshark, null, 2)}</pre>
      </details>
    </div>
  )
}
