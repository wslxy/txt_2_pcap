import { useState } from 'react'
import { ChevronDown } from 'lucide-react'
import { statusNames, valueText, type CheckState, type Packet, type Report } from './model'
import { Status } from './ui'

const states: CheckState[] = ['failed', 'warning', 'passed', 'skipped']
interface Props {
  report: Report
  packets: Packet[]
  select: (index: number) => void
}

export default function ReportView({ report, packets, select }: Props) {
  const available = new Set(packets.map((packet) => packet.index))
  const [filter, setFilter] = useState<CheckState | ''>('')
  const [limit, setLimit] = useState(40)
  const checks = report.checks
    .filter((check) => !filter || check.status === filter)
    .sort((a, b) => states.indexOf(a.status) - states.indexOf(b.status))
  return (
    <div className="panel-body stack">
      <div className="row">
        <strong>校验结果</strong>
        <Status value={report.status} />
        <span className="muted">{report.packet_count} 个数据包</span>
      </div>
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
