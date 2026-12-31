import { useState, type FormEvent } from 'react'
import type { Scenario } from './model'
import { Failure, Modal } from './ui'
import { formatHttp, httpChanges, utf8Size } from './builderHttp'

type Lines = 'LF' | 'CRLF'

function message(text: string) {
  const separator = /\r\n\r\n|\n\n|\r\r/.exec(text)
  const body = separator ? text.slice(separator.index + separator[0].length) : ''
  const lines: Lines = body.includes('\r\n') ? 'CRLF' : 'LF'
  return { text, lines }
}

function withLines(value: ReturnType<typeof message>) {
  const separator = /\r\n\r\n|\n\n|\r\r/.exec(value.text)
  if (!separator) return value.text
  const body = value.text.slice(separator.index + separator[0].length)
  const ending = value.lines === 'CRLF' ? '\r\n' : '\n'
  return value.text.slice(0, separator.index) + '\n\n' + body.replace(/\r\n?|\n/g, ending)
}

function MessageBox({
  label,
  value,
  change,
}: {
  label: string
  value: ReturnType<typeof message>
  change: (input: ReturnType<typeof message>) => void
}) {
  const text = withLines(value)
  const delimiter = /\r\n\r\n|\n\n/.exec(text)
  const size = delimiter ? utf8Size(text.slice(delimiter.index + delimiter[0].length)) : 0
  return (
    <section className="builder-raw-message">
      <label className="field">
        {label}
        <textarea
          aria-label={label}
          className="mono"
          value={value.text}
          spellCheck={false}
          autoComplete="off"
          autoCapitalize="none"
          rows={10}
          onPaste={(event) => {
            const el = event.currentTarget
            if (el.selectionStart === 0 && el.selectionEnd === el.value.length) {
              const pasted = event.clipboardData.getData('text/plain')
              if (pasted) {
                event.preventDefault()
                change(message(pasted))
              }
            }
          }}
          onChange={(e) => change({ ...value, text: e.target.value })}
        />
      </label>
      <div className="row">
        <small className="muted">正文 UTF-8 · {size} 字节</small>
        <label>
          正文换行
          <select
            aria-label={label + '正文换行'}
            value={value.lines}
            onChange={(e) => change({ ...value, lines: e.target.value as Lines })}
          >
            <option value="LF">LF</option>
            <option value="CRLF">CRLF</option>
          </select>
        </label>
      </div>
    </section>
  )
}

export default function BuilderRawHttp({
  spec,
  apply,
  close,
}: {
  spec: Scenario
  apply: (next: Partial<Scenario>) => void
  close: () => void
}) {
  const [request, setRequest] = useState(() => message(formatHttp(spec, false)))
  const [response, setResponse] = useState(() => message(formatHttp(spec, true)))
  const [auto, setAuto] = useState(spec.auto_content_length)
  const [error, setError] = useState<Error>()
  function submit(event: FormEvent) {
    event.preventDefault()
    try {
      const originalReq = message(formatHttp(spec, false))
      const originalRes = message(formatHttp(spec, true))
      const patch = httpChanges(
        spec,
        request.text === originalReq.text && request.lines === originalReq.lines
          ? originalReq.text
          : withLines(request),
        response.text === originalRes.text && response.lines === originalRes.lines
          ? originalRes.text
          : withLines(response),
        auto,
      )
      if (Object.keys(patch).length) apply(patch)
      close()
    } catch (reason) {
      setError(reason as Error)
    }
  }
  return (
    <Modal title="原始 HTTP" close={close}>
      <form className="stack builder-raw" onSubmit={submit} onChange={() => setError(undefined)}>
        <p>
          用空行分隔首部与正文。仅编辑首轮，保留网络配置、后续轮次和专家修改。Host
          指定的端口会同步到目标端口。
        </p>
        <div className="builder-raw-pair">
          <MessageBox label="原始请求" value={request} change={setRequest} />
          <MessageBox label="原始响应" value={response} change={setResponse} />
        </div>
        <label className="check-row">
          <input
            type="checkbox"
            checked={auto}
            disabled={!!spec.exchanges.length}
            onChange={(e) => setAuto(e.target.checked)}
          />
          自动计算 Content-Length{spec.exchanges.length > 0 && '（多轮会话必须开启）'}
        </label>
        <div className="scope-note">
          <p>请求头或正文可能含敏感信息，生成后将保存在本机。请使用测试数据。</p>
          <p>仅离线解析，不访问 URL。应用后请在时间线核对实际报文。</p>
        </div>
        <Failure error={error} />
        <div className="row end">
          <button type="button" className="btn" onClick={close}>
            取消
          </button>
          <button type="submit" className="btn primary">
            应用到表单
          </button>
        </div>
      </form>
    </Modal>
  )
}
