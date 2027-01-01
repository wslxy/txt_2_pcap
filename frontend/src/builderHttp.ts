import type { Scenario } from './model'

const requestLine = /^([!#$%&'*+.^_~|`0-9A-Za-z-]+) ([^\s\0]+) (HTTP\/1\.[01])$/
const responseLine = /^(HTTP\/1\.[01]) ([1-5][0-9]{2})(?: [^\r\n\0]*)?$/
const hostHeader = /^host:/i
const lengthHeader = /^content-length:/i

export function utf8Size(value: string) {
  return new TextEncoder().encode(value).length
}

// Browsers expose textarea values with LF. Preserve CRLF for an existing CRLF body.
export function editBody(previous: string, value: string) {
  return previous.includes('\r\n') && !previous.replaceAll('\r\n', '').includes('\n')
    ? value.replace(/\r?\n/g, '\r\n')
    : value
}

function splitMessage(text: string, label: string) {
  const separator = /\r\n\r\n|\n\n|\r\r/.exec(text)
  const header = separator ? text.slice(0, separator.index) : text.replace(/[\r\n]+$/, '')
  const body = separator ? text.slice(separator.index + separator[0].length) : ''
  const [line, ...headers] = header.split(/\r\n?|\n/)
  if (utf8Size(header) > 65535) throw new Error(label + '头超过 65535 字节。')
  if (utf8Size(body) > 262144) throw new Error(label + '体超过 262144 字节。')
  const bad = headers.findIndex((h) => !/^[!#$%&'*+.^_~|\x600-9A-Za-z-]+:[^\0]*$/.test(h))
  if (bad !== -1) throw new Error(label + '第 ' + (bad + 2) + ' 行格式有误，请用空行分隔首部与正文。')
  return { line, headers, body }
}

// Keep custom start lines editable from the form. An explicit line overrides
// the corresponding method, URL or status in the Python HTTP encoder.
export function updateRequestLine(spec: Scenario, patch: Partial<Pick<Scenario, 'method' | 'url'>>) {
  const [first, ...headers] = spec.request_headers.split(/\r\n?|\n/)
  const match = / (HTTP\/1\.[01])$/.exec(first)
  if (!match) return patch
  const line = [patch.method ?? spec.method, patch.url ?? spec.url, match[1]].join(' ')
  return { ...patch, request_headers: [line, ...headers].join('\n') }
}

export function updateStatus(spec: Scenario, status: number | null) {
  const [first, ...headers] = spec.response_headers.split(/\r\n?|\n/)
  const match = /^(HTTP\/1\.[01]) (\d*)(?: .*)?$/.exec(first)
  if (!match || status === Number(match[2])) return { response_status: status! }
  if (match[1] === 'HTTP/1.0') headers.unshift(match[1] + ' ' + (status ?? ''))
  return { response_status: status!, response_headers: headers.join('\n') }
}

export function parseHttp(request: string, response: string, auto: boolean): Partial<Scenario> {
  const hasRequest = !!request.trim()
  const hasResponse = !!response.trim()
  if (!hasRequest && !hasResponse) throw new Error('至少提供一条 HTTP 请求或响应。')
  const req = splitMessage(request, '请求')
  const res = splitMessage(response, '响应')
  const start = requestLine.exec(req.line)
  if (hasRequest && !start) throw new Error('请求首行应包含方法、路径与 HTTP/1.0 或 HTTP/1.1。')
  const status = responseLine.exec(res.line)
  if (hasResponse && !status) throw new Error('响应首行应包含 HTTP 版本和 100 至 599 的状态码。')
  const hosts = req.headers.filter((h) => hostHeader.test(h))
  const host = hosts[0]?.slice(5).trim() || ''
  if (hasRequest && (hosts.length !== 1 || !host)) throw new Error('请求中应填写一个非空的 Host 字段。')
  const authority = /^(?:\[[^\]\s]+\]|[^:\s\[\]]+)(?::([0-9]{1,5}))?$/.exec(host)
  if (hasRequest && (!authority || (authority[1] && (+authority[1] < 1 || +authority[1] > 65535)))) {
    throw new Error('Host 格式有误，IPv6 请使用方括号，端口范围为 1 至 65535。')
  }
  const code = status ? Number(status[2]) : 200
  if (auto && res.body && (code < 200 || code === 204 || code === 304)) {
    throw new Error('该响应状态码不允许正文，请清空响应体后再应用。')
  }
  if (
    auto &&
    [req, res].some(
      ({ headers, body }) =>
        headers.some((h) => /^transfer-encoding:\s*chunked\s*$/i.test(h)) &&
        /^[0-9a-f]+(?:;[^\r\n]*)?\r?\n/i.test(body),
    )
  ) {
    throw new Error('检测到已经分块的正文。请使用 CRLF 换行并关闭自动长度，或只粘贴分块前的正文。')
  }
  function keepHeader(header: string) {
    return !auto || !lengthHeader.test(header)
  }
  const fields = req.headers.filter((h) => !hostHeader.test(h) && keepHeader(h))
  if (start?.[3] === 'HTTP/1.0') fields.unshift(req.line)
  return {
    http_mode: !hasRequest ? 'response' : !hasResponse ? 'request' : 'pair',
    method: start?.[1] ?? 'GET',
    url: start?.[2] ?? '/',
    host,
    ...(authority?.[1] ? { server_port: Number(authority[1]) } : {}),
    request_headers: fields.join('\n'),
    request_body: req.body,
    response_status: code,
    response_headers: hasResponse ? [res.line, ...res.headers.filter(keepHeader)].join('\n') : '',
    response_body: res.body,
    auto_content_length: auto,
  }
}

export function formatHttp(spec: Scenario, response: boolean) {
  if (spec.http_mode === (response ? 'request' : 'response')) return ''
  const rawHeaders = response ? spec.response_headers : spec.request_headers
  const body = response ? spec.response_body : spec.request_body
  const headers = rawHeaders.trim() ? rawHeaders.trim().split(/\r\n?|\n/) : []
  const explicit = (response ? responseLine : requestLine).test(headers[0] || '')
  const first = explicit
    ? headers.shift()!
    : response
      ? 'HTTP/1.1 ' + spec.response_status + (spec.response_status === 200 ? ' OK' : '')
      : spec.method + ' ' + spec.url + ' HTTP/1.1'
  if (!response && !headers.some((h) => hostHeader.test(h))) {
    const ip = spec.server_ip.includes(':') ? '[' + spec.server_ip + ']' : spec.server_ip
    const port = spec.server_port && spec.server_port !== 80 ? ':' + spec.server_port : ''
    headers.unshift('Host: ' + (spec.host || ip + port))
  }
  const fields = [first, ...headers]
  if (spec.auto_content_length) {
    const hadLength = headers.some((h) => lengthHeader.test(h))
    const transfer = headers.some((h) => /^transfer-encoding:/i.test(h))
    const status = Number(responseLine.exec(first)?.[2])
    const empty = response && (status < 200 || status === 204 || status === 304)
    const needsLength = response || body || hadLength || /^(POST|PUT|PATCH) /.test(first)
    for (let i = fields.length - 1; i > 0; i--) {
      if (lengthHeader.test(fields[i])) fields.splice(i, 1)
    }
    if (needsLength && !transfer && !empty) fields.push('Content-Length: ' + utf8Size(body))
  }
  return fields.join('\n') + '\n\n' + body
}

// Formatting adds implicit headers and a presentation-only response line. Merely
// opening this editor must not freeze those defaults into the next wire capture.
export function httpChanges(spec: Scenario, request: string, response: string, auto: boolean) {
  const priorReq = formatHttp(spec, false)
  const priorRes = formatHttp(spec, true)
  const [oldReq, oldRes, newReq, newRes] = [priorReq, priorRes, request, response].map((text, i) =>
    splitMessage(text, i % 2 ? '响应' : '请求'),
  )
  const changedLengthMode = auto !== spec.auto_content_length
  const patch: Partial<Scenario> = {}
  const parsed = parseHttp(request, response, auto)
  if (parsed.http_mode !== spec.http_mode) {
    if (spec.exchanges.length || spec.http_pipelining)
      throw new Error('多轮会话需要双向消息。请先移除附加轮次，再使用单向 HTTP。')
    if (spec.overrides.length) throw new Error('切换消息方向会改变包号，请先清空逐包编辑。')
    patch.http_mode = parsed.http_mode
    if (parsed.http_mode === 'request')
      Object.assign(patch, { response_headers: '', response_body: '', response_status: 200 })
    if (parsed.http_mode === 'response')
      Object.assign(patch, { request_headers: '', request_body: '', method: 'GET', url: '/', host: '' })
  }
  if (changedLengthMode) patch.auto_content_length = auto
  if (oldReq.body !== newReq.body) patch.request_body = parsed.request_body
  if (oldRes.body !== newRes.body) patch.response_body = parsed.response_body
  const oldHost = oldReq.headers
    .find((h) => hostHeader.test(h))
    ?.slice(5)
    .trim()
  if (parsed.http_mode !== 'response' && oldHost !== parsed.host) {
    patch.host = parsed.host
    if (parsed.server_port) patch.server_port = parsed.server_port
    else if (spec.server_port && oldHost?.endsWith(':' + spec.server_port)) patch.server_port = null
  }
  if (oldReq.line !== newReq.line) {
    patch.method = parsed.method
    patch.url = parsed.url
  }
  if (
    changedLengthMode ||
    oldReq.line !== newReq.line ||
    oldReq.headers.join('\n') !== newReq.headers.join('\n')
  ) {
    patch.request_headers = parsed.request_headers
    if (oldHost === parsed.host && /(^|\n)host:/i.test(spec.request_headers)) patch.host = parsed.host
  }
  if (oldRes.line !== newRes.line) patch.response_status = parsed.response_status
  if (
    changedLengthMode ||
    oldRes.line !== newRes.line ||
    oldRes.headers.join('\n') !== newRes.headers.join('\n')
  ) {
    const implicit = oldRes.line === newRes.line && !spec.response_headers.trim().startsWith('HTTP/')
    patch.response_headers = implicit
      ? parsed.response_headers!.split('\n').slice(1).join('\n')
      : parsed.response_headers
  }
  return patch
}
