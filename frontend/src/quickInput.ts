import { parseHttp, utf8Size } from './builderHttp'
import { defaults, type Scenario } from './model'

export const kinds = {
  auto: '自动识别',
  http: 'HTTP 原文',
  text: '普通文本',
  hex: 'HEX',
  base64: 'Base64',
  curl: 'cURL',
  har: 'HAR',
} as const
export type Kind = keyof typeof kinds
export type Pairing = 'source' | 'single' | 'example' | 'manual'
export const maxFile = 4 * 1024 * 1024
const maxBytes = 262144
export const exampleReply = 'HTTP/1.1 200 OK\nContent-Type: text/plain; charset=utf-8\n\nhello'
export const examples: Record<Kind, string> = {
  auto: 'GET /orders/42 HTTP/1.1\nHost: shop.example.test\nAccept: application/json\n\n',
  http: 'POST /notes HTTP/1.1\nHost: example.test:8080\nContent-Type: text/plain; charset=utf-8\n\n你好，世界',
  text: '这是我的第一条 TCP 消息。',
  hex: '00 01 41 42 43 0d 0a ff',
  base64: 'SGVsbG8sIFN0dWRpbyE=',
  curl: "curl 'https://shop.example.test/orders/42' -H 'Accept: application/json'",
  har: JSON.stringify(
    {
      log: {
        entries: [200, 404].map((status, i) => ({
          request: { method: 'GET', url: 'https://shop.example.test/orders/' + (42 + i), headers: [] },
          response: { status, content: { text: i ? 'Not Found' : 'OK' } },
        })),
      },
    },
    null,
    2,
  ),
}

type Entry = {
  request?: {
    method?: string
    url?: string
    headers?: unknown
    bodySize?: number
    postData?: { text?: string }
  }
  response?: {
    status?: number
    statusText?: string
    headers?: unknown
    content?: { text?: string; encoding?: string; size?: number }
  }
}
export type Source = {
  kind: Exclude<Kind, 'auto'>
  request: string
  response: string
  bytes?: string
  entries?: string[]
  warnings: string[]
}
const secretHeader =
  /^(?:(?:proxy-)?authorization|(?:set-)?cookie|(?:x[-_])?api[-_]?key|(?:x[-_])?(?:(?:access|refresh|auth)[-_]?)?token|client[-_]?secret|x-csrf-token|x-xsrf-token)\s*:/i
const token = /^[!#$%&'*+.^_~|\x600-9A-Za-z-]+$/

export function decodeBase64(input: string) {
  const clean = input.replace(/\s+/g, '')
  if (!clean || clean.length > 4 * Math.ceil(maxBytes / 3))
    throw new Error('Base64 解码后必须是 1 至 262144 字节。')
  try {
    const binary = atob(clean)
    if (binary.length > maxBytes || btoa(binary).replace(/=+$/, '') !== clean.replace(/=+$/, ''))
      throw new Error()
    return Uint8Array.from(binary, (c) => c.charCodeAt(0))
  } catch {
    throw new Error('Base64 无效，请检查字符及末尾填充。')
  }
}

export function hexBytes(value: string) {
  const clean = value.replace(/[ \n\r\t]+/g, ' ').trim()
  if (!clean || clean.split(' ').some((word) => word.length % 2 || /[^0-9a-f]/i.test(word)))
    throw new Error('HEX 应为成对的十六进制字节，可用空格或换行分隔。')
  const digits = clean.replaceAll(' ', '')
  if (digits.length > 2 * maxBytes) throw new Error('HEX 载荷超过 262144 字节。')
  return digits.toLowerCase()
}

// Only tokenize literal arguments. No process, shell, environment, file or network access.
function tokenize(text: string) {
  let word = '',
    quote = '',
    started = false
  const out: string[] = []
  function flush() {
    if (started) out.push(word)
    if (out.length > 512) throw new Error('cURL 参数过多，请只保留本次请求。')
    word = ''
    started = false
  }
  const line = text.replace(/\\\r?\n/g, '')
  for (let i = 0; i < line.length; i++) {
    const c = line[i]
    if (quote && c === quote) {
      quote = ''
      continue
    }
    if (!quote && /\s/.test(c)) {
      flush()
      continue
    }
    if (!quote && (c === "'" || c === '"')) {
      quote = c
      started = true
      continue
    }
    if (c === '\\' && quote !== "'") {
      if (i + 1 >= line.length) throw new Error('cURL 的转义字符不完整。')
      if (quote === '"' && !/[\\"$\x60]/.test(line[i + 1])) word += '\\'
      word += line[++i]
      started = true
      continue
    }
    if ((!quote && /[|;&<>]/.test(c)) || (quote !== "'" && /[$\x60]/.test(c)))
      throw new Error('仅接受一条含字面量的 cURL。请去掉命令、变量、重定向或管道，并用单引号包裹网址。')
    word += c
    started = true
  }
  if (quote) throw new Error('cURL 引号不完整。')
  flush()
  return out
}

function uri(value: string, warnings: string[]) {
  let parsed: URL
  try {
    parsed = new URL(value)
  } catch {
    throw new Error('请输入完整的 HTTP 或 HTTPS 网址。')
  }
  if (!['https:', 'http:'].includes(parsed.protocol) || parsed.username || parsed.password)
    throw new Error('仅支持不含账号密码的 HTTP 或 HTTPS 网址。')
  if (parsed.protocol === 'https:')
    warnings.push('HTTPS 仅提取可读内容，生成明文 HTTP/1.1，默认使用端口 80，不生成 TLS。')
  return parsed
}

function requestText(method: string, url: URL, headers: string[], body: string) {
  if (!token.test(method)) throw new Error('HTTP 方法无效。')
  if (!headers.some((h) => /^host:/i.test(h))) headers.unshift('Host: ' + url.host)
  return [method + ' ' + url.pathname + url.search + ' HTTP/1.1', ...headers].join('\r\n') + '\r\n\r\n' + body
}

function fromCurl(text: string, warnings: string[]) {
  if (utf8Size(text) > 512 * 1024) throw new Error('cURL 输入超过 512 KiB。')
  const words = tokenize(text)
  if (!/^curl(?:\.exe)?$/i.test(words.shift() || '')) throw new Error('命令应以 curl 开头。')
  const headers: string[] = [],
    data: string[] = []
  let method = '',
    url = '',
    json = false
  function setUrl(value: string) {
    if (url) throw new Error('请一次提供一个网址。')
    url = value
  }
  for (let i = 0; i < words.length; i++) {
    const arg = words[i]
    if (!arg.startsWith('-')) {
      setUrl(arg)
      continue
    }
    if (
      ['--compressed', '--silent', '-s', '-S', '-sS', '-i', '--include', '-L', '--location'].includes(arg)
    ) {
      if (!warnings.includes('已忽略终端、压缩和跳转选项。')) warnings.push('已忽略终端、压缩和跳转选项。')
      continue
    }
    const option = arg.startsWith('--') ? arg.split('=', 1)[0] : arg.slice(0, 2)
    const literal = arg.startsWith('--')
      ? arg.includes('=')
        ? arg.slice(option.length + 1)
        : undefined
      : arg.length > 2
        ? arg.slice(2)
        : undefined
    const value = literal ?? words[++i]
    if (value == null) throw new Error('cURL 参数缺少值或选项暂不支持。')
    if (value.startsWith('@') && option !== '--data-raw')
      throw new Error('不支持文件引用，请直接粘贴请求内容。')
    if (['-d', '--data', '--data-raw', '--data-binary', '--json'].includes(option)) {
      data.push(value)
      json ||= option === '--json'
      continue
    }
    if (/[\r\n\0]/.test(value)) throw new Error('cURL 选项不能包含换行。')
    switch (option) {
      case '--url':
        setUrl(value)
        break
      case '-X':
      case '--request':
        method = value
        break
      case '-H':
      case '--header':
        headers.push(value)
        break
      case '-A':
      case '--user-agent':
        headers.push('User-Agent: ' + value)
        break
      case '-e':
      case '--referer':
        headers.push('Referer: ' + value)
        break
      case '-b':
      case '--cookie':
        if (!value.includes('=')) throw new Error('不读取 Cookie 文件。')
        headers.push('Cookie: ' + value)
        break
      default:
        throw new Error('不支持该 cURL 选项。请只保留网址、方法、首部和字面量正文。')
    }
  }
  if (json && data.length > 1) throw new Error('请合并为一个 JSON 正文。')
  if (data.length && !headers.some((h) => /^content-type:/i.test(h)))
    headers.push('Content-Type: ' + (json ? 'application/json' : 'application/x-www-form-urlencoded'))
  if (json && !headers.some((h) => /^accept:/i.test(h))) headers.push('Accept: application/json')
  return requestText(method || (data.length ? 'POST' : 'GET'), uri(url, warnings), headers, data.join('&'))
}

function harHeaders(list: unknown) {
  if (list == null) return []
  if (!Array.isArray(list) || list.length > 1024) throw new Error('HAR 首部格式错误或超过 1024 项。')
  const headers: string[] = []
  for (const item of list) {
    if (typeof item?.name !== 'string' || typeof item?.value !== 'string' || /[\r\n\0]/.test(item.value))
      throw new Error('HAR 首部包含无效项目。')
    if (
      item.name.startsWith(':') ||
      /^(?:content-length|content-encoding|transfer-encoding)$/i.test(item.name)
    )
      continue
    if (!token.test(item.name)) throw new Error('HAR 首部名称无效。')
    headers.push(item.name + ': ' + item.value)
  }
  return headers
}

function fromHar(source: Source, raw: string, index: number) {
  let entries: Entry[]
  try {
    entries = JSON.parse(raw)?.log?.entries
  } catch {
    throw new Error('HAR 文件不是有效的 JSON。')
  }
  if (!Array.isArray(entries) || entries.length < 1 || entries.length > 500)
    throw new Error('HAR 应含有 1 至 500 条 log.entries 记录。')
  source.entries = entries.map((e, i) => {
    const url = e?.request?.url
    let host = '无效网址'
    try {
      if (typeof url === 'string') host = new URL(url).hostname
    } catch {
      /* Show the entry number even for a bad URL. */
    }
    return (
      i +
      1 +
      ' · ' +
      host.slice(0, 96) +
      ' · ' +
      (Number.isInteger(e?.response?.status) ? e.response?.status : '无响应')
    )
  })
  const { request: req, response: res } = entries[index] || {}
  if (!req || typeof req.url !== 'string' || typeof req.method !== 'string')
    throw new Error('该 HAR 条目缺少请求方法或网址。')
  const url = uri(req.url, source.warnings)
  source.warnings.push('仅重建当前条目的可读 HTTP/1.1 消息，忽略伪首部、内容和传输编码，重算长度。')
  if (req.postData != null && typeof req.postData.text !== 'string')
    throw new Error('此条目缺少可读取的请求正文，请换一条记录。')
  if (!req.postData?.text && Number(req.bodySize) > 0) throw new Error('HAR 未记录请求正文，请换一条记录。')
  source.request = requestText(req.method, url, harHeaders(req.headers), req.postData?.text ?? '')
  if (!res || res.status === 0 || !res.status) return
  if (
    !Number.isInteger(res.status) ||
    res.status < 100 ||
    res.status > 599 ||
    typeof (res.statusText ?? '') !== 'string' ||
    /[\r\n\0]/.test(res.statusText || '')
  )
    throw new Error('HAR 响应状态无效。')
  const noBody = req.method === 'HEAD' || res.status < 200 || res.status === 204 || res.status === 304
  let body = noBody ? '' : res.content?.text
  if (!noBody && typeof body !== 'string' && res.content?.size !== 0) {
    source.warnings.push('HAR 未记录响应正文。仅提取请求，未补入示例响应。')
    return
  }
  if (body && res.content?.encoding) {
    try {
      if (res.content.encoding !== 'base64') throw new Error()
      body = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(decodeBase64(body))
    } catch {
      source.warnings.push('响应正文无法无损解码为 UTF-8，仅提取请求。')
      return
    }
  }
  source.response =
    [
      'HTTP/1.1 ' + res.status + (res.statusText ? ' ' + res.statusText : ''),
      ...harHeaders(res.headers),
    ].join('\r\n') +
    '\r\n\r\n' +
    (body ?? '')
}

export function identify(text: string, kind: Kind): Source['kind'] {
  if (kind !== 'auto') return kind
  const head = text.trimStart().slice(0, 16384)
  if (/^curl(?:\.exe)?\s/i.test(head)) return 'curl'
  if (/^HTTP\/\d|^\S+\s+\S+\s+HTTP\/\d/.test(head)) return 'http'
  if (head.startsWith('{') && /"log"\s*:\s*\{/.test(head)) return 'har'
  return 'text'
}

export function readSource(text: string, kind: Kind, index: number) {
  const source: Source = { kind: identify(text, kind), request: '', response: '', warnings: [] }
  try {
    if (!text) return { source }
    if (utf8Size(text) > maxFile) throw new Error('输入上限为 4 MiB。')
    switch (source.kind) {
      case 'http': {
        const content = text.trimStart()
        if (/^HTTP\//i.test(content)) source.response = content
        else source.request = content
        break
      }
      case 'curl':
        source.request = fromCurl(text, source.warnings)
        break
      case 'har':
        fromHar(source, text, index)
        break
      case 'hex':
        source.bytes = hexBytes(text)
        break
      case 'base64':
        source.bytes = Array.from(decodeBase64(text), (b) => b.toString(16).padStart(2, '0')).join('')
        break
      case 'text':
        if (utf8Size(text) > maxBytes) throw new Error('文本载荷超过 262144 字节。')
        source.request = text
        break
    }
    return { source }
  } catch (error) {
    return { source, error: error as Error }
  }
}

export function convert(
  source: Source,
  transport: 'tcp' | 'udp',
  pairing: Pairing,
  manual: string,
  strip: boolean,
) {
  const warnings = [...source.warnings]
  const binary = source.bytes != null
  if (binary || source.kind === 'text') {
    const size = binary ? source.bytes!.length / 2 : utf8Size(source.request)
    if (transport === 'udp' && size > 65000)
      throw new Error('UDP 载荷最多 65000 字节，可缩短输入或改用 TCP。')
    const scenario: Scenario = {
      ...defaults,
      protocol: transport,
      request_hex: source.bytes ?? null,
      request_body: source.request,
      response_body: '',
      reply: false,
    }
    return {
      scenario,
      warnings,
      label: transport.toUpperCase() + ' · ' + size.toLocaleString() + ' 字节',
      removed: 0,
    }
  }
  const response =
    !source.request || pairing === 'source'
      ? source.response
      : pairing === 'example'
        ? exampleReply
        : pairing === 'manual'
          ? manual
          : ''
  if (pairing === 'manual' && source.request && !manual.trim())
    throw new Error('请粘贴响应原文，或改为仅请求。')
  const parsed = parseHttp(source.request, response, true)
  let removed = 0
  function redact(value: string) {
    return value
      .split('\n')
      .filter((header) => {
        if (!secretHeader.test(header)) return true
        removed++
        return !strip
      })
      .join('\n')
  }
  const scenario: Scenario = {
    ...defaults,
    ...parsed,
    request_headers: redact(parsed.request_headers || ''),
    response_headers: redact(parsed.response_headers || ''),
  }
  if (scenario.http_mode === 'pair' && scenario.method === 'HEAD' && scenario.response_body)
    throw new Error('HEAD 响应不允许正文，请改用空正文或仅请求。')
  if (scenario.http_mode === 'response') warnings.push('仅生成服务端响应。没有请求，无法核对配对。')
  if (scenario.http_mode === 'request') warnings.push('仅生成客户端请求。不自动添加响应，无法核对配对。')
  if (pairing === 'example' && source.request) warnings.push('已选择补入示例响应 200 OK / hello。')
  const label =
    scenario.http_mode === 'response'
      ? 'HTTP · ' + scenario.response_status
      : 'HTTP · ' +
        scenario.method +
        (scenario.http_mode === 'pair' ? ' → ' + scenario.response_status : ' · 仅请求')
  return { scenario, label, warnings, removed }
}
