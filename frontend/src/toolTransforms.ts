import { decodeBase64, hexBytes } from './quickInput'

export const formats = ['文本', 'HEX', 'Base64', 'URL', 'Unicode'] as const
export type Format = (typeof formats)[number]
export type Charset = 'UTF-8' | 'GBK'
export type LineMode = '保留' | 'LF' | 'CRLF'
const limit = 262144
export function bytesHex(data: Uint8Array) {
  return Array.from(data, (b) => b.toString(16).padStart(2, '0')).join('')
}

// Browsers provide GBK decoding but no encoder. Build a reverse map once, only when
// GBK output is selected. Reject unrepresentable input rather than replacing it with '?'.
let gbkMap: Map<string, number> | undefined
function encode(text: string, charset: Charset) {
  if (charset === 'UTF-8') {
    if (/[\ud800-\udfff]/u.test(text)) throw new Error('文本包含不完整的 Unicode 字符。')
    return new TextEncoder().encode(text)
  }
  if (!gbkMap) {
    const decoder = new TextDecoder('gbk')
    const map = new Map<string, number>()
    for (let b = 0; b < 129; b++) map.set(decoder.decode(Uint8Array.of(b)), b)
    for (let h = 0x81; h <= 0xfe; h++)
      for (let l = 0x40; l <= 0xfe; l++) {
        if (l === 0x7f) continue
        const letter = decoder.decode(Uint8Array.of(h, l))
        if (letter.length === 1 && letter !== '\ufffd' && !map.has(letter)) map.set(letter, (h << 8) + l)
      }
    map.delete('\ufffd')
    gbkMap = map
  }
  const output: number[] = []
  for (const letter of text) {
    const bytes = gbkMap.get(letter)
    if (bytes == null) throw new Error('有字符无法以 GBK 表示，请改用 UTF-8。')
    if (bytes > 255) output.push(bytes >> 8)
    output.push(bytes & 255)
  }
  return Uint8Array.from(output)
}
function decode(bytes: Uint8Array, charset: Charset) {
  try {
    return new TextDecoder(charset, { fatal: true, ignoreBOM: true }).decode(bytes)
  } catch {
    throw new Error('字节与 ' + charset + ' 不匹配，请更换字符集或转成 HEX / Base64。')
  }
}
function read(input: string, from: Format, charset: Charset) {
  if (from === 'HEX')
    return Uint8Array.from(hexBytes(input).match(/../g) ?? [], (value) => parseInt(value, 16))
  if (from === 'Base64') return decodeBase64(input)
  if (from === 'URL') {
    if (/%(?![\da-f]{2})/i.test(input)) throw new Error('URL 编码需要 % 后跟两个十六进制数字。')
    const escaped = input.replace(/[^\x00-\x7f]+/g, (s) => bytesHex(encode(s, charset)).replace(/../g, '%$&'))
    const binary = escaped.replace(/%([\da-f]{2})/gi, (_, pair) => String.fromCharCode(parseInt(pair, 16)))
    return Uint8Array.from(binary, (c) => c.charCodeAt(0))
  }
  if (from === 'Unicode') {
    if (/\\u(?![\da-f]{4})/i.test(input)) throw new Error('Unicode 转义需要反斜杠 u 和四位十六进制数字。')
    input = input.replace(/\\u([\da-f]{4})/gi, (_, code) => String.fromCharCode(parseInt(code, 16)))
  }
  return encode(input, charset)
}
function render(bytes: Uint8Array, to: Format, charset: Charset) {
  if (to === 'HEX') return bytesHex(bytes).match(/../g)?.join(' ') ?? ''
  if (to === 'Base64') {
    let binary = ''
    for (let pos = 0; pos < bytes.length; pos += 8192)
      binary += String.fromCharCode(...bytes.subarray(pos, pos + 8192))
    return btoa(binary)
  }
  if (to === 'URL')
    return Array.from(bytes, (b) => {
      const c = String.fromCharCode(b)
      return /[A-Za-z0-9_.~-]/.test(c) ? c : '%' + b.toString(16).padStart(2, '0').toUpperCase()
    }).join('')
  const text = decode(bytes, charset)
  if (to === 'Unicode')
    return text.replace(/[\s\S]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'))
  return text
}
export function transcode(input: string, from: Format, to: Format, charset: Charset, lines: LineMode) {
  if (input.length > limit * 6) throw new Error('输入太长，请分段处理。')
  let bytes = read(input, from, charset)
  if (lines !== '保留') {
    const text = decode(bytes, charset).replace(/\r\n?|\n/g, lines === 'CRLF' ? '\r\n' : '\n')
    bytes = encode(text, charset)
  }
  if (bytes.length > limit) throw new Error('单次转换最多 262144 字节。')
  return { bytes, output: render(bytes, to, charset) }
}

export const units = ['秒', '毫秒', '微秒', '纳秒', 'ISO 日期'] as const
export type TimeUnit = (typeof units)[number]
const billion = 1000000000n
function floor(value: bigint, divisor: bigint) {
  return value < 0n ? (value - divisor + 1n) / divisor : value / divisor
}
export function clock(text: string, unit: TimeUnit) {
  const value = text.trim()
  let ns: bigint
  if (unit === 'ISO 日期') {
    const match = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/.exec(
      value,
    )
    if (!match) throw new Error('请提供带时区的时间，如 2024-01-01T08:00:00.123456789+08:00。')
    const [, year, month, day, hms, fraction = '', zone] = match
    const date = year + '-' + month + '-' + day + 'T' + hms
    const local = new Date(date + 'Z'),
      utc = Date.parse(date + zone)
    if (
      !Number.isFinite(utc) ||
      !Number.isFinite(local.valueOf()) ||
      local.toISOString().slice(0, 19) !== date
    )
      throw new Error('日期或时间不合法。')
    ns = BigInt(utc) * 1000000n + BigInt(fraction.padEnd(9, '0'))
  } else {
    const digits = 9 - units.indexOf(unit) * 3
    const m = /^(-?)(\d{1,25})(?:\.(\d{1,9}))?$/.exec(value)
    if (!m || (m[3] || '').length > digits) throw new Error('请核对单位和小数位，最高保留纳秒精度。')
    ns = BigInt(m[1] + m[2] + (m[3] || '').padEnd(digits, '0'))
  }
  const date = new Date(Number(floor(ns, 1000000n)))
  if (!Number.isFinite(date.valueOf())) throw new Error('超出浏览器可展示的日期范围。')
  const frac = (ns - floor(ns, billion) * billion).toString().padStart(9, '0')
  return {
    UTC: date.toISOString().replace(/\.\d{3}Z$/, '.' + frac + 'Z'),
    本地时间:
      date.toLocaleString('sv-SE', { hour12: false }) +
      '.' +
      frac +
      ' ' +
      Intl.DateTimeFormat().resolvedOptions().timeZone,
    'Unix 秒':
      (ns < 0n ? '-' : '') +
      String((ns < 0n ? -ns : ns) / billion) +
      '.' +
      ((ns < 0n ? -ns : ns) % billion).toString().padStart(9, '0'),
    '毫秒（向下取整）': String(floor(ns, 1000000n)),
    '微秒（向下取整）': String(floor(ns, 1000n)),
    纳秒: String(ns),
  }
}

export const diffKinds = ['文本', 'HEX', 'HTTP 字段'] as const
function headers(text: string) {
  const [first, ...fields] = text.split(/\r?\n\r?\n/, 1)[0].split(/\r?\n/)
  const output = new Map([['起始行', first]])
  for (const line of fields) {
    if (!line) continue
    const pos = line.indexOf(':')
    if (pos < 1) throw new Error('首部应按名称和值逐行填写。')
    const name = line.slice(0, pos).trim().toLowerCase()
    output.set(name, (output.has(name) ? output.get(name) + '\n' : '') + line.slice(pos + 1).trim())
  }
  return output
}
export function differences(left: string, right: string, kind: (typeof diffKinds)[number]) {
  if (Math.max(left.length, right.length) > 262144) throw new Error('请将每侧输入限制在 262144 个字符以内。')
  if (kind === 'HTTP 字段') {
    const a = headers(left),
      b = headers(right)
    const keys = Array.from(new Set([...a.keys(), ...b.keys()])).filter((k) => a.get(k) !== b.get(k))
    return { count: keys.length, rows: keys.slice(0, 100).map((k) => [k, a.get(k), b.get(k)]) }
  }
  const values = (input: string) =>
    kind === 'HEX' ? (input ? (hexBytes(input).match(/../g) ?? []) : []) : input.split('\n')
  const a = values(left),
    b = values(right)
  const rows: (string | undefined)[][] = []
  let count = 0
  for (let i = 0; i < Math.max(a.length, b.length); i++)
    if (a[i] !== b[i]) {
      if (count++ < 100) rows.push([kind === 'HEX' ? '偏移 ' + i : '第 ' + (i + 1) + ' 行', a[i], b[i]])
    }
  return { count, rows }
}
