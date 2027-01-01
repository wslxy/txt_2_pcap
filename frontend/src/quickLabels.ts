import type { Locale } from './language'

// Only internal messages and labels are looked up. Never pass user input or bytes here.
const english: Record<string, string> = {
  快速转换: 'Quick conversion',
  任务历史: 'Task history',
  输入报文: 'Message input',
  清空: 'Clear',
  '读取中…': 'Reading…',
  导入文件: 'Import file',
  输入格式: 'Input format',
  自动识别: 'Auto-detect',
  'HTTP 原文': 'Raw HTTP',
  普通文本: 'Plain text',
  '用示例替换当前输入？': 'Replace the current input with an example?',
  填入示例: 'Load example',
  待转换内容: 'Content to convert',
  '选择 HAR 条目': 'HAR entry',
  响应来源: 'Response source',
  保留输入中的响应: 'Use the original response',
  '仅请求，不添加响应': 'Request only',
  粘贴响应: 'Paste a response',
  '补入示例响应 200 OK / hello': 'Add sample response (200 OK / hello)',
  'HTTP 响应原文': 'Raw HTTP response',
  传输协议: 'Transport protocol',
  '移除常见凭据首部（Cookie、Authorization 等）':
    'Remove common credential headers (Cookie, Authorization, etc.)',
  生成前核对: 'Review before generating',
  粘贴文本或导入文件: 'Paste text or import a file',
  '自动识别 HTTP 原文、常用 cURL 和 HAR。普通文本按单向 TCP 载荷处理，可切换 UDP。':
    'Detect raw HTTP, common cURL commands and HAR. Plain text becomes a one-way TCP payload. You can switch to UDP.',
  客户端: 'Client',
  服务端: 'Server',
  端口: 'Port',
  '自动补充 Ethernet、IP 和 UDP 首部，生成单个数据报。': 'One datagram with Ethernet, IP and UDP headers.',
  '自动补充 Ethernet、IP、TCP 握手、确认和关闭。':
    'Adds Ethernet, IP and TCP headers, a handshake, acknowledgments and a connection close.',
  '按实际 UTF-8 字节计算消息长度。': 'Lengths use UTF-8 byte counts.',
  核对应用层内容: 'Review application data',
  '只在本机解析，不执行命令、不访问网址。生成后保留任务、配置与原始载荷。网址参数、正文和编码数据可能含敏感信息，请先核对。':
    'Parsed locally. Commands never run and URLs are never visited. Tasks, settings and payloads are saved after generation. Check URL parameters, bodies and encoded data for secrets.',
  '正在构造并验证…': 'Building and verifying…',
  '下载中…': 'Downloading…',
  '生成并下载 PCAP': 'Generate and download PCAP',
  在构造器中编辑: 'Edit in builder',
  取消生成: 'Cancel generation',
  语义部分检查: 'Partial semantic checks',
  任务详情: 'Task details',
  '单份文本文件最大 4 MiB，请先截取所需内容。': 'Select a text file of up to 4 MiB.',
  '文件为空。': 'This file is empty.',
  '文件须为 UTF-8 文本。二进制内容请转换为 HEX 或 Base64。':
    'Use UTF-8 text. Convert binary data to HEX or Base64 first.',
  '已请求下载。如浏览器拦截，请点击下方 PCAP。': 'Download requested. If blocked, click PCAP below.',
  '自动下载失败。请检查本地服务后点击下方 PCAP 重试。':
    'Automatic download failed. Check your local service and click PCAP below to retry.',
  '仅生成服务端响应。没有请求，无法核对配对。': 'Response only. Pairing cannot be checked without a request.',
  '仅生成客户端请求。不自动添加响应，无法核对配对。':
    'Request only. No response is added, so pairing cannot be checked.',
  '已选择补入示例响应 200 OK / hello。': 'The sample response (200 OK / hello) will be added.',
  '请输入完整的 HTTP 或 HTTPS 网址。': 'Enter a complete HTTP or HTTPS URL.',
  '仅支持不含账号密码的 HTTP 或 HTTPS 网址。': 'Use an HTTP or HTTPS URL without embedded credentials.',
  'HTTPS 仅提取可读内容，生成明文 HTTP/1.1，默认使用端口 80，不生成 TLS。':
    'HTTPS is converted to cleartext HTTP/1.1 on port 80 by default. No TLS is generated.',
  'HTTP 方法无效。': 'Invalid HTTP method.',
  '请粘贴响应原文，或改为仅请求。': 'Paste a response or select Request only.',
  'HEAD 响应不允许正文，请改用空正文或仅请求。':
    'A HEAD response cannot include a body. Clear the body or select Request only.',
  '至少提供一条 HTTP 请求或响应。': 'Provide an HTTP request or response.',
  '请求首行应包含方法、路径与 HTTP/1.0 或 HTTP/1.1。':
    'Start the request with a method, path and HTTP/1.0 or HTTP/1.1.',
  '响应首行应包含 HTTP 版本和 100 至 599 的状态码。':
    'Start the response with the HTTP version and a status code from 100 to 599.',
  '请求中应填写一个非空的 Host 字段。': 'The request needs one non-empty Host header.',
  'Host 格式有误，IPv6 请使用方括号，端口范围为 1 至 65535。':
    'Invalid Host. Enclose IPv6 addresses in brackets and use a port from 1 to 65535.',
  '该响应状态码不允许正文，请清空响应体后再应用。':
    'This HTTP status does not allow a body. Clear the response body.',
  '检测到已经分块的正文。请使用 CRLF 换行并关闭自动长度，或只粘贴分块前的正文。':
    'The body is already chunked. Paste the unchunked body or use the manual builder.',
  'Base64 解码后必须是 1 至 262144 字节。': 'Decoded Base64 must contain 1 to 262144 bytes.',
  'Base64 无效，请检查字符及末尾填充。': 'Invalid Base64. Check the alphabet and padding.',
  'HEX 应为成对的十六进制字节，可用空格或换行分隔。':
    'Enter pairs of HEX digits, optionally separated by spaces or newlines.',
  'HEX 载荷超过 262144 字节。': 'HEX payload exceeds 262144 bytes.',
  '输入上限为 4 MiB。': 'Input exceeds 4 MiB.',
  '文本载荷超过 262144 字节。': 'Text payload exceeds 262144 bytes.',
  'UDP 载荷最多 65000 字节，可缩短输入或改用 TCP。':
    'UDP payloads are limited to 65000 bytes. Shorten the input or use TCP.',
  'cURL 参数过多，请只保留本次请求。': 'Too many arguments. Keep a single cURL request.',
  'cURL 的转义字符不完整。': 'Incomplete cURL escape.',
  'cURL 引号不完整。': 'Unclosed quote in cURL.',
  '仅接受一条含字面量的 cURL。请去掉命令、变量、重定向或管道，并用单引号包裹网址。':
    'Use one literal cURL command. Remove variables, redirection and pipes. Quote the URL.',
  'cURL 输入超过 512 KiB。': 'cURL input exceeds 512 KiB.',
  '命令应以 curl 开头。': 'Start the command with curl.',
  '请一次提供一个网址。': 'Enter one URL at a time.',
  '已忽略终端、压缩和跳转选项。': 'Terminal, compression and redirect options were ignored.',
  'cURL 参数缺少值或选项暂不支持。': 'Missing value or unsupported cURL option.',
  '不支持文件引用，请直接粘贴请求内容。': 'File references are unsupported. Paste literal content.',
  'cURL 选项不能包含换行。': 'cURL options cannot include line breaks.',
  '不读取 Cookie 文件。': 'Cookie files are not read.',
  '不支持该 cURL 选项。请只保留网址、方法、首部和字面量正文。':
    'Unsupported cURL option. Keep the URL, method, headers and literal body.',
  '请合并为一个 JSON 正文。': 'Provide a single JSON body.',
  'HAR 首部格式错误或超过 1024 项。': 'Invalid HAR headers or more than 1024 entries.',
  'HAR 首部包含无效项目。': 'Invalid HAR header entry.',
  'HAR 首部名称无效。': 'Invalid HAR header name.',
  'HAR 文件不是有效的 JSON。': 'Invalid HAR JSON.',
  'HAR 应含有 1 至 500 条 log.entries 记录。': 'HAR must contain 1 to 500 log.entries records.',
  '该 HAR 条目缺少请求方法或网址。': 'HAR entry lacks a request method or URL.',
  '仅重建当前条目的可读 HTTP/1.1 消息，忽略伪首部、内容和传输编码，重算长度。':
    'Rebuilds the selected entry as readable HTTP/1.1. Pseudo-headers and content and transfer encodings are omitted. Lengths are recalculated.',
  '此条目缺少可读取的请求正文，请换一条记录。': 'Unreadable request body. Choose another entry.',
  'HAR 未记录请求正文，请换一条记录。': 'Request body missing from HAR. Choose another entry.',
  'HAR 响应状态无效。': 'Invalid HAR status.',
  'HAR 未记录响应正文。仅提取请求，未补入示例响应。':
    'The HAR response body is missing. Only the request was extracted.',
  '响应正文无法无损解码为 UTF-8，仅提取请求。':
    'The response body is not valid UTF-8. Only the request was extracted.',
  'PCAP 验证未通过，请查看检查项': 'PCAP validation failed. Review the checks.',
  '无法连接本地服务，请确认后端已启动。': 'Cannot connect to the local service. Check that it is running.',
  '请求超时，请在任务中心核对处理状态。': 'Request timed out. Check the task history.',
}
export function quickLabel(locale: Locale, value: string) {
  if (locale === 'zh') return value
  if (Object.hasOwn(english, value)) return english[value]
  const line = /^(请求|响应)第 (\d+) 行格式有误，请用空行分隔首部与正文。$/.exec(value)
  if (line)
    return (
      'Invalid ' +
      (line[1] === '请求' ? 'request' : 'response') +
      ' line ' +
      line[2] +
      '. Separate headers and body with an empty line.'
    )
  const size = /^(请求|响应)(头|体)超过 (\d+) 字节。$/.exec(value)
  if (size)
    return (
      (size[1] === '请求' ? 'Request' : 'Response') +
      (size[2] === '头' ? ' headers' : ' body') +
      ' exceed ' +
      size[3] +
      ' bytes.'
    )
  return value
}
export function quickError(locale: Locale, error: unknown) {
  if (locale !== 'en' || !(error instanceof Error)) return error
  const message = quickLabel(locale, error.message)
  return message === error.message ? error : new Error(message)
}
