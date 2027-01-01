import { expect, test, type Page } from '@playwright/test'
import { readFile } from 'node:fs/promises'
import { convert, readSource } from '../src/quickInput'
import { scenarioWithDefaults } from '../src/model'

async function open(page: Page, route = 'quick') {
  await page.goto('/#/' + route)
  const skip = page.getByRole('button', { name: '跳过指导' })
  await skip.click()
  await expect(
    page.getByRole('heading', { name: route === 'builder' ? '手动构造' : '快速转换', exact: true }),
  ).toBeVisible()
}
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true })
const input = (page: Page) => page.getByLabel('待转换内容', { exact: true })
async function getCapture(page: Page) {
  const download = page.waitForEvent('download')
  await button(page, '生成并下载 PCAP').click()
  const file = await download
  expect(file.suggestedFilename()).toMatch(/\.pcap$/)
  const data = await readFile(await file.path())
  expect(data.readUInt32LE(0)).toBe(0xa1b2c3d4)
  const frames: Buffer[] = []
  for (let pos = 24; pos < data.length; ) {
    const size = data.readUInt32LE(pos + 8)
    expect(size).toBeGreaterThan(14)
    expect(pos + 16 + size).toBeLessThanOrEqual(data.length)
    frames.push(data.subarray(pos + 16, pos + 16 + size))
    pos += 16 + size
  }
  await expect(page.locator('.quick-convert')).toContainText('已请求下载')
  return { data, frames }
}

test('快速转换仅请求，显式选择另附示例或自有响应，原始凭据不传给后端', async ({ page }) => {
  const sent: string[] = []
  page.on('request', (request) => {
    if (request.method() === 'POST') sent.push(request.postData() || '')
  })
  await open(page)
  await input(page).fill(
    'GET /order HTTP/1.1\nHost: example.test:8080\nCookie: session=do-not-retain\nAuthorization: Bearer do-not-retain\n\n',
  )
  await expect(page.getByLabel('响应来源')).toHaveValue('single')
  await expect(page.getByText('已移除 2 个敏感首部')).toBeVisible()
  const a = await getCapture(page)
  expect(a.frames).toHaveLength(8)
  expect(a.frames[3].readUInt16BE(36)).toBe(8080)
  expect(a.data.toString()).toContain('GET /order HTTP/1.1\r\nHost: example.test:8080\r\n\r\n')
  expect(a.data.toString()).not.toContain('200 OK')
  expect(a.data.toString()).not.toContain('do-not-retain')
  await expect(page.getByText('语义部分检查')).toBeVisible()
  await page.getByLabel('响应来源').selectOption('example')
  const b = await getCapture(page)
  expect(b.frames).toHaveLength(9)
  expect(b.frames[5].toString()).toContain('200 OK')
  expect(b.frames[5].toString()).toContain('hello')
  await page.getByLabel('响应来源').selectOption('manual')
  await page.getByLabel('HTTP 响应原文').fill('HTTP/1.1 201 Created\nSet-Cookie: abc=do-not-retain\n\n成功')
  const c = await getCapture(page)
  expect(c.frames[5].toString()).toContain('HTTP/1.1 201 Created\r\nContent-Length: 6\r\n\r\n成功')
  expect(sent.join('')).not.toContain('do-not-retain')
  await button(page, '在构造器中编辑').click()
  await expect(page.getByLabel('HTTP 消息方向')).toHaveValue('pair')
  expect(await page.evaluate(() => JSON.stringify(window.history.state))).not.toContain('example.test')
  await button(page, '响应').click()
  await expect(page.getByLabel('响应状态码')).toHaveValue('201')
})

test('快速转换识别独立响应、TXT 正文、原始 HEX 与 Base64，保留字节顺序', async ({ page }) => {
  await open(page)
  await input(page).fill('HTTP/1.1 404 Not Found\n\nnot here')
  const r = await getCapture(page)
  expect(r.frames).toHaveLength(7)
  expect(r.frames[3].readUInt16BE(34)).toBe(80)
  expect(r.frames[3].toString()).toContain('404 Not Found')
  expect(r.data.toString()).not.toContain('GET /')
  const file = page.locator('.quick-input input[type=file]')
  const text = '  第 1 行\r\n第 2 行 \r\n'
  await file.setInputFiles({ name: 'sample.txt', mimeType: 'text/plain', buffer: Buffer.from(text) })
  await expect(page.getByLabel('传输协议')).toBeVisible()
  await page.getByLabel('传输协议').selectOption('udp')
  const t = await getCapture(page)
  expect(t.frames).toHaveLength(1)
  expect(t.frames[0].subarray(42).toString()).toBe(text)
  const binary = Buffer.from('00ff8101ab000d0a', 'hex')
  for (const mode of ['hex', 'base64'] as const) {
    await page.getByLabel('输入格式').selectOption(mode)
    await input(page).fill(binary.toString(mode))
    const b = await getCapture(page)
    expect(b.frames[0].subarray(42)).toEqual(binary)
  }
  await button(page, '在构造器中编辑').click()
  await button(page, 'UDP').click()
  await expect(page.getByLabel('请求载荷 HEX')).toHaveValue(binary.toString('hex'))
  await button(page, '请求载荷转为 UTF-8').click()
  await expect(page.getByText(/无法无损转换/)).toBeVisible()
  await expect(page.getByLabel('请求载荷 HEX')).toHaveValue(binary.toString('hex'))
})

test('离线 cURL 与 HAR 只处理选中条目，拒绝文件和管道，手机可正常操作', async ({ page }) => {
  const external: string[] = []
  page.on('request', (req) => {
    if (new URL(req.url()).hostname.endsWith('example.test')) external.push(req.url())
  })
  await page.setViewportSize({ width: 390, height: 844 })
  await open(page)
  await input(page).fill(
    "curl 'https://example.test/one' -H 'Cookie: session=do-not-save' --data-raw 'a=你好'",
  )
  await expect(page.getByText(/不生成 TLS/)).toBeVisible()
  const c = await getCapture(page)
  expect(c.frames[3].toString()).toContain('POST /one HTTP/1.1')
  expect(c.frames[3].toString()).toContain('Content-Length: 8\r\n\r\na=你好')
  expect(c.data.toString()).not.toContain('do-not-save')
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  for (const cmd of ['curl https://example.test -d @sample.txt', 'curl https://example.test | cat']) {
    await input(page).fill(cmd)
    await expect(button(page, '生成并下载 PCAP')).toBeDisabled()
    await expect(page.getByRole('alert')).toBeVisible()
  }
  const har = {
    log: {
      entries: [1, 2].map((index) => ({
        request: {
          method: 'GET',
          url: 'https://example.test/entry' + index,
          headers: [{ name: 'Authorization', value: 'Bearer do-not-save' }],
        },
        response: {
          status: index === 1 ? 201 : 404,
          content: { text: Buffer.from('第二条').toString('base64'), encoding: 'base64' },
        },
      })),
    },
  }
  await page.locator('.quick-input input[type=file]').setInputFiles({
    name: 'pair.har',
    mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify(har)),
  })
  await page.getByLabel('选择 HAR 条目').selectOption('1')
  const h = await getCapture(page)
  expect(h.frames[3].toString()).toContain('GET /entry2 HTTP/1.1')
  expect(h.frames[5].toString()).toContain('HTTP/1.1 404\r\nContent-Length: 9\r\n\r\n第二条')
  expect(h.data.toString()).not.toContain('entry1')
  expect(h.data.toString()).not.toContain('do-not-save')
  expect(external).toEqual([])
})

test('原始 HTTP 弹窗只改请求时不写入示例响应，支持手工清空请求', async ({ page }) => {
  await open(page, 'builder')
  await button(page, '原始 HTTP').click()
  const dlg = page.getByRole('dialog')
  await dlg.getByLabel('原始请求', { exact: true }).fill('GET /only HTTP/1.1\nHost: example.test\n\n')
  await expect(dlg.getByLabel(/使用右侧示例响应/)).not.toBeChecked()
  await button(page, '应用到表单').click()
  await expect(page.getByLabel('HTTP 消息方向')).toHaveValue('request')
  await expect(page.getByText('8 个数据包', { exact: true })).toBeVisible()
  await button(page, '原始 HTTP').click()
  await dlg.getByLabel('原始请求', { exact: true }).fill('')
  await dlg.getByLabel('原始响应', { exact: true }).fill('HTTP/1.1 204 No Content\n\n')
  await button(page, '应用到表单').click()
  await expect(page.getByLabel('HTTP 消息方向')).toHaveValue('response')
  await expect(page.getByText('7 个数据包', { exact: true })).toBeVisible()
  await expect(page.locator('.layer-stack')).toContainText('204 No Content')
  await button(page, '恢复默认').click()
  await button(page, '原始 HTTP').click()
  await dlg.getByLabel('原始响应', { exact: true }).fill('HTTP/1.1 404 Not Found\n\n未找到')
  await expect(dlg.getByLabel(/使用左侧示例请求/)).not.toBeChecked()
  await button(page, '应用到表单').click()
  await expect(page.getByLabel('HTTP 消息方向')).toHaveValue('response')
  await expect(page.locator('.layer-stack')).toContainText('404 Not Found')
  await button(page, '原始 HTTP').click()
  await dlg.getByLabel('原始响应', { exact: true }).fill('')
  await button(page, '应用到表单').click()
  await expect(dlg.getByRole('alert')).toContainText('至少提供')
})

test('转换解析器保留精确字节，拒绝无效输入和未授权语义', () => {
  for (const [text, kind] of [
    ['ff1', 'hex'],
    ['AA AA A', 'hex'],
    ['@@==', 'base64'],
    ['eA=', 'base64'],
    ['{}', 'har'],
    ['curl https://example.test --output demo.txt', 'curl'],
  ] as const) {
    expect(readSource(text, kind, 0).error).toBeDefined()
  }
  const c = readSource(
    "curl 'https://example.test:8443/search?x=1&y=2' --json '{\"key\":1}' -H 'X-Api-Key: hidden'",
    'auto',
    0,
  )
  const parsed = convert(c.source, 'tcp', 'source', '', true).scenario
  expect(parsed).toMatchObject({
    http_mode: 'request',
    server_port: 8443,
    url: '/search?x=1&y=2',
    request_body: '{"key":1}',
  })
  expect(parsed.request_headers).not.toContain('hidden')
  expect(
    scenarioWithDefaults({ protocol: 'tcp', request_hex: 'ff' }, { request_body: 'plain' }),
  ).toMatchObject({ request_hex: null, request_body: 'plain' })
})
