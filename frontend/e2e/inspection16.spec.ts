import { expect, test, type Page, type APIRequestContext } from '@playwright/test'
import { readFile } from 'node:fs/promises'

const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true })
const fileField = (page: Page) => page.locator('.validate > section input[type=file]')
const file = (name: string, buffer: Buffer) => ({ name, buffer, mimeType: 'application/octet-stream' })
async function open(page: Page, options = '') {
  await page.goto('/#/validate' + options)
  await button(page, '跳过指导').click()
  await expect(page.getByRole('heading', { name: 'PCAP 验证' })).toBeVisible()
}
async function sample(request: APIRequestContext, extra: Record<string, unknown> = {}) {
  const task = await (
    await request.post('/api/generate', {
      data: {
        scenario: {
          seed: 42,
          start_time: 100,
          host: 'private.example.test',
          request_headers: 'Cookie: demo=PRIVATE-1234',
          response_body: 'ok',
          ...extra,
        },
      },
    })
  ).json()
  expect(task.status).toBe('success')
  const raw = await (await request.get(task.downloads.pcap)).body()
  expect(raw.readUInt32LE(0)).toBe(0xa1b2c3d4)
  return raw
}
async function tasks(request: APIRequestContext) {
  return (await request.get('/api/tasks')).json()
}
async function download(page: Page, name: string, nth = 0) {
  const pending = page.waitForEvent('download')
  await button(page, name).nth(nth).click()
  const result = await pending
  return { name: result.suggestedFilename(), bytes: await readFile(await result.path()) }
}
function records(raw: Buffer) {
  const result = []
  for (let start = 24; start < raw.length; ) {
    const end = start + 16 + raw.readUInt32LE(start + 8)
    expect(end).toBeLessThanOrEqual(raw.length)
    result.push(raw.subarray(start, end))
    start = end
  }
  return result
}
function ng(raw: Buffer) {
  const parts = [
    Buffer.from(
      '0a0d0d0a1c0000004d3c2b1a01000000ffffffffffffffff1c000000' +
        '010000002000000001000000ffff000009000100090000000000000020000000',
      'hex',
    ),
  ]
  const first = records(raw)[0]
  const b = Buffer.alloc(32 + Math.ceil((first.length - 16) / 4) * 4)
  b.writeUInt32LE(6)
  b.writeUInt32LE(b.length, 4)
  b.writeUInt32LE(23, 12)
  b.writeUInt32LE(999, 16)
  b.writeUInt32LE(first.length - 16, 20)
  b.writeUInt32LE(first.length - 16, 24)
  first.copy(b, 28, 16)
  b.writeUInt32LE(b.length, b.length - 4)
  return Buffer.concat([...parts, b])
}

test('临时检查可看原始帧，统计模式不返回原文，切换或清除后不增加任务', async ({ page, request }) => {
  const raw = await sample(request),
    before = await tasks(request)
  await open(page)
  await expect(page.getByText(/明文配置和报告将保存在当前项目/)).toBeVisible()
  await button(page, '临时验证').click()
  await page.getByLabel('记住验证模式').check()
  await page.reload()
  await expect(button(page, '临时验证')).toHaveAttribute('aria-pressed', 'true')
  await fileField(page).setInputFiles(file('private.pcap', raw))
  const posted = page.waitForRequest((r) => r.url().includes('/api/inspect?'))
  await button(page, '开始验证').click()
  const body = await posted
  expect(body.headers()['content-type']).toBe('application/octet-stream')
  expect(body.url()).not.toContain('private')
  await expect(page.getByText('未写入历史')).toBeVisible()
  await button(page, 'HEX / ASCII').click()
  await expect(page.locator('.hex-view')).toContainText('GET /')
  expect((await download(page, '下载统计摘要 JSON')).bytes.toString()).not.toMatch(/private|192\.168\./i)
  await button(page, '仅统计').click()
  await expect(page.locator('.hex-view')).toHaveCount(0)
  const light = page.waitForResponse((r) => r.url().includes('/api/inspect?summary_only=true'))
  await button(page, '开始验证').click()
  expect(await (await light).text()).not.toMatch(/private|192\.168\.|wire_b64/i)
  await expect(page.getByRole('heading', { name: '检查统计' })).toBeVisible()
  await expect(button(page, 'HEX / ASCII')).toHaveCount(0)
  await button(page, '清除本次结果').click()
  await expect(button(page, '开始验证')).toBeDisabled()
  expect(await tasks(request)).toEqual(before)
  expect(await page.evaluate(() => JSON.stringify([sessionStorage, localStorage]))).not.toMatch(
    /PRIVATE-1234|private\.pcap/,
  )
})

test('临时多文件验证、错误后继续和明细复查不写任务', async ({ page, request }) => {
  const raw = await sample(request),
    before = await tasks(request)
  await open(page, '?privacy=temporary')
  await fileField(page).setInputFiles([
    file('a.pcap', raw),
    file('private.cap', Buffer.from('bad')),
    file('b.pcap', raw),
  ])
  await page.getByRole('button', { name: /开始验证/ }).click()
  await expect(page.getByRole('progressbar', { name: '文件处理进度' })).toHaveAttribute('value', '3')
  await expect(page.locator('.multi-progress')).toContainText('失败 1')
  await expect(page.getByRole('link', { name: '对比所选抓包' })).toHaveCount(0)
  await button(page, '第 3 份详情').click()
  await expect(page.locator('.inspection-result')).toContainText('未写入历史')
  await button(page, '清除本次结果').click()
  await expect(page.locator('.inspection-result')).toHaveCount(0)
  await page.setViewportSize({ width: 390, height: 844 })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  await button(page, '清除本次队列').click()
  expect(await tasks(request)).toEqual(before)
})

test('本地合并按时间排列，筛选包号与五元组，回读精确时刻和帧内容', async ({ page, request }) => {
  const early = await sample(request)
  const late = await sample(request, { start_time: 200, server_ip: '203.0.113.99' })
  const before = await tasks(request)
  await open(page, '?tools=1')
  const posts: string[] = []
  page.on('request', (r) => {
    if (r.method() === 'POST') posts.push(r.url())
  })
  await page.getByLabel('选择预扫文件').setInputFiles([file('late.pcap', late), file('early.pcap', early)])
  await button(page, '开始预扫').click()
  await expect(page.getByText('预计输出 1 份 · 18 包')).toBeVisible()
  await expect(page.getByLabel('按原始时间从早到晚排列')).toBeChecked()
  await page.getByLabel('输出文件名').fill('本地-试验')
  const combined = await download(page, '下载 PCAP')
  expect(combined.name).toBe('本地-试验.pcap')
  expect(combined.bytes.equals(Buffer.concat([early, late.subarray(24)]))).toBe(true)
  await page.getByLabel('双向连接').selectOption('1')
  await page.getByLabel('起始包号').fill('4')
  await page.getByLabel('结束包号').fill('6')
  await page.getByLabel('每份包数上限').fill('2')
  await button(page, '预览输出').click()
  await expect(page.getByText('预计输出 2 份 · 3 包')).toBeVisible()
  const archive = await download(page, '下载全部分卷 ZIP')
  expect(archive.name).toBe('本地-试验-parts.zip')
  const zip = archive.bytes
  expect(zip.readUInt32LE(zip.length - 22)).toBe(0x06054b50)
  expect(zip.readUInt16LE(zip.length - 12)).toBe(2)
  let pos = 0
  for (const [i, frames] of [records(late).slice(3, 5), records(late).slice(5, 6)].entries()) {
    expect(zip.readUInt32LE(pos)).toBe(0x04034b50)
    const length = zip.readUInt32LE(pos + 18)
    const first = pos + 30 + zip.readUInt16LE(pos + 26)
    expect(zip.toString('utf8', pos + 30, first)).toBe('本地-试验-00' + (i + 1) + '.pcap')
    expect(zip.subarray(first, first + length).equals(Buffer.concat([late.subarray(0, 24), ...frames]))).toBe(
      true,
    )
    pos = first + length
  }
  expect(zip.readUInt32LE(pos)).toBe(0x02014b50)
  expect(
    (await download(page, '下载 PCAP', 0)).bytes.equals(
      Buffer.concat([late.subarray(0, 24), ...records(late).slice(3, 5)]),
    ),
  ).toBe(true)
  await button(page, '重置条件').click()
  await page.getByLabel('按协议筛选').selectOption('TCP')
  await page.getByLabel('结束秒数').fill('0.2')
  await button(page, '预览输出').click()
  await expect(page.getByText('预计输出 1 份 · 3 包')).toBeVisible()
  await page.setViewportSize({ width: 390, height: 844 })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  await button(page, '重置条件').click()
  await page.getByLabel('双向连接').selectOption('2')
  await button(page, '预览输出').click()
  await button(page, '带去验证').click()
  await expect(button(page, '临时验证')).toHaveAttribute('aria-pressed', 'true')
  expect(posts).toEqual([])
  await button(page, '开始验证').click()
  await expect(page.locator('.inspection-result')).toContainText('结构通过')
  expect(await tasks(request)).toEqual(before)
})

test('PCAPNG 纳秒时钟原样提取，坏尾与不兼容接口均能阻止下载', async ({ page, request }) => {
  const raw = await sample(request),
    pcapng = ng(raw)
  await open(page, '?tools=1')
  const source = page.getByLabel('选择预扫文件')
  await source.setInputFiles(file('source.pcapng', pcapng))
  await button(page, '开始预扫').click()
  const exported = (await download(page, '下载 PCAP')).bytes
  const stamp = 23n * 4294967296n + 999n
  expect(exported.readUInt32LE(0)).toBe(0xa1b23c4d)
  expect(exported.readUInt32LE(24)).toBe(Number(stamp / 1000000000n))
  expect(exported.readUInt32LE(28)).toBe(Number(stamp % 1000000000n))
  expect(exported.subarray(40).equals(records(raw)[0].subarray(16))).toBe(true)
  for (const broken of [raw.subarray(0, -1), pcapng.subarray(0, -1)]) {
    await source.setInputFiles(file('truncated.cap', broken))
    await button(page, '开始预扫').click()
    await expect(page.getByRole('alert')).toContainText('截断')
    await expect(button(page, '下载 PCAP')).toHaveCount(0)
  }
  const other = Buffer.from(raw)
  other.writeUInt32LE(0, 20)
  await source.setInputFiles([file('raw.pcap', raw), file('other.cap', other)])
  await button(page, '开始预扫').click()
  await expect(page.getByRole('alert')).toContainText('相同链路类型')
  await expect(button(page, '下载 PCAP')).toHaveCount(0)
})

test('超过直接上传限制时可本地预扫、按时间分卷并验证，不会上传整份文件', async ({ page, request }) => {
  const raw = await sample(request, {
    protocol: 'udp',
    request_headers: '',
    request_body: 'X'.repeat(64000),
    response_body: 'ok',
  })
  const packet = records(raw)[0]
  await open(page)
  const posts: string[] = []
  page.on('request', (r) => {
    if (r.method() === 'POST') posts.push(r.url())
  })
  // Build the fixture exclusively in the page; the browser only reads it in worker windows.
  await fileField(page).evaluate(
    (el, { head, packet, n }) => {
      const chunks: BlobPart[] = [new Uint8Array(head)]
      const record = new Uint8Array(packet)
      for (let i = 0; i < n; i++) {
        new DataView(record.buffer).setUint32(0, 100 + i, true)
        chunks.push(new Blob([record]))
      }
      const list = new DataTransfer()
      list.items.add(new File(chunks, 'large.pcap'))
      const input = el as HTMLInputElement
      input.files = list.files
      input.dispatchEvent(new Event('change', { bubbles: true }))
    },
    { head: [...raw.subarray(0, 24)], packet: [...packet], n: 300 },
  )
  await expect(page.getByRole('alert')).toContainText('16 MiB')
  await button(page, '先在浏览器分割文件').click()
  await button(page, '开始预扫').click()
  await expect(page.getByText('预计输出 2 份 · 300 包')).toBeVisible()
  await page.getByLabel('每份时长').fill('100')
  await button(page, '预览输出').click()
  await expect(page.getByText('预计输出 3 份 · 300 包')).toBeVisible()
  await page.getByLabel('每份包数上限').fill('0')
  await button(page, '预览输出').click()
  await expect(page.getByRole('alert')).toContainText('1 至 5000')
  await expect(button(page, '下载 PCAP')).toHaveCount(0)
  await page.getByLabel('每份包数上限').fill('1')
  await button(page, '预览输出').click()
  await expect(page.getByText('预计输出 300 份 · 300 包')).toBeVisible()
  const chosen = await download(page, '下载 PCAP')
  expect(chosen.bytes.equals(Buffer.concat([raw.subarray(0, 24), packet]))).toBe(true)
  expect(posts).toHaveLength(0)
})
