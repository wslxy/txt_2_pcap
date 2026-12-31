import { expect, test, type Page } from '@playwright/test'
import { readFile } from 'node:fs/promises'

const input = (page: Page) => page.locator('.validate input[type=file]')
const upload = (name: string, buffer: Buffer) => ({ name, buffer, mimeType: 'application/octet-stream' })
const counts = (page: Page) => page.getByRole('progressbar', { name: '文件处理进度' })
const start = (page: Page) => page.getByRole('button', { name: /^开始验证/ })
const resume = (page: Page) => page.getByRole('button', { name: /^继续验证/ })
const summaryUrl = /\/api\/jobs\/[a-f0-9]{32}\?.*summary=true/

async function openQueue(page: Page) {
  const made = await page.request.post('/api/generate', {
    data: { scenario: { seed: 42, start_time: 100, response_body: 'local-private-payload' } },
  })
  const capture = await made.json()
  expect(capture.status).toBe('success')
  const data = await (await page.request.get(capture.downloads.pcap)).body()
  expect(data.readUInt32LE(0)).toBe(0xa1b2c3d4)
  await page.goto('/#/validate')
  await page.getByRole('button', { name: '跳过指导' }).click()
  await expect(page.getByRole('heading', { name: 'PCAP 验证', exact: true })).toBeVisible()
  return data
}

// Wrap the same captured Ethernet frames in an independent little-endian PCAPNG section.
function asPcapng(pcap: Buffer) {
  const chunks = [
    Buffer.from(
      '0a0d0d0a1c0000004d3c2b1a01000000ffffffffffffffff1c000000' + '010000001400000001000000ffff000014000000',
      'hex',
    ),
  ]
  for (let pos = 24; pos < pcap.length; ) {
    const length = pcap.readUInt32LE(pos + 8)
    const block = Buffer.alloc(32 + Math.ceil(length / 4) * 4)
    block.writeUInt32LE(6, 0)
    block.writeUInt32LE(block.length, 4)
    block.writeUInt32LE(pcap.readUInt32LE(pos) * 1e6 + pcap.readUInt32LE(pos + 4), 16)
    block.writeUInt32LE(length, 20)
    block.writeUInt32LE(length, 24)
    pcap.copy(block, 28, pos + 16, pos + 16 + length)
    block.writeUInt32LE(block.length, block.length - 4)
    chunks.push(block)
    pos += 16 + length
  }
  return Buffer.concat(chunks)
}

test('多选 PCAP 和 PCAPNG，错误后继续、只重试失败项并导出统计', async ({ page }) => {
  const data = await openQueue(page)
  const urls: string[] = []
  page.on('request', (req) => {
    if (req.method() === 'POST' && req.url().includes('/api/jobs/')) urls.push(req.url())
  })
  await input(page).setInputFiles([
    upload('private-name.pcap', data),
    upload('broken.cap', Buffer.from('truncated')),
    upload('secret.pcapng', asPcapng(data)),
    upload('ignore.txt', data),
  ])
  await expect(start(page)).toContainText('3 份')
  const summary = page.waitForResponse((r) => summaryUrl.test(r.url()))
  await start(page).click()
  const light = await (await summary).json()
  for (const field of ['packets', 'report', 'logs', 'input_snapshot']) expect(light).not.toHaveProperty(field)
  await expect(counts(page)).toHaveAttribute('value', '4')
  expect(urls).toHaveLength(3)
  const rows = page.locator('.multi-files li')
  await expect(rows.nth(0)).toContainText('9 包')
  await expect(rows.nth(0)).toContainText('结构通过')
  await expect(rows.nth(0)).toContainText('语义通过')
  await expect(rows.nth(1)).toContainText('失败')
  await expect(rows.nth(2)).toContainText('9 包')
  await expect(rows.nth(3).getByRole('link')).toHaveCount(0)
  const original = await rows.nth(1).getByRole('link').getAttribute('href')
  expect(original).toBeTruthy()
  const retry = page.getByRole('button', { name: /仅重试失败项/ })
  await retry.click()
  await expect(retry).toBeVisible()
  await expect(rows.nth(1).getByRole('link')).not.toHaveAttribute('href', original!)
  expect(urls).toHaveLength(4)
  expect(urls[3]).toContain('/jobs/' + original!.split('/').at(-1) + '/retry')
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: '导出统计清单 JSON' }).click()
  const text = await readFile(await (await download).path(), 'utf8')
  expect(text).not.toMatch(/private|secret|broken|ignore|pcap|[0-9a-f]{32}/i)
  const dataSummary = JSON.parse(text)
  expect(dataSummary).toMatchObject({ total: 4, completed: 2, failed: 1, packets: 18 })
  expect(dataSummary.rows[0]).toMatchObject({ wire: 'passed', semantic: 'passed', packets: 9 })
  expect(dataSummary.rows.map((row: { status: string }) => row.status)).toEqual([
    'success',
    'failed',
    'success',
    'skipped',
  ])
  const compare = page.getByRole('link', { name: '对比所选抓包' })
  await page.getByLabel('对比第 1 份').uncheck()
  await expect(compare).toHaveCount(0)
  await page.getByLabel('对比第 1 份').check()
  const newTab = page.context().waitForEvent('page')
  await compare.click()
  const result = await newTab
  await expect(result.getByText('会话载荷一致', { exact: true })).toBeVisible()
  await expect(result.getByText('文件字节不同', { exact: true })).toBeVisible()
  await result.close()
  await expect(counts(page)).toHaveAttribute('value', '4')
})

test('拖入文件后停止并继续，移动端长文件名不溢出', async ({ page }) => {
  const data = await openQueue(page)
  await page.setViewportSize({ width: 390, height: 844 })
  const dropped = await page.evaluateHandle(
    (bytes) => {
      const list = new DataTransfer()
      for (const name of ['A'.repeat(100) + '.pcap', 'next.cap'])
        list.items.add(new File([new Uint8Array(bytes)], name))
      return list
    },
    [...data],
  )
  await page.locator('.drop-zone').dispatchEvent('drop', { dataTransfer: dropped })
  await dropped.dispose()
  const posts: string[] = []
  page.on('request', (req) => {
    if (req.url().includes('/api/jobs/validate?')) posts.push(req.url())
  })
  let release!: () => void
  const gate = new Promise<void>((resolve) => {
    release = resolve
  })
  await page.route(
    summaryUrl,
    async (route) => {
      await gate
      await route.continue()
    },
    { times: 1 },
  )
  const accepted = page.waitForRequest(summaryUrl)
  await start(page).click()
  await accepted
  await page.getByRole('button', { name: '停止队列' }).click()
  await expect(page.getByRole('button', { name: '当前文件完成后停止' })).toBeDisabled()
  release()
  await expect(resume(page)).toBeVisible()
  await expect(counts(page)).toHaveAttribute('value', '1')
  expect(posts).toHaveLength(1)
  await resume(page).click()
  await expect(counts(page)).toHaveAttribute('value', '2')
  expect(posts).toHaveLength(2)
  await expect(page.getByRole('link', { name: '对比所选抓包' })).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
})

test('数量和合计大小超限时不提交，查询异常后复用原任务', async ({ page }) => {
  const data = await openQueue(page)
  const posts: string[] = []
  page.on('request', (req) => {
    if (req.url().includes('/api/jobs/validate?')) posts.push(req.url())
  })
  await input(page).setInputFiles(Array.from({ length: 21 }, (_, i) => upload(i + '.pcap', data)))
  await expect(page.getByRole('alert')).toContainText('最多选择 20 份')
  await expect(start(page)).toBeDisabled()
  await input(page).evaluate((node) => {
    const files = new DataTransfer()
    const block = new Blob([new ArrayBuffer(16 * 1024 * 1024)])
    for (let i = 0; i < 5; i++) files.items.add(new File([block], i + '.pcap'))
    const field = node as HTMLInputElement
    field.files = files.files
    field.dispatchEvent(new Event('change', { bubbles: true }))
  })
  await expect(page.getByRole('alert')).toContainText('合计超出 64 MiB')
  await expect(start(page)).toBeDisabled()
  expect(posts).toHaveLength(0)
  await input(page).setInputFiles([upload('a.pcap', data), upload('b.pcap', data)])
  await page.route(summaryUrl, (route) => route.abort('connectionreset'), { times: 1 })
  await start(page).click()
  await expect(page.getByText('查询中断', { exact: true })).toBeVisible()
  const first = page.getByRole('link', { name: '第 1 份任务详情' })
  const href = await first.getAttribute('href')
  expect(posts).toHaveLength(1)
  await resume(page).click()
  await expect(counts(page)).toHaveAttribute('value', '2')
  await expect(first).toHaveAttribute('href', href!)
  expect(posts).toHaveLength(2)
})

test('切换项目时不再提交队列中的其他抓包', async ({ page }) => {
  const project = await (await page.request.post('/api/projects', { data: { name: '新验证项目' } })).json()
  try {
    const data = await openQueue(page)
    const posts: string[] = []
    page.on('request', (req) => {
      if (req.url().includes('/api/jobs/validate?')) posts.push(req.url())
    })
    await input(page).setInputFiles([upload('a.pcap', data), upload('b.pcap', data)])
    let release!: () => void
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    await page.route(
      summaryUrl,
      async (route) => {
        await gate
        await route.continue()
      },
      { times: 1 },
    )
    const accepted = page.waitForRequest(summaryUrl)
    await start(page).click()
    await accepted
    await page.getByLabel('当前项目').selectOption(project.id)
    await expect(page.locator('.multi-validate')).toHaveCount(0)
    release()
    await expect(start(page)).toBeDisabled()
    await page.getByRole('link', { name: '任务历史' }).click()
    await expect(page).toHaveURL(/#\/tasks$/)
    expect(posts).toHaveLength(1)
    expect(posts[0]).toContain('project_id=default')
    expect(await (await page.request.get('/api/tasks?project_id=' + project.id)).json()).toEqual([])
  } finally {
    await page.request.delete('/api/projects/' + project.id)
  }
})
