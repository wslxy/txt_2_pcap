import { test, expect, type Page } from '@playwright/test'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'

test('旧版服务和新版页面混用时提示版本差异，可重新检查', async ({ page }) => {
  const health = await (await page.request.get('/api/health')).json()
  const metadata = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'))
  expect(health.version).toBe(metadata.version)
  await page.route('**/api/health', (route) => route.fulfill({ json: { ...health, version: '0.9.1' } }))
  await open(page, 'tasks')
  const warning = page.getByRole('alert').filter({ hasText: '当前页面为' })
  await expect(warning).toContainText('本地服务为 0.9.1')
  await page.unroute('**/api/health')
  await warning.getByRole('button', { name: '重新检查版本' }).click()
  await expect(warning).toHaveCount(0)
})

async function make(page: Page, large = false) {
  const result = await page.request.post('/api/generate', {
    data: {
      name: '时间线选包',
      scenario: {
        seed: 71,
        start_time: 456,
        mss: 1024,
        response_body: large ? 'x'.repeat(121000) : '实际导出内容',
      },
    },
  })
  const task = await result.json()
  expect(task.status).toBe('success')
  const source = await (await page.request.get(task.downloads.pcap)).body()
  expect(task.capture_sha256).toBe(createHash('sha256').update(source).digest('hex'))
  return { task, source }
}
async function open(page: Page, route: string) {
  await page.goto('/#/' + route)
  await page.getByRole('button', { name: '跳过指导' }).click()
}
function records(data: Buffer) {
  const rows: Buffer[] = []
  for (let offset = 24; offset < data.length; ) {
    const end = offset + 16 + data.readUInt32LE(offset + 8)
    expect(end).toBeLessThanOrEqual(data.length)
    rows.push(data.subarray(offset, end))
    offset = end
  }
  return rows
}
async function verifyDownload(page: Page, source: Buffer, indices: number[]) {
  const pending = page.waitForEvent('download')
  await page.getByRole('button', { name: '导出选中包' }).click()
  const download = await pending
  expect(download.suggestedFilename()).toMatch(/^subset-[a-f0-9]{8}-\d+\.pcap$/)
  const file = await readFile(await download.path())
  const rows = records(source)
  expect(file.equals(Buffer.concat([source.subarray(0, 24), ...indices.map((n) => rows[n - 1])]))).toBe(true)
  await expect(page.locator('.subset-receipt')).toContainText(createHash('sha256').update(file).digest('hex'))
}

test('筛选后跨页选择、校验包号并按原始顺序导出帧与时间戳', async ({ page }) => {
  const { task, source } = await make(page, true)
  await open(page, 'tasks/' + task.id)
  await page.getByRole('button', { name: '选包导出' }).click()
  const input = page.getByLabel('原文件包号范围')
  await page.getByLabel('导出第 1 个包').check()
  await page.getByTitle('下一页').click()
  await page.getByLabel('导出第 101 个包').check()
  await input.fill('6, 3-2')
  await input.press('Enter')
  await expect(page.getByRole('alert')).toContainText('起始包号')
  await expect(page.getByText('已选 2 包')).toBeVisible()
  await input.fill('6, 9999')
  await input.press('Enter')
  await expect(page.getByRole('alert')).toContainText('没有第 9999 个包')
  await input.fill('#6，1-3,1')
  await page.getByRole('button', { name: '加入' }).click()
  await expect(page.getByText('已选 5 包')).toBeVisible()
  await page.getByTitle('筛选数据包').click()
  await page.getByRole('searchbox', { name: '筛选数据包' }).fill('#6')
  await expect(page.getByText('含筛选外 4 包')).toBeVisible()
  await verifyDownload(page, source, [1, 2, 3, 6, 101])
  await page.getByRole('button', { name: '仅选全部匹配项 (1)' }).click()
  await verifyDownload(page, source, [6])
  await page.getByRole('button', { name: '清空选择' }).click()
  await expect(page.getByRole('button', { name: '导出选中包' })).toBeDisabled()
})

test('会话反向流预选原包，下载摘要不符时阻止保存并允许重试', async ({ page }) => {
  const { task, source } = await make(page)
  await page.setViewportSize({ width: 390, height: 844 })
  await open(page, 'analysis?task=' + task.id)
  await page.getByRole('button', { name: '反向', exact: true }).click()
  await page.getByRole('link', { name: '选包导出' }).click()
  await expect(page.getByText('已选 4 包')).toBeVisible()
  await expect(page.getByLabel('导出第 6 个包')).toBeChecked()
  await expect(page.getByLabel('导出第 4 个包')).not.toBeChecked()
  const downloads: string[] = []
  page.on('download', (d) => downloads.push(d.suggestedFilename()))
  await page.route(
    '**/subset',
    async (route) => {
      const response = await route.fetch()
      await route.fulfill({
        response,
        headers: { ...response.headers(), 'x-capture-sha256': '0'.repeat(64) },
      })
    },
    { times: 1 },
  )
  await page.getByRole('button', { name: '导出选中包' }).click()
  await expect(page.getByRole('alert')).toContainText('SHA-256 校验失败')
  expect(downloads).toHaveLength(0)
  await verifyDownload(page, source, [2, 5, 6, 8])
  await expect(page.getByRole('alert')).toHaveCount(0)
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
})

test('任务中心按项目查找重复原件，显示摘要并排除其他文件', async ({ page }) => {
  const project = (
    await (await page.request.post('/api/projects', { data: { name: '抓包去重测试' } })).json()
  ).id
  // Distinct start time keeps the fixture separate from previous suites in default.
  const material = await page.request.post('/api/generate', {
    data: { name: '查找原件', scenario: { seed: 984, start_time: 156700 } },
  })
  const task = await material.json()
  const data = await (await page.request.get(task.downloads.pcap)).body()
  for (const id of ['default', project]) {
    const upload = await page.request.post('/api/validate?project_id=' + id, {
      multipart: { file: { name: '文件改名.pcap', mimeType: 'application/vnd.tcpdump.pcap', buffer: data } },
    })
    expect((await upload.json()).capture_sha256).toBe(task.capture_sha256)
  }
  await open(page, 'tasks')
  await page.getByLabel('仅重复抓包').check()
  await page.getByRole('searchbox', { name: '搜索任务' }).fill(task.capture_sha256.toUpperCase())
  const rows = page.locator('.task-table tbody tr')
  await expect(rows).toHaveCount(2)
  await rows
    .first()
    .getByRole('button', { name: /相同抓包 × 2/ })
    .click()
  await expect(page.locator('.duplicate-group')).toContainText(task.capture_sha256)
  await expect(rows).toHaveCount(2)
  await page.setViewportSize({ width: 390, height: 844 })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  await page.getByRole('link', { name: '查找原件', exact: true }).click()
  await expect(page.locator('.capture-digest')).toContainText(task.capture_sha256)
  await expect(page.getByRole('button', { name: '复制 SHA-256' })).toBeVisible()
})
