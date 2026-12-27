import { test, expect, type Page } from '@playwright/test'
import { readFile } from 'node:fs/promises'

const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true })
const guide = (page: Page) => page.getByRole('dialog', { name: '新手指导' })

async function enter(page: Page) {
  await page.goto('/')
  await button(page, '跳过指导').click()
  await expect(page.getByRole('heading', { name: '工作台', exact: true })).toBeVisible()
  await expect(page.locator('.metrics strong').nth(1)).toHaveText('16')
}

async function getFile(page: Page, label: string, expectedName?: RegExp) {
  const download = page.waitForEvent('download')
  await page.getByRole('link', { name: label, exact: true }).click()
  const result = await download
  if (expectedName) expect(result.suggestedFilename()).toMatch(expectedName)
  return readFile(await result.path())
}

test('首次指导可键盘操作，焦点恢复并记忆完成状态', async ({ page }) => {
  await page.goto('/')
  const dialog = guide(page)
  await expect(dialog).toBeVisible()
  await expect(button(page, '跳过指导')).toBeFocused()
  await page.keyboard.press('Shift+Tab')
  await expect(button(page, '下一步')).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(button(page, '跳过指导')).toBeFocused()
  await page.keyboard.press('ArrowRight')
  await expect(dialog.getByRole('heading')).toContainText('项目')
  await page.keyboard.press('ArrowLeft')
  await expect(dialog.getByRole('heading')).toContainText('欢迎')
  await dialog.getByRole('button', { name: /第 5 步/ }).click()
  await page.keyboard.press('Escape')
  await expect(button(page, '新手指导')).toBeFocused()
  await button(page, '新手指导').click()
  await expect(dialog.getByRole('heading')).toContainText('欢迎')
  await dialog.getByRole('button', { name: /第 8 步/ }).click()
  await button(page, '开始使用').click()
  await page.reload()
  await expect(button(page, '新手指导')).toBeVisible()
  await expect(dialog).toHaveCount(0)
})

test('禁用浏览器存储时，移动端菜单仍可打开、返回和导航', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.addInitScript(() =>
    Object.defineProperty(window, 'localStorage', {
      get() {
        throw new DOMException('blocked', 'SecurityError')
      },
    }),
  )
  await enter(page)
  const toggle = button(page, '展开导航')
  await toggle.click()
  await expect(page.getByText('本地服务已连接')).toBeVisible()
  await expect(button(page, '关闭导航')).toBeFocused()
  await page.keyboard.press('Escape')
  await expect(toggle).toBeFocused()
  await toggle.click()
  await page.getByRole('navigation').getByText('网络知识库').click()
  await expect(page.getByRole('heading', { name: '网络知识库' })).toBeVisible()
  await button(page, '下一步').click()
  await expect(page.getByText(/2 \/ 3/)).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
})

test('路由资源失效可返回工作台', async ({ page }) => {
  await enter(page)
  await page.route('**/assets/Knowledge-*.js', (route) => route.abort())
  await page.getByRole('navigation').getByText('网络知识库').click()
  await expect(page.getByRole('alert')).toContainText('页面加载失败')
  await page.getByRole('link', { name: '返回工作台' }).click()
  await expect(page.getByRole('heading', { name: '工作台' })).toBeVisible()
})

test('模板、专家编辑、后台生成、逐包加载、下载与重新上传', async ({ page }) => {
  const errors: string[] = []
  page.on('pageerror', (err) => errors.push(err.message))
  page.on('console', (entry) => {
    if (['error', 'warning'].includes(entry.type())) errors.push(entry.text())
  })
  await enter(page)
  await page.getByRole('navigation').getByText('模板中心').click()
  await page.locator('article').filter({ hasText: 'HTTP GET 成功访问' }).getByText('使用模板').click()
  await page.getByLabel('服务端 IP', { exact: true }).fill('203.0.113.19')
  await expect(page.getByText('9 个数据包', { exact: true })).toBeVisible()
  await button(page, '专家').click()
  await button(page, '编辑 #4').click()
  await page.getByRole('dialog').getByLabel('TTL').fill('48')
  await button(page, '检查并应用').click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await button(page, '生成 PCAP').click()
  const data = await getFile(page, 'PCAP')
  const report = JSON.parse((await getFile(page, '报告 JSON')).toString())
  expect(report.passed).toBe(true)
  expect(report.capture_summary).toMatchObject({ source: 'synthetic', profile: 'lan', link_type: 'Ethernet' })
  expect(report.packets[3].layers.IPv4.ttl).toBe(48)
  expect(report.packets[3].dst).toBe('203.0.113.19')
  expect(data.readUInt32LE(20)).toBe(1)
  await button(page, 'HEX / ASCII').click()
  await expect(page.locator('.hex-view')).toContainText('GET /')
  await page.getByRole('navigation').getByText('PCAP 验证').click()
  await page
    .locator('input[type=file]')
    .setInputFiles({ name: 'test.pcap', mimeType: 'application/octet-stream', buffer: data })
  await button(page, '开始验证').click()
  await expect(page.getByText('失败 0', { exact: true })).toBeVisible()
  await expect(page.getByText('来源未知', { exact: true })).toBeVisible()
  const uploaded = JSON.parse((await getFile(page, '报告 JSON')).toString())
  expect(uploaded.capture_summary).toMatchObject({ source: 'unknown', profile: null, link_type: 'Ethernet' })
  expect(uploaded.capture_summary.interval_us).toEqual(report.capture_summary.interval_us)
  expect((await getFile(page, 'PCAP')).equals(data)).toBe(true)
  await button(page, '协议字段').click()
  await expect(page.locator('.layer-stack')).toContainText('203.0.113.19')
  expect(errors).toEqual([])
})

test('新建会话支持局域网模拟、零间隔和独立 FIN 确认', async ({ page }) => {
  await enter(page)
  await page.getByRole('navigation').getByText('手动构造').click()
  await expect(button(page, '局域网模拟')).toHaveAttribute('aria-pressed', 'true')
  await expect(page.getByLabel('往返时间 RTT（毫秒）')).toHaveValue('2')
  await expect(page.getByLabel('服务端处理（毫秒）')).toHaveValue('5')
  await expect(page.getByText('9 个数据包', { exact: true })).toBeVisible()
  await button(page, '固定间隔').click()
  await page.getByLabel('包间隔（秒）').fill('0')
  await button(page, '生成 PCAP').click()
  const fixed = JSON.parse((await getFile(page, '报告 JSON')).toString())
  expect(fixed.capture_summary).toMatchObject({
    source: 'synthetic',
    profile: 'fixed',
    duration_ms: 0,
    interval_us: { min: 0, median: 0, max: 0 },
  })
  await button(page, '局域网模拟').click()
  await page.getByLabel('往返时间 RTT（毫秒）').fill('3')
  await page.getByLabel('服务端处理（毫秒）').fill('0')
  await button(page, 'TCP').click()
  const close = page.getByRole('checkbox', { name: /独立确认响应和 FIN/ })
  await expect(close).not.toBeChecked()
  await close.check()
  await expect(page.getByText('11 个数据包', { exact: true })).toBeVisible()
  await button(page, '生成 PCAP').click()
  const report = JSON.parse((await getFile(page, '报告 JSON')).toString())
  expect(report.passed).toBe(true)
  expect(report.capture_summary).toMatchObject({ source: 'synthetic', profile: 'lan', ipv4_id_unique: 11 })
  expect(report.capture_summary.interval_us.max).toBe(3000)
  expect(report.packets.slice(-5).map((p: { flags: string }) => p.flags)).toEqual(['A', 'FA', 'A', 'FA', 'A'])
  await button(page, '验证结果').click()
  await expect(page.getByText('合成流量 · 局域网模拟')).toBeVisible()
  await page.getByText('抓包特征', { exact: true }).click()
  await expect(page.getByText('11 个包，11 个不同 ID')).toBeVisible()
  await page.getByRole('combobox', { name: '协议', exact: true }).selectOption('tcp')
  await button(page, 'TCP').click()
  await close.check()
  await page.getByLabel('连接方式').selectOption('handshake')
  await expect(close).toHaveCount(0)
  await page.getByLabel('连接方式').selectOption('rst')
  await expect(close).toHaveCount(0)
  await page.getByLabel('连接方式').selectOption('full')
  await expect(close).not.toBeChecked()
})

test('多轮 HTTP 复用一个连接并按轮次校验', async ({ page }) => {
  await enter(page)
  await page.getByRole('link', { name: '新建会话', exact: true }).first().click()
  await button(page, '多轮').click()
  await button(page, '添加一轮请求与响应').click()
  await expect(page.getByRole('checkbox', { name: /HTTP 流水线/ })).not.toBeChecked()
  await page.getByLabel('响应状态码').fill('404')
  await expect(page.getByText('12 个数据包', { exact: true })).toBeVisible()
  await button(page, '生成 PCAP').click()
  const report = JSON.parse((await getFile(page, '报告 JSON')).toString())
  expect(report.packets[8].layers.HTTP.status_code).toBe(404)
  expect(report.packets[8].layers.HTTP.message).toBe(2)
  expect(report.packets[0].sport).toBe(report.packets[6].sport)
})

test('矩阵批量制作、单条检查与清单下载', async ({ page }) => {
  await enter(page)
  await page.getByRole('navigation').getByText('批量制作').click()
  await button(page, '参数矩阵').click()
  await button(page, '预览并检查').click()
  await expect(page.locator('.batch-table tbody tr')).toHaveCount(8)
  await button(page, '开始制作').click()
  await expect(page.getByText(/已成功 8 条，失败 0 条/)).toBeVisible()
  const manifest = JSON.parse((await getFile(page, '清单 JSON')).toString())
  await button(page, manifest.items[0].file).click()
  await expect(page.getByRole('table', { name: /9 个数据包/ })).toBeVisible()
  const pcap = await getFile(page, '下载 PCAP', /^case-[a-f0-9]{8}-00001\.pcap$/)
  expect(pcap.readUInt32LE(20)).toBe(1)
  expect((await getFile(page, '批量 ZIP')).subarray(0, 2).toString()).toBe('PK')
})

test('下载失败时显示错误，重试保留中文文件名和正确扩展名', async ({ page }) => {
  await enter(page)
  await page.getByRole('navigation').getByText('手动构造').click()
  await page.getByLabel('任务名称').fill('中文验收')
  await button(page, '生成 PCAP').click()
  const files: string[] = []
  page.on('download', (file) => files.push(file.suggestedFilename()))
  await page.route('**/api/tasks/*/files/pcap', (route) => route.fulfill({
    status: 404,
    json: { code: 'FILE_NOT_FOUND', message: '文件不存在或尚未完成' },
  }), { times: 1 })
  await page.getByRole('link', { name: 'PCAP', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText('文件不存在或尚未完成')
  expect(files).toEqual([])
  const data = await getFile(page, 'PCAP', /^中文验收-[a-f0-9]{8}\.pcap$/)
  expect(data.readUInt32LE(20)).toBe(1)
  await expect(page.getByRole('alert')).toHaveCount(0)
  const report = JSON.parse((await getFile(page, '报告 JSON', /^report-[a-f0-9]{8}\.json$/)).toString())
  expect(report.passed).toBe(true)
  expect(files).toHaveLength(2)
})

test('验证失败可从任务详情重试，原始字节和失败报告保持可用', async ({ page }) => {
  await enter(page)
  await page.getByRole('navigation').getByText('PCAP 验证').click()
  const broken = Buffer.from('incomplete')
  await page.locator('input[type=file]').setInputFiles({
    name: 'incomplete.pcap', mimeType: 'application/octet-stream', buffer: broken,
  })
  await button(page, '开始验证').click()
  await page.getByRole('link', { name: '任务详情' }).click()
  await expect(button(page, '重试任务')).toBeVisible()
  const original = page.url()
  await button(page, '重试任务').click()
  await expect(page).not.toHaveURL(original)
  await expect(button(page, '重试任务')).toBeVisible()
  expect((await getFile(page, 'PCAP')).equals(broken)).toBe(true)
  expect(JSON.parse((await getFile(page, '报告 JSON')).toString()).passed).toBe(false)
  await page.goBack()
  await expect(page).toHaveURL(original)
  await expect(button(page, '重试任务')).toBeVisible()
})

test('低磁盘状态可进入清理页，重新检查恢复正常', async ({ page }) => {
  await page.route('**/api/ready', (route) => route.fulfill({
    status: 503, json: { ready: false, code: 'LOW_DISK_SPACE', message: '磁盘空间不足' },
  }))
  await enter(page)
  const warning = page.getByRole('alert').filter({ hasText: '磁盘空间不足' })
  await warning.getByRole('link', { name: '前往任务中心' }).click()
  await expect(button(page, '清理历史')).toBeVisible()
  await page.unroute('**/api/ready')
  await button(page, '重新检查空间').click()
  await expect(warning).toHaveCount(0)
  await expect(page.getByText('本地服务已连接')).toBeVisible()
})

test('项目导出导入、任务清理预览与确认', async ({ page }) => {
  await enter(page)
  await page.getByRole('navigation').getByText('项目管理').click()
  await button(page, '新建项目').click()
  await page.getByLabel('项目名称').fill('浏览器隔离测试')
  await button(page, '保存项目').click()
  const project = page.locator('article').filter({ hasText: '浏览器隔离测试' })
  await expect(project).toHaveCount(1)
  const download = page.waitForEvent('download')
  await project.getByText('导出 ZIP').click()
  await page.locator('input[type=file]').setInputFiles({
    name: 'project.zip',
    mimeType: 'application/zip',
    buffer: await readFile(await (await download).path()),
  })
  await expect(project).toHaveCount(2)
  await page.getByRole('navigation').getByText('手动构造').click()
  await button(page, '生成 PCAP').click()
  await expect(page.getByRole('link', { name: 'PCAP', exact: true })).toBeVisible()
  await page.getByRole('navigation').getByText('任务中心').click()
  await button(page, '清理历史').click()
  await page.getByRole('spinbutton').fill('0')
  await button(page, '预览清理').click()
  await expect(page.getByRole('status')).toContainText('永久删除 1 个任务')
  await button(page, '确认永久删除').click()
  await expect(page.getByRole('status')).toContainText('已清理 1 个任务')
  await button(page, '关闭').last().click()
  await expect(page.getByText('当前项目暂无任务', { exact: false })).toBeVisible()
})
