import { test, expect, type Page } from '@playwright/test'
import { readFile } from 'node:fs/promises'

const b = (page: Page, name: string) => page.getByRole('button', { name, exact: true })
const f = (page: Page, name: string) => page.getByLabel(name, { exact: true })
async function open(page: Page, route: string) {
  await page.goto('/#/' + route)
  await b(page, '跳过指导').click()
}

test('入门实验实际生成三个协议的可下载数据包并定位相应帧', async ({ page }) => {
  await page.goto('/')
  await b(page, '动手做第一个 PCAP').click()
  for (const [title, label, value, index, needle] of [
    ['HTTP 访问', '请求路径', '/learn16', 4, 'GET /learn16 HTTP/1.1'],
    ['DNS 解析', '查询域名', 'sample.example.test', 2, 'sample'],
    ['Ping 回显', '回显正文', '实验回显', 2, '实验回显'],
  ] as const) {
    await b(page, title).click()
    await f(page, label).fill(value)
    await b(page, '生成实验抓包').click()
    const dl = b(page, '下载实验 PCAP')
    await expect(dl).toBeDisabled()
    await b(page, '查看第 ' + index + ' 包').click()
    await expect(b(page, '选择第 ' + index + ' 个包')).toHaveAttribute('aria-pressed', 'true')
    const download = page.waitForEvent('download')
    await dl.click()
    const file = await readFile(await (await download).path())
    expect(file.readUInt32LE(0)).toBe(0xa1b2c3d4)
    expect(file.includes(Buffer.from(needle))).toBe(true)
    await expect(page.getByText(/实验完成/)).toBeVisible()
  }
})

test('Ctrl+S 创建本机版本，自动保存、重载、恢复历史、另存副本与删除', async ({ page }) => {
  const proj = await (
    await page.request.post('/api/projects', { data: { name: '本机草稿浏览器测试' } })
  ).json()
  await open(page, 'builder')
  const routeKey = await page.evaluate(() => window.history.state?.key ?? null)
  await f(page, '当前项目').selectOption(proj.id)
  await expect(f(page, '当前项目')).toHaveValue(proj.id)
  const ip = f(page, '服务端 IP')
  await ip.fill('203.0.113.87')
  await page.keyboard.press('Control+z')
  await expect(ip).toHaveValue('203.0.113.10')
  await page.keyboard.press('Control+y')
  await expect(ip).toHaveValue('203.0.113.87')
  await page.keyboard.press('Control+s')
  await f(page, '草稿名称').fill('我的订单测试草稿')
  expect(await page.evaluate(() => window.history.state?.key ?? null)).toEqual(routeKey)
  await page.getByRole('checkbox', { name: /自动保存/ }).check()
  await b(page, '确认保存').click()
  await expect(page.locator('.draft-status')).toContainText('v1')
  const saved = await (await page.request.get('/api/projects/' + proj.id + '/drafts')).json()
  expect(saved).toHaveLength(1)
  expect(saved[0].name).toBe('我的订单测试草稿')
  await ip.fill('203.0.113.88')
  await expect(page.locator('.draft-status')).toContainText('v2')
  await page.reload()
  await page.getByRole('link', { name: '继续上次编辑' }).click()
  await expect(ip).toHaveValue('203.0.113.88')
  await b(page, '本机草稿 (1)').click()
  await b(page, '历史版本').click()
  await page.getByRole('link', { name: /打开 v1/ }).click()
  await expect(ip).toHaveValue('203.0.113.87')
  await b(page, '保存草稿').click()
  await f(page, '草稿名称').fill('保留第一版')
  await b(page, '确认保存').click()
  await b(page, '本机草稿 (2)').click()
  await b(page, '删除草稿 保留第一版').click()
  await b(page, '删除全部版本').click()
  await expect(page.getByRole('dialog')).not.toContainText('保留第一版')
  expect((await (await page.request.get('/api/tasks?project_id=' + proj.id)).json()).length).toBe(0)
  await page.request.delete('/api/projects/' + proj.id)
})

test('验证任务转副本自动移除敏感数据，修改 HTTP 后新建任务、对比与工具箱联动', async ({ page, request }) => {
  const made = await (
    await request.post('/api/generate', {
      data: {
        scenario: {
          url: '/orders?token=PRIVATE16',
          request_headers: 'Cookie: PRIVATE16',
          response_body: 'success',
        },
      },
    })
  ).json()
  const source = await (await request.get(made.downloads.pcap)).body()
  const task = await (
    await request.post('/api/validate', {
      multipart: { file: { name: '订单查询.pcap', mimeType: 'application/octet-stream', buffer: source } },
    })
  ).json()
  await open(page, 'tasks/' + task.id)
  await b(page, '编辑会话副本').click()
  await b(page, '预览副本').click()
  await expect(page.getByRole('dialog')).toContainText('已去掉 URL 查询串')
  await b(page, '载入构造器').click()
  await b(page, '请求').click()
  await expect(f(page, 'URL')).toHaveValue('/orders')
  await f(page, 'URL').fill('/another')
  expect(await page.evaluate(() => JSON.stringify(history.state))).not.toContain('orders')
  await b(page, '生成 PCAP').click()
  const dl = page.waitForEvent('download')
  await page.getByRole('link', { name: 'PCAP', exact: true }).click()
  const saved = await readFile(await (await dl).path())
  expect(saved.includes(Buffer.from('GET /another'))).toBe(true)
  expect(saved.includes(Buffer.from('PRIVATE16'))).toBe(false)
  expect((await (await request.get(task.downloads.pcap)).body()).equals(source)).toBe(true)
  await page.getByRole('link', { name: '对比修改前后' }).click()
  await expect(page.getByText('会话载荷不同', { exact: true })).toBeVisible()
  await page.locator('.analysis-picker').last().getByRole('link', { name: '任务详情' }).click()
  await b(page, 'HEX / ASCII').click()
  await page.getByRole('button', { name: /在工具箱查看载荷/ }).click()
  await expect(f(page, '转换结果')).toHaveValue(/GET \/another/)
  expect(await page.evaluate(() => JSON.stringify(history.state))).not.toContain('another')
})

test('项目分组导出仅导出勾选任务且能再次导入', async ({ page, request }) => {
  const p = await (await request.post('/api/projects', { data: { name: '分组备份验证' } })).json()
  for (const name of ['需要备份', '跳过此记录'])
    await request.post('/api/generate', { data: { project_id: p.id, name } })
  await open(page, 'projects')
  const row = page.locator('article').filter({ hasText: '分组备份验证' })
  await row.getByText('分组导出').click()
  await page.getByRole('checkbox', { name: /跳过此记录/ }).uncheck()
  await expect(page.getByText('已选 1 / 2 项')).toBeVisible()
  const wait = page.waitForEvent('download')
  await b(page, '下载第 1 组').click()
  const zip = await readFile(await (await wait).path())
  const imported = await (
    await request.post('/api/projects/import', {
      multipart: { file: { name: 'p.zip', mimeType: 'application/zip', buffer: zip } },
    })
  ).json()
  const rows = await (await request.get('/api/tasks?project_id=' + imported.id)).json()
  expect(rows.map((v: { name: string }) => v.name)).toEqual(['需要备份'])
})

test('载入旧临时内容会与已保存的草稿断开，避免自动覆盖', async ({ page, request }) => {
  const project = (await (await request.post('/api/projects', { data: { name: '自动保存隔离' } })).json()).id
  const base = '/api/projects/' + project + '/drafts'
  const first = await (
    await request.post(base, { data: { name: 'A', scenario: { server_ip: '203.0.113.101' } } })
  ).json()
  await open(page, 'builder')
  await f(page, '当前项目').selectOption(project)
  const ip = f(page, '服务端 IP')
  await ip.fill('203.0.113.112')
  await page.getByRole('navigation').getByText('工作台').click()
  await page.locator('.resume-actions').getByText('A', { exact: true }).click()
  await expect(ip).toHaveValue('203.0.113.101')
  await b(page, '保存草稿').click()
  await page.getByRole('checkbox', { name: /自动保存/ }).check()
  await b(page, '保存新版本').click()
  await expect(page.locator('.draft-status')).toContainText('v2')
  await b(page, '恢复草稿').click()
  await expect(ip).toHaveValue('203.0.113.112')
  await expect(page.locator('.draft-status')).toHaveCount(0)
  await page.keyboard.press('Control+s')
  await expect(b(page, '确认保存')).toBeVisible()
  await b(page, '取消').click()
  const original = await (await request.get(base + '/' + first.id)).json()
  expect(original.revision).toBe(2)
  expect(original.scenario.server_ip).toBe('203.0.113.101')
})

test('全局搜索、模板收藏、窄屏外观和紧凑布局保留', async ({ page }) => {
  await open(page, 'templates')
  const pin = b(page, '收藏模板 HTTP GET 成功访问')
  await pin.click()
  await b(page, '收藏').click()
  await expect(pin).toHaveAttribute('aria-pressed', 'true')
  await page.keyboard.press('Control+k')
  const query = f(page, '全局搜索')
  await query.fill('快速转换')
  await query.press('Enter')
  await expect(page.getByRole('heading', { name: '快速转换', exact: true })).toBeVisible()
  await b(page, '外观与偏好').click()
  await f(page, '配色').selectOption('dark')
  await f(page, '紧凑间距').check()
  await f(page, '构造器布局').selectOption('reverse')
  await b(page, '完成').click()
  await page.reload()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await expect(page.locator('html')).toHaveAttribute('data-editor', 'reverse')
  await page.setViewportSize({ width: 390, height: 844 })
  await b(page, '展开导航').click()
  await page.getByRole('navigation').getByText('工作台').click()
  await expect(page.locator('.resume-actions')).toContainText('HTTP GET 成功访问')
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
})
