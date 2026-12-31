import { test, expect, type Page } from '@playwright/test'
import { readFile } from 'node:fs/promises'

async function open(page: Page, route: string) {
  await page.goto('/#/' + route)
  await page.getByRole('button', { name: '跳过指导' }).click()
}

test('轻量预览可组合筛选、准确选包和清空条件', async ({ page }) => {
  const details: string[] = []
  page.on('request', (r) => {
    if (r.url().includes('/api/preview/') && r.url().includes('/packets/')) details.push(r.url())
  })
  await open(page, 'builder')
  await expect(page.locator('.layer-stack')).toContainText('GET /')
  expect(details.length).toBeLessThan(4)
  await page.getByTitle('筛选数据包').click()
  await page.getByLabel('按包协议筛选').selectOption('HTTP')
  await page.getByLabel('仅有载荷').check()
  await expect(page.getByText('匹配 2 / 9 包')).toBeVisible()
  await page.getByLabel('按通信方向筛选').selectOption('s2c')
  await page.getByLabel('精确端口').fill('80')
  await page.getByLabel('按 TCP 标志筛选').selectOption('P')
  await page.getByRole('searchbox', { name: '筛选数据包' }).fill('#6 ACK')
  await expect(page.getByText('匹配 1 / 9 包')).toBeVisible()
  await expect(page.locator('.layer-stack')).toContainText('HTTP/1.1 200')
  await page.getByLabel('精确端口').fill('8')
  await expect(page.getByText('暂无匹配数据包')).toBeVisible()
  await page.getByRole('button', { name: '清空筛选' }).click()
  await expect(page.getByText('匹配 9 / 9 包')).toBeVisible()
  await page.setViewportSize({ width: 390, height: 844 })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
})

test('敏感信息只作提示，任务与项目分享摘要均不带原值', async ({ page, request }) => {
  const marker = 'PRIVATE-DEMO-412'
  const result = await request.post('/api/generate', {
    data: {
      name: marker,
      scenario: { request_headers: 'Cookie: session=' + marker, url: '/?token=' + marker },
    },
  })
  const task = await result.json()
  await open(page, 'tasks/' + task.id)
  await expect(page.locator('.sensitive-notice')).toContainText('身份凭据')
  for (const fmt of ['JSON', 'Markdown']) {
    await page.getByRole('button', { name: '分享摘要', exact: true }).first().click()
    const dialog = page.getByRole('dialog', { name: '分享摘要' })
    await expect(dialog).toContainText('不包含 PCAP')
    const result = page.waitForEvent('download')
    await dialog.getByRole('link', { name: '下载摘要 ' + fmt }).click()
    const file = await result
    expect(file.suggestedFilename()).toBe('studio-summary.' + (fmt === 'JSON' ? 'json' : 'md'))
    const text = await readFile(await file.path(), 'utf8')
    expect(text).not.toContain(marker)
    expect(text).not.toContain(task.id)
    if (fmt === 'JSON') expect(JSON.parse(text).tasks).toBe(1)
    await dialog.getByRole('button', { name: '关闭' }).click()
    if (fmt === 'JSON') await page.getByRole('navigation').getByText('项目管理').click()
  }
})

test('未完整检查的会话有独立覆盖标签并支持返回对应帧', async ({ page, request }) => {
  const r = await request.post('/api/generate', {
    data: {
      name: '覆盖范围验证',
      scenario: { response_headers: 'Content-Type: text/plain; charset=utf-8\nContent-Encoding: example' },
    },
  })
  const t = await r.json()
  expect(t.semantic_status).toBe('partial')
  await open(page, 'tasks')
  await page.getByLabel('按语义覆盖筛选').selectOption('partial')
  const row = page.locator('.task-table tr').filter({ hasText: '覆盖范围验证' }).first()
  await expect(row).toContainText('语义部分检查')
  await row.getByRole('link', { name: '覆盖范围验证' }).click()
  await page.getByRole('button', { name: '验证结果' }).click()
  await page.getByRole('button', { name: '定位 #6' }).click()
  await expect(page.getByRole('button', { name: '选择第 6 个包' })).toHaveAttribute('aria-pressed', 'true')
  await expect(page.locator('.layer-stack')).toContainText('HTTP/1.1 200')
})

test('预览过期会重建会话并保持种子及时间', async ({ page }) => {
  const settings: { seed: number; start_time: number }[] = []
  page.on('response', async (response) => {
    if (response.url().endsWith('/api/preview?compact=true') && response.ok()) {
      settings.push((await response.json()).scenario)
    }
  })
  await open(page, 'builder')
  await expect(page.locator('.layer-stack')).toContainText('GET /')
  await page.route(
    '**/api/preview/*/packets/6',
    (route) =>
      route.fulfill({
        status: 410,
        json: { code: 'PREVIEW_EXPIRED', message: '预览已过期' },
      }),
    { times: 1 },
  )
  await page.getByRole('button', { name: '选择第 6 个包' }).click()
  await expect(page.getByRole('alert')).toContainText('预览已过期')
  await page.getByRole('alert').getByRole('button', { name: '重试' }).click()
  await expect(page.locator('.layer-stack')).toContainText('GET /')
  await expect.poll(() => settings.length).toBe(2)
  expect(settings[0]).toEqual(settings[1])
})
