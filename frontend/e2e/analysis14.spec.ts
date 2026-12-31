import { expect, test, type APIRequestContext } from '@playwright/test'

async function sample(request: APIRequestContext, name: string, scenario: Record<string, unknown>) {
  const result = await request.post('/api/generate', {
    data: {
      name,
      scenario: { host: 'example.test', seed: 42, start_time: 100, response_body: '你好', ...scenario },
    },
  })
  expect(result.ok()).toBe(true)
  const data = await result.json()
  expect(data.status).toBe('success')
  return data.id as string
}

test('会话对照区分文件字节和重组内容，定位实际差异包', async ({ page, request }) => {
  const errors: string[] = []
  page.on('pageerror', (error) => errors.push(error.message))
  const [a, b, c] = await Promise.all([
    sample(request, '分析基准', {}),
    sample(request, '独立确认', { separate_fin_acks: true }),
    sample(request, '不同状态码', { response_status: 404 }),
  ])
  await page.goto('/#/tasks/' + a)
  await page.getByRole('button', { name: '跳过指导' }).click()
  await page.getByRole('link', { name: '查看会话与对比' }).click()
  await expect(page.getByRole('heading', { name: '会话与对比' })).toBeVisible()
  await expect(page.getByLabel('抓包 A', { exact: true })).toHaveValue(a)
  await expect(page.locator('.analysis-payload.reverse pre')).toContainText('你好')
  await page.getByLabel('抓包 B', { exact: true }).selectOption(b)
  await expect(page.getByText('会话载荷一致', { exact: true })).toBeVisible()
  await expect(page.getByText('文件字节不同', { exact: true })).toBeVisible()
  await expect(page.locator('.analysis-table tr').filter({ hasText: '会话包数' })).toContainText('11')
  await page.getByRole('button', { name: '反向', exact: true }).click()
  await expect(page.locator('.analysis-payload.forward')).toHaveCount(0)
  await page.getByRole('button', { name: 'HEX', exact: true }).click()
  await expect(page.locator('.analysis-payload.reverse pre').first()).toContainText('48 54 54 50')
  await page.getByRole('button', { name: 'HTTP 消息', exact: true }).click()
  await expect(page.locator('.analysis-messages').first()).toContainText('HTTP/1.1 200')
  await page.getByLabel('抓包 B', { exact: true }).selectOption(c)
  await expect(page.getByText('会话载荷不同', { exact: true })).toBeVisible()
  await expect(page.locator('.analysis-diffs')).toContainText('第 1 轮 · 响应 · 起始行')
  await page.setViewportSize({ width: 390, height: 844 })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
  await page.locator('.analysis-diffs a').last().click()
  await expect(page).toHaveURL(new RegExp('/tasks/' + c + '[?]packet=6$'))
  await expect(page.getByRole('button', { name: '选择第 6 个包' })).toHaveAttribute('aria-pressed', 'true')
  await expect(page.locator('.layer-stack')).toContainText('HTTP/1.1 404')
  expect(errors).toEqual([])
})

test('当前页按字面查找、限定高亮数量并只复制所选方向', async ({ page, request }) => {
  const marker = '正文.[Token]'
  const sampleA = await sample(request, '本页查找', { response_body: marker.repeat(150) })
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: async (text: string) => {
          if (text.includes('GET /')) throw new Error('Clipboard unavailable')
          Object.assign(window, { copiedPreview: text })
        },
      },
    })
  })
  await page.goto('/#/analysis')
  await page.getByRole('button', { name: '跳过指导' }).click()
  await page.getByLabel('抓包 A', { exact: true }).selectOption(sampleA)
  const query = page.getByRole('searchbox', { name: '查找本页内容' })
  const response = page.locator('.analysis-payload.reverse')
  await query.fill(marker.toLowerCase())
  await expect(response.locator('mark')).toHaveCount(100)
  await expect(response).toContainText('本页匹配 150 处，仅高亮前 100 处')
  expect(page.url()).not.toContain('token')
  const text = await response.locator('pre').textContent()
  await page.getByRole('button', { name: '复制 A 反向本页' }).click()
  await expect(response).toContainText('已复制')
  expect(await page.evaluate(() => Reflect.get(window, 'copiedPreview'))).toBe(text)
  await page.getByRole('button', { name: '复制 A 正向本页' }).click()
  await expect(page.locator('.analysis-payload.forward')).toContainText('剪贴板不可用')
  await page.getByRole('button', { name: '清空查找' }).click()
  await expect(response.locator('mark')).toHaveCount(0)
  await query.fill('temporary-search-value')
  await page.reload()
  await expect(query).toHaveValue('')
})

test('移动端连续选择两个抓包时保留双方选择和对比结果', async ({ page, request }) => {
  const a = await sample(request, '快速选择 A', {})
  const b = await sample(request, '快速选择 B', { separate_fin_acks: true })
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/#/analysis')
  await page.getByRole('button', { name: '跳过指导' }).click()
  const first = page.getByLabel('抓包 A', { exact: true })
  const second = page.getByLabel('抓包 B', { exact: true })
  await expect(second).toBeVisible()
  // Both events arrive before the router has committed its first transition.
  await page.evaluate(([left, right]) => {
    for (const [side, value] of [['A', left], ['B', right]]) {
      const picker = document.querySelector<HTMLSelectElement>('select[aria-label="抓包 ' + side + '"]')!
      picker.value = value
      picker.dispatchEvent(new Event('change', { bubbles: true }))
    }
  }, [a, b])
  await expect(first).toHaveValue(a)
  await expect(second).toHaveValue(b)
  await expect(page.getByText('会话载荷一致', { exact: true })).toBeVisible()
  await page.reload()
  await expect(first).toHaveValue(a)
  await expect(second).toHaveValue(b)
})
