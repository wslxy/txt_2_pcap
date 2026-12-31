import { expect, test, type APIRequestContext } from '@playwright/test'
import { readFile } from 'node:fs/promises'

async function sample(request: APIRequestContext, requestBody: string, responseBody: string) {
  const response = await request.post('/api/generate', {
    data: {
      name: '跨页查找',
      scenario: {
        protocol: 'tcp',
        seed: 42,
        start_time: 100,
        mss: 1024,
        request_body: requestBody,
        response_body: responseBody,
      },
    },
  })
  expect(response.ok()).toBe(true)
  const data = await response.json()
  expect(data.status).toBe('success')
  return data.id as string
}

test('乱序 IPv4 分片从搜索命中跳到真实原包，并预选导出完整四片', async ({ page, request }) => {
  // UDP payload START123 + 2 * 0123456789ABCDEF + last, captured at IP offsets 48, 0, 32, 16.
  const raw = Buffer.from(
    '1MOyoQIABAAAAAAAAAAAAP//AAABAAAAZQAAAAAAAAAmAAAAJgAAAAIAAAAAAgIAAAAAAQgARQAAGAAHAAZAEXy0wAACCssAcQlsYXN0' +
      'ZQAAAAAAAAAyAAAAMgAAAAIAAAAAAgIAAAAAAQgARQAAJAAHIABAEVyuwAACCssAcQlKOCMoADT7glNUQVJUMTIz' +
      'ZQAAAAAAAAAyAAAAMgAAAAIAAAAAAgIAAAAAAQgARQAAJAAHIARAEVyqwAACCssAcQkwMTIzNDU2Nzg5QUJDREVG' +
      'ZQAAAAAAAAAyAAAAMgAAAAIAAAAAAgIAAAAAAQgARQAAJAAHIAJAEVyswAACCssAcQkwMTIzNDU2Nzg5QUJDREVG',
    'base64',
  )
  const upload = await request.post('/api/validate', {
    multipart: { file: { name: 'fragments.pcap', mimeType: 'application/octet-stream', buffer: raw } },
  })
  const task = await upload.json()
  expect(task.status).toBe('success')
  await page.goto('/#/analysis?task=' + task.id)
  await page.getByRole('button', { name: '跳过指导' }).click()
  await page.getByRole('button', { name: '全流查找' }).click()
  const input = page.getByRole('searchbox', { name: '查找全流内容' })
  await input.fill('START')
  await input.press('Enter')
  const found = page.getByRole('status', { name: 'A 查找结果' })
  await expect(found.getByRole('link')).toHaveAttribute('href', '#/tasks/' + task.id + '?packet=2')
  await page.getByRole('link', { name: '选包导出' }).click()
  await expect(page.getByText('已选 4 包', { exact: true })).toBeVisible()
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: '导出选中包' }).click()
  expect(await readFile(await (await download).path())).toEqual(raw)
})

test('按方向跨页查找 UTF-8 和 HEX，定位分段、边界和原始包', async ({ page, request }) => {
  const errors: string[] = []
  page.on('pageerror', (error) => errors.push(error.message))
  const marker = '跨页🌻'
  const task = await sample(request, 'a'.repeat(65535) + marker + ' / ' + marker, marker)
  await page.goto('/#/analysis?task=' + task)
  await page.getByRole('button', { name: '跳过指导' }).click()
  await page.getByRole('button', { name: '正向', exact: true }).click()
  await page.getByRole('button', { name: '全流查找' }).click()
  const input = page.getByRole('searchbox', { name: '查找全流内容' })
  const found = page.getByRole('status', { name: 'A 查找结果' })
  const mark = page.locator('.analysis-payload.forward mark')
  await input.fill(marker)
  const sent = page.waitForRequest((req) => req.url().includes('/api/analysis/search'))
  await input.press('Enter')
  const lookup = await sent
  expect(lookup.method()).toBe('POST')
  expect(new URL(lookup.url()).search).toBe('')
  expect(lookup.postDataJSON()).toMatchObject({ direction: 'c2s', mode: 'utf8', query: marker })
  await expect(found).toContainText('第 1 / 2 处')
  await expect(found).toContainText('字节偏移 65535')
  await expect(found.getByRole('link')).toHaveCount(2)
  await expect(mark).toHaveText('跨')
  await found.getByRole('button', { name: '第 2 页' }).click()
  await expect(mark).toHaveText('页🌻')
  await found.getByRole('button', { name: 'A 下一处' }).click()
  await expect(mark).toHaveText(marker)
  await expect(found).toContainText('第 2 / 2 处')
  await found.getByRole('button', { name: 'A 上一处' }).click()
  await expect(mark).toHaveText('跨')
  await page.getByRole('button', { name: 'HEX', exact: true }).click()
  await expect(found).toHaveCount(0)
  await input.fill('E8 B7 A8 E9 A1 B5')
  await page.getByRole('button', { name: '开始查找' }).click()
  await expect(mark).toHaveText('e8')
  await found.getByRole('button', { name: '第 2 页' }).click()
  await expect(mark).toHaveText('b7 a8 e9 a1 b5')
  const end = found.getByRole('link').last()
  const packet = Number((await end.innerText()).slice(1))
  expect(packet).toBeGreaterThan(64)
  await end.click()
  await expect(page).toHaveURL(new RegExp('/tasks/' + task + '[?]packet=' + packet + '$'))
  await expect(page.getByRole('button', { name: '选择第 ' + packet + ' 个包' })).toHaveAttribute(
    'aria-pressed',
    'true',
  )
  expect(errors).toEqual([])
})

test('双文件全流查找可同时跳页，切换方向和清空时移除旧结果', async ({ page, request }) => {
  const marker = 'privateSearchString'
  const a = await sample(request, 'start', 'x'.repeat(65536) + marker)
  const b = await sample(request, 'x'.repeat(65536) + marker, 'end')
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/#/analysis?task=' + a + '&right=' + b)
  await page.getByRole('button', { name: '跳过指导' }).click()
  await page.getByRole('button', { name: '全流查找' }).click()
  const input = page.getByRole('searchbox', { name: '查找全流内容' })
  await input.fill(marker)
  await input.press('Enter')
  const hits = page.locator('.stream-search-hits')
  await expect(hits).toHaveCount(2)
  await expect(page.locator('.analysis-payload mark')).toHaveText([marker, marker])
  await expect(hits.first()).toContainText('反向')
  await expect(hits.last()).toContainText('正向')
  expect(page.url()).toContain('left_page=2')
  expect(page.url()).toContain('right_page=2')
  expect(page.url()).not.toContain(marker)
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
  await page.getByRole('button', { name: '反向', exact: true }).click()
  await expect(hits).toHaveCount(0)
  await input.press('Enter')
  await expect(hits.last()).toContainText('未匹配')
  await page.getByRole('button', { name: '清空查找' }).click()
  await expect(input).toHaveValue('')
  await expect(hits).toHaveCount(0)
  await expect(page.locator('.analysis-payload mark')).toHaveCount(0)
})
