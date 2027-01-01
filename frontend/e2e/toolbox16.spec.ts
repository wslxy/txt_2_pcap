import { expect, test, type Page } from '@playwright/test'
import { createHash } from 'node:crypto'
import { clock, differences, transcode } from '../src/toolTransforms'

const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true })
const field = (page: Page, name: string) =>
  page.getByRole(
    ['输入类型', '输出类型', '字符集', '换行符', '时间单位', '对比方式'].includes(name)
      ? 'combobox'
      : 'textbox',
    { name, exact: true },
  )
async function open(page: Page, route = 'tools') {
  await page.goto('/#/' + route)
  await button(page, '跳过指导').click()
}

test('离线转换 UTF-8、GBK、换行和 JSON，保留大整数与表单输入', async ({ page }) => {
  const posts: string[] = []
  page.on('request', (request) => {
    if (request.method() === 'POST') posts.push(request.url())
  })
  await open(page)
  await expect(page.getByRole('heading', { name: '离线工具箱' })).toBeVisible()
  await field(page, '转换输入').fill('你好\n')
  const output = field(page, '转换结果')
  await expect(output).toHaveValue('e4 bd a0 e5 a5 bd 0a')
  await field(page, '字符集').selectOption('GBK')
  await field(page, '换行符').selectOption('CRLF')
  await expect(output).toHaveValue('c4 e3 ba c3 0d 0a')
  await page.getByTitle('交换格式并使用结果').click()
  await expect(output).toHaveValue('你好\n')
  await field(page, '输出类型').selectOption('Base64')
  await expect(output).toHaveValue(Buffer.from('c4e3bac30d0a', 'hex').toString('base64'))
  await button(page, 'JSON').click()
  const value = '{"serial":12345678901234567891,"n":"x: y","rows":[{},null],"n":1e+7}'
  await field(page, 'JSON 原文').fill(value)
  await expect(field(page, 'JSON 结果')).toHaveValue(/12345678901234567891/)
  await button(page, '压缩').click()
  await expect(field(page, 'JSON 结果')).toHaveValue(value)
  await button(page, '编码转换').click()
  await expect(field(page, '转换输入')).toHaveValue('c4 e3 ba c3 0d 0a')
  await page.setViewportSize({ width: 390, height: 844 })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  expect(posts).toEqual([])
  await button(page, '作为 TCP 载荷编辑').click()
  await button(page, '载荷').click()
  await expect(field(page, '请求载荷 HEX')).toHaveValue('c4e3bac30d0a')
})

test('选中包载荷直接进入工具箱，未写入浏览器 URL 或历史', async ({ page, request }) => {
  const value = '原始内容-0123'
  const task = await (
    await request.post('/api/generate', {
      data: { scenario: { protocol: 'tcp', request_body: value, response_body: '' } },
    })
  ).json()
  await open(page, 'tasks/' + task.id + '?packet=4')
  await button(page, 'HEX / ASCII').click()
  await page.getByRole('button', { name: /在工具箱查看载荷/ }).click()
  await expect(field(page, '转换输入')).toHaveValue(Buffer.from(value).toString('hex'))
  await expect(field(page, '转换结果')).toHaveValue(value)
  const history = await page.evaluate(() =>
    JSON.stringify([location.href, window.history.state, localStorage, sessionStorage]),
  )
  expect(history).not.toContain(value)
  expect(history).not.toContain(Buffer.from(value).toString('hex'))
  await page.reload()
  await expect(page.getByText(/原包引用已过期/)).toBeVisible()
  await expect(field(page, '转换输入')).toHaveValue('')
})

test('纳秒时间戳、HTTP 字段差异、本地文件摘要与常用网络计算', async ({ page }) => {
  await open(page)
  await button(page, '时间戳').click()
  await field(page, '时间输入').fill('1704067200123456789')
  await field(page, '时间单位').selectOption('纳秒')
  await expect(page.getByText('2024-01-01T00:00:00.123456789Z')).toBeVisible()
  await button(page, '差异对比').click()
  await field(page, '对比方式').selectOption('HTTP 字段')
  await field(page, '原文 A').fill('GET / HTTP/1.1\nHost: example.test\nAccept: text/html')
  await field(page, '对照 B').fill('GET / HTTP/1.1\naccept: text/plain\nhost: example.test')
  await expect(page.getByText('共 1 处差异')).toBeVisible()
  await expect(page.locator('.tool-diff tbody')).toContainText('accept')
  await button(page, '文件信息').click()
  const raw = Buffer.from('d4c3b2a1', 'hex')
  await page
    .locator('.tool-main input[type=file]')
    .setInputFiles({ name: 'data.bin', mimeType: 'application/octet-stream', buffer: raw })
  await expect(page.getByText(createHash('sha256').update(raw).digest('hex'), { exact: true })).toBeVisible()
  await button(page, '子网与 IP 转换').click()
  await expect(page.getByText('192.0.2.128/26', { exact: true })).toBeVisible()
  await button(page, 'IPv6').click()
  await expect(page.getByText('2001:db8::/64', { exact: true })).toBeVisible()
  await field(page, 'IPv6 前缀长度').fill('0')
  await expect(page.getByText('340282366920938463463374607431768211456', { exact: true })).toBeVisible()
  await field(page, 'IPv6 前缀长度').fill('128')
  await expect(page.getByText('2001:db8::1/128', { exact: true })).toBeVisible()
  await field(page, 'IPv6 地址').fill('::1::')
  await expect(page.getByText('请填写有效的 IPv6 地址')).toBeVisible()
  await button(page, 'TCP Flags').click()
  await expect(page.getByText('SYN + ACK', { exact: true })).toBeVisible()
  await button(page, 'Wireshark 过滤器').click()
  await expect(page.getByText(/tcp.port == 80/)).toBeVisible()
})

test('精确转换与差异边界，解码失败不生成替代字符', () => {
  expect(clock('1969-12-31T23:59:59.999999999Z', 'ISO 日期')['纳秒']).toBe('-1')
  expect(clock('-0.000000001', '秒')['UTC']).toBe('1969-12-31T23:59:59.999999999Z')
  expect(clock('2024-01-01T08:00:00.123456789+08:00', 'ISO 日期')['纳秒']).toBe('1704067200123456789')
  expect(() => clock('2024-02-30T01:00:00Z', 'ISO 日期')).toThrow()
  const text = 'A+%💡你\n'
  for (const format of ['URL', 'Base64', 'Unicode', 'HEX'] as const) {
    const { output } = transcode(text, '文本', format, 'UTF-8', '保留')
    expect(transcode(output, format, '文本', 'UTF-8', '保留').output).toBe(text)
  }
  expect(transcode('a+b', 'URL', '文本', 'UTF-8', '保留').output).toBe('a+b')
  expect(() => transcode('ff', 'HEX', '文本', 'UTF-8', '保留')).toThrow()
  expect(() => transcode('💡', '文本', 'HEX', 'GBK', '保留')).toThrow()
  expect(differences('0001', '00 ff 10', 'HEX').rows).toEqual([
    ['偏移 1', '01', 'ff'],
    ['偏移 2', undefined, '10'],
  ])
  expect(differences('a\nb', 'a\nc', '文本').rows).toEqual([['第 2 行', 'b', 'c']])
  expect(differences('a\nX: a\nX: b', 'a\nX: b\nx: a', 'HTTP 字段').count).toBe(1)
})
