import { expect, test, type Page } from '@playwright/test'
import { readFile } from 'node:fs/promises'

const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true })
const field = (page: Page, name: string) =>
  ['原始请求', '原始响应'].includes(name)
    ? page.getByRole('textbox', { name, exact: true })
    : page.getByLabel(name, { exact: true })

async function enter(page: Page) {
  await page.goto('/#/builder')
  await button(page, '跳过指导').click()
  await expect(button(page, '生成 PCAP')).toBeEnabled()
}

async function getJson(page: Page, name: string) {
  const result = page.waitForEvent('download')
  await page.getByRole('link', { name, exact: true }).click()
  return JSON.parse(await readFile(await (await result).path(), 'utf8'))
}

test('原始 HTTP 与表单双向编辑，预览和下载保留 UTF-8 正文及换行', async ({ page }) => {
  const external: string[] = []
  page.on('request', (request) => {
    if (request.url().includes('example.test')) external.push(request.url())
  })
  await enter(page)
  await button(page, '原始 HTTP').click()
  const modal = page.getByRole('dialog', { name: '原始 HTTP' })
  await expect(modal).toContainText('请求头或正文可能含敏感信息')
  const requestBody = '  你好\n消息末尾  \n'
  const responseBody = '  已收到\r\n第二行  \r\n'
  await field(page, '原始请求').fill(
    'POST /原文?q=1 HTTP/1.1\nHost: example.test:8080\nX-Example: a:b\nContent-Length: 999\n\n' + requestBody,
  )
  await field(page, '原始响应').fill('HTTP/1.1 201 Created\nX-Note: ok\n\n' + responseBody)
  await field(page, '原始响应正文换行').selectOption('CRLF')
  await button(page, '应用到表单').click()
  await expect(modal).toHaveCount(0)
  await expect(field(page, '目标端口')).toHaveValue('8080')
  await button(page, '请求').click()
  await expect(field(page, '请求方法')).toHaveValue('POST')
  await expect(field(page, 'URL')).toHaveValue('/原文?q=1')
  await expect(field(page, 'Host')).toHaveValue('example.test:8080')
  await field(page, 'URL').fill('/edited')
  await button(page, '响应').click()
  await expect(field(page, '响应状态码')).toHaveValue('201')
  await field(page, '响应状态码').fill('202')
  await button(page, '原始 HTTP').click()
  await expect(field(page, '原始请求')).toHaveValue(/POST \/edited HTTP\/1\.1/)
  await expect(field(page, '原始响应')).toHaveValue(/^HTTP\/1\.1 202/)
  await button(page, '取消').click()
  await button(page, '生成 PCAP').click()
  const config = await getJson(page, '配置 JSON')
  expect(config).toMatchObject({
    method: 'POST',
    url: '/edited',
    host: 'example.test:8080',
    server_port: 8080,
    request_body: requestBody,
    response_status: 202,
    response_body: responseBody,
  })
  const report = await getJson(page, '报告 JSON')
  expect(report.passed).toBe(true)
  for (const [index, body] of [
    [3, requestBody],
    [5, responseBody],
  ] as const) {
    const packet = report.packets[index]
    const payload = Buffer.from(packet.hex.replaceAll(' ', ''), 'hex')
      .subarray(-packet.payload_length)
      .toString('utf8')
    expect(payload).toContain('Content-Length: ' + Buffer.byteLength(body) + '\r\n')
    expect(payload.endsWith('\r\n\r\n' + body)).toBe(true)
  }
  expect(external).toEqual([])
})

test('草稿只留当前标签，支持清除、撤销、重做和恢复默认', async ({ page }) => {
  await enter(page)
  await field(page, '服务端 IP').fill('203.0.113.99')
  await button(page, '撤销').click()
  await expect(field(page, '服务端 IP')).toHaveValue('203.0.113.10')
  await button(page, '重做').click()
  await expect(field(page, '服务端 IP')).toHaveValue('203.0.113.99')
  await button(page, '恢复默认').click()
  await expect(field(page, '服务端 IP')).toHaveValue('203.0.113.10')
  await button(page, '撤销').click()
  await button(page, '原始 HTTP').click()
  const marker = 'SIMULATED-DRAFT-123'
  await field(page, '原始请求').fill('GET / HTTP/1.1\nAuthorization: Bearer ' + marker + '\n\n')
  await button(page, '应用到表单').click()
  await expect(page.getByRole('dialog').getByRole('alert')).toContainText('Host')
  await field(page, '原始请求').fill(
    'GET / HTTP/1.1\nHost: example.test\nAuthorization: Bearer ' + marker + '\n\n',
  )
  await button(page, '应用到表单').click()
  await expect(button(page, '生成 PCAP')).toBeEnabled()
  const nav = page.getByRole('navigation')
  await nav.getByText('工作台').click()
  await nav.getByText('手动构造').click()
  await field(page, '任务名称').fill('另一个临时任务')
  await button(page, '专家').click()
  await expect(button(page, '覆盖旧草稿')).toBeVisible()
  await button(page, '恢复草稿').click()
  await expect(field(page, '任务名称')).toHaveValue('HTTP GET')
  await expect(field(page, '服务端 IP')).toHaveValue('203.0.113.99')
  await button(page, '原始 HTTP').click()
  await expect(field(page, '原始请求')).toHaveValue(/SIMULATED-DRAFT-123/)
  await button(page, '取消').click()
  expect(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage]))).not.toContain(marker)
  await button(page, '清除草稿').click()
  await nav.getByText('工作台').click()
  await nav.getByText('手动构造').click()
  await expect(field(page, '服务端 IP')).toHaveValue('203.0.113.10')
  await expect(button(page, '恢复草稿')).toHaveCount(0)
  await field(page, '服务端 IP').fill('203.0.113.97')
  await page.reload()
  await expect(button(page, '生成 PCAP')).toBeEnabled()
  await expect(button(page, '恢复草稿')).toHaveCount(0)
})

test('原文无改动不固化 Host 和响应首行，切换协议清除旧 HTTP 字段', async ({ page }) => {
  await enter(page)
  await button(page, '响应').click()
  await field(page, '响应状态码').fill('404')
  await button(page, '原始 HTTP').click()
  await button(page, '应用到表单').click()
  await button(page, '网络').click()
  await field(page, '服务端 IP').fill('203.0.113.55')
  await button(page, '原始 HTTP').click()
  await expect(field(page, '原始请求')).toHaveValue(/Host: 203\.0\.113\.55/)
  await field(page, '原始请求').fill(
    'POST /sensitive HTTP/1.1\nHost: example.test:8080\nAuthorization: Bearer TEST-OFFLINE\n\nTEST-OFFLINE',
  )
  await button(page, '应用到表单').click()
  await button(page, '生成 PCAP').click()
  const http = await getJson(page, '报告 JSON')
  expect(Buffer.from(http.packets[5].hex.replaceAll(' ', ''), 'hex').toString()).toContain('404 Not Found')
  await page.getByRole('combobox', { name: '协议', exact: true }).selectOption('udp')
  await button(page, '生成 PCAP').click()
  const udp = await getJson(page, '配置 JSON')
  expect(udp).toMatchObject({
    protocol: 'udp',
    server_ip: '203.0.113.55',
    request_headers: '',
    request_body: '',
    host: '',
  })
  expect(JSON.stringify(udp)).not.toContain('TEST-OFFLINE')
  await button(page, '撤销').click()
  await button(page, '原始 HTTP').click()
  await expect(field(page, '原始请求')).toHaveValue(/TEST-OFFLINE/)
})

test('历史导航仅携带 ID，切换项目后回退及旧版明文历史不会重新预览', async ({ page }) => {
  const response = await page.request.post('/api/projects', { data: { name: '构造器隔离验证' } })
  expect(response.ok()).toBe(true)
  const projectId: string = (await response.json()).id
  try {
    await enter(page)
    await field(page, '当前项目').selectOption(projectId)
    await field(page, '任务名称').fill('不可跨项目的测试请求')
    await button(page, '生成 PCAP').click()
    await page.getByRole('link', { name: '任务详情' }).click()
    await page.getByRole('link', { name: '载入构造器' }).click()
    await expect(field(page, '任务名称')).toHaveValue('不可跨项目的测试请求')
    expect(await page.evaluate(() => Object.keys(history.state.usr).sort())).toEqual(['projectId', 'taskId'])
    await page.getByRole('navigation').getByText('工作台').click()
    await field(page, '当前项目').selectOption('default')
    await expect(field(page, '当前项目')).toHaveValue('default')
    const sent: string[] = []
    page.on('request', (r) => {
      if (r.url().includes('/api/preview?')) sent.push(r.postData() || '')
    })
    await page.goBack()
    await expect(page.getByRole('alert')).toContainText('来源项目已切换')
    expect(sent).toHaveLength(0)
    await page.evaluate(() =>
      history.replaceState(
        { ...history.state, usr: { scenario: { request_body: 'OLD-PRIVATE-DRAFT' } } },
        '',
      ),
    )
    await page.reload()
    await expect(page.getByRole('alert')).toContainText('旧链接已失效')
    await page.getByRole('link', { name: '新建当前项目会话' }).click()
    await expect(button(page, '生成 PCAP')).toBeEnabled()
    expect(sent.join('')).not.toContain('OLD-PRIVATE-DRAFT')
  } finally {
    await page.request.delete('/api/projects/' + projectId)
  }
})

test('自动预览使用摘要且不请求增强验证，手动预览遵循勾选', async ({ page }) => {
  // Stub only tool availability and record browser intent. CI need not ship TShark.
  await page.route('**/api/health', (route) =>
    route.fulfill({
      json: { status: 'ok', version: '1.4.0', tshark: { available: true, version: '模拟可用' } },
    }),
  )
  const checks: boolean[] = []
  await page.route('**/api/preview?compact=true', (route) => {
    const input = route.request().postDataJSON()
    checks.push(input.tshark)
    return route.continue({ postData: JSON.stringify({ ...input, tshark: false }) })
  })
  await enter(page)
  await button(page, '更多参数').click()
  await page.getByRole('checkbox', { name: /tshark 增强验证/ }).check()
  await field(page, '服务端 IP').fill('203.0.113.88')
  await expect(button(page, '生成 PCAP')).toBeEnabled()
  expect(checks.length).toBeGreaterThanOrEqual(2)
  expect(checks.every((v) => v === false)).toBe(true)
  await button(page, '预览').click()
  await expect.poll(() => checks.at(-1)).toBe(true)
  await field(page, '服务端 IP').fill('203.0.113.87')
  await expect.poll(() => checks.at(-1)).toBe(false)
  await expect(button(page, '生成 PCAP')).toBeEnabled()
  await expect(page.locator('.layer-stack')).toContainText('203.0.113.87')
})
