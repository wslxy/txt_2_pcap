import { expect, test, type Page } from '@playwright/test'

const btn = (page: Page, name: string) => page.getByRole('button', { name, exact: true })
const dialog = (page: Page) => page.getByRole('dialog')
const rows = (page: Page) => page.locator('.task-table tbody tr')

async function begin(page: Page) {
  const request = page.request
  const project = (await (await request.post('/api/projects', { data: { name: '历史任务独立测试' } })).json())
    .id
  const keys: string[] = []
  for (const [name, seed] of [
    ['原始抓包', 10],
    ['保留的唯一抓包', 20],
    ['重复抓包', 10],
  ] as const) {
    const response = await request.post('/api/generate', {
      data: { project_id: project, name, scenario: { seed, start_time: 111 } },
    })
    const task = await response.json()
    expect(task.status).toBe('success')
    keys.push(task.id)
  }
  await page.goto('/#/tasks')
  await btn(page, '跳过指导').click()
  await page.getByLabel('当前项目', { exact: true }).selectOption(project)
  await expect(rows(page)).toHaveCount(3)
  await expect(btn(page, '回收站（0）')).toBeEnabled()
  return { project, keys }
}

async function closeDialog(page: Page) {
  await dialog(page).getByRole('button', { name: '关闭', exact: true }).last().click()
  await expect(dialog(page)).toHaveCount(0)
}

test('筛选和勾选严格限制清理范围，重复组保留一份，回收站可还原', async ({ page }) => {
  const { project } = await begin(page)
  await page.getByLabel('仅重复抓包').check()
  await expect(rows(page)).toHaveCount(2)
  await expect(btn(page, '清理历史')).toHaveCount(0)
  await btn(page, '清理筛选结果').click()
  await btn(page, '预览清理').click()
  await expect(dialog(page).getByRole('status')).toContainText('将移入回收站 2 个任务')
  await expect(dialog(page)).not.toContainText('保留的唯一抓包')
  await closeDialog(page)
  await page.getByLabel('勾选任务 原始抓包').check()
  await btn(page, '移入回收站').click()
  await btn(page, '预览清理').click()
  await expect(dialog(page).getByRole('status')).toContainText('将移入回收站 1 个任务')
  await expect(dialog(page)).toContainText('原始抓包')
  await closeDialog(page)
  await page.getByLabel('勾选任务 原始抓包').uncheck()
  await btn(page, '每组保留一份').click()
  await btn(page, '预览清理').click()
  await expect(dialog(page).getByRole('status')).toContainText('将移入回收站 1 个任务')
  await btn(page, '确认移入回收站').click()
  await expect(dialog(page).getByRole('status')).toContainText('已移入回收站 1 个任务')
  await closeDialog(page)
  await page.getByLabel('仅重复抓包').uncheck()
  await expect(rows(page)).toHaveCount(2)
  await expect(page.getByText('保留的唯一抓包', { exact: true })).toBeVisible()
  await page.setViewportSize({ width: 390, height: 844 })
  await btn(page, '回收站（1）').click()
  await btn(page, '恢复').click()
  await btn(page, '预览清理').click()
  await expect(dialog(page).getByRole('status')).toContainText('将恢复 1 个任务')
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  await btn(page, '确认恢复').click()
  await expect(dialog(page).getByRole('status')).toContainText('已恢复 1 个任务')
  await closeDialog(page)
  await btn(page, '返回任务列表').click()
  await expect(rows(page)).toHaveCount(3)
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  expect((await page.request.delete('/api/projects/' + project)).ok()).toBe(true)
})

test('收藏保护、配置保留、单项回收及永久清空、自动保留设置', async ({ page }) => {
  const { project, keys } = await begin(page)
  await btn(page, '收藏任务 原始抓包').click()
  await expect(btn(page, '取消收藏 原始抓包')).toBeVisible()
  await expect(page.getByLabel('勾选任务 原始抓包')).toBeDisabled()
  await btn(page, '清理历史').click()
  await dialog(page).getByRole('spinbutton').fill('0')
  await btn(page, '预览清理').click()
  await expect(dialog(page).getByRole('status')).toContainText('永久删除 2 个任务')
  await expect(dialog(page).getByLabel('任务预览')).not.toContainText('原始抓包')
  await closeDialog(page)
  await page.getByLabel('勾选任务 重复抓包').check()
  await btn(page, '只保留生成配置').click()
  await btn(page, '预览清理').click()
  await btn(page, '确认移除文件').click()
  await expect(dialog(page).getByRole('status')).toContainText('已移除制品 1 个任务')
  await closeDialog(page)
  await expect(rows(page).filter({ hasText: '重复抓包' })).toContainText('仅保留配置')
  const trimmed = await (await page.request.get('/api/tasks/' + keys[2])).json()
  expect(Object.keys(trimmed.downloads)).toEqual(['config'])
  await btn(page, '移入回收站 保留的唯一抓包').click()
  await btn(page, '预览清理').click()
  await btn(page, '确认移入回收站').click()
  await expect(dialog(page).getByRole('status')).toContainText('已移入回收站 1 个任务')
  await closeDialog(page)
  await btn(page, '回收站（1）').click()
  await btn(page, '清空回收站').click()
  await btn(page, '预览清理').click()
  await btn(page, '确认永久删除').click()
  await expect(dialog(page).getByRole('status')).toContainText('已永久删除 1 个任务')
  await closeDialog(page)
  await expect(page.getByText('回收站为空')).toBeVisible()
  await btn(page, '永久保留').click()
  await dialog(page).getByRole('combobox').selectOption('7')
  await btn(page, '预览影响').click()
  await btn(page, '保存设置').click()
  await expect(dialog(page).getByRole('status')).toContainText('已保存设置')
  await closeDialog(page)
  await btn(page, '返回任务列表').click()
  await expect(btn(page, '保留 7 天')).toBeVisible()
  await btn(page, '取消收藏 原始抓包').click()
  await expect(btn(page, '收藏任务 原始抓包')).toBeVisible()
  expect((await page.request.delete('/api/projects/' + project)).ok()).toBe(true)
})
