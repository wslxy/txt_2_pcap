import { expect, test, type Page } from '@playwright/test'
import { readFile } from 'node:fs/promises'

const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true })
const sample = '{"ttl":64}\n{"overrides":[{"index":5,"ack":17}]}\n{"ttl":500}'

async function openBatch(page: Page) {
  await page.goto('/#/batch')
  await button(page, '跳过指导').click()
  await button(page, 'JSONL').click()
  await page.locator('.batch-input').fill(sample)
  await page.getByLabel('起始时间（Unix 秒）').fill('1700000000')
  await button(page, '预览并检查').click()
  await expect(page.getByText(/快速检查可构造 2 条/)).toBeVisible()
}

async function fix(page: Page, line: number, json: string, action: string) {
  await button(page, '修正输入行 ' + line).click()
  await page.getByRole('dialog').getByRole('textbox').fill(json)
  await button(page, action).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
}

test('批量预检按选择回读，修订后旧结论立即失效', async ({ page }) => {
  await openBatch(page)
  await page.getByRole('checkbox', { name: '选择输入行 2', exact: true }).check()
  await button(page, '预检选中行（1）').click()
  await expect(page.getByText(/完整预检 1 条，通过 0 条/)).toBeVisible()
  await expect(page.locator('.batch-issue')).toContainText('第 5 包 · tcp.ack')
  await page.setViewportSize({ width: 390, height: 844 })
  expect(await page.locator('.batch-table').evaluate((node) => node.scrollWidth <= node.clientWidth)).toBe(
    true,
  )
  await fix(page, 2, '{"overrides":[]}', '应用并重新检查')
  await expect(page.getByText(/完整预检 1 条/)).toHaveCount(0)
  await expect(page.getByText(/快速检查可构造 2 条/)).toBeVisible()
  await fix(page, 3, '{"ttl":55}', '应用并重新检查')
  await expect(page.getByText(/快速检查可构造 3 条/)).toBeVisible()
  await button(page, '完整预检全部').click()
  await expect(page.getByText(/完整预检 3 条，通过 3 条/)).toBeVisible()
  await page.locator('.batch-input').fill('{"protocol":"dns"}')
  await expect(page.getByText('预览结果')).toHaveCount(0)
  await expect(page.getByRole('button', { name: '撤销全部修订' })).toHaveCount(0)
})

test('失败记录可原位修订，子批次复用原文件并保留输入行号', async ({ page }) => {
  await openBatch(page)
  await button(page, '完整预检全部').click()
  await expect(page.getByText(/完整预检 3 条，通过 1 条/)).toBeVisible()
  await button(page, '开始制作').click()
  await expect(page.getByText(/已成功 1 条，失败 2 条/)).toBeVisible()
  const initial = page.url()
  await expect(page.locator('.batch-issue')).toContainText('第 5 包 · tcp.ack')
  await fix(page, 2, '{"overrides":[]}', '保存修订')
  await fix(page, 3, '{"ttl":55}', '保存修订')
  await button(page, '仅重试失败行').click()
  await expect(page).not.toHaveURL(initial)
  await expect(page.getByText(/已成功 3 条，失败 0 条/)).toBeVisible()
  await expect(page.getByText(/计划重做 2 条/)).toContainText('已复用 1 条')
  const download = page.waitForEvent('download')
  await page.getByRole('link', { name: '清单 JSON', exact: true }).click()
  const manifest = JSON.parse(await readFile(await (await download).path(), 'utf-8'))
  expect(manifest.revision.retry_indices).toEqual([2, 3])
  expect(manifest.items[0].reused).toBe(true)
  expect(manifest.items[1].seed).toBe(43)
  expect(manifest.items[2].semantic_status).toBe('passed')
})
