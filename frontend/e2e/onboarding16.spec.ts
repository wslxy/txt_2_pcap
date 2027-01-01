import { test, expect, type Page } from '@playwright/test'
import { readFile } from 'node:fs/promises'

const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true })

test('English guide keeps keyboard navigation and all eight steps on a small screen', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 720 })
  await page.goto('/')
  await expect(button(page, '跳过指导')).toBeFocused()
  await page.keyboard.press('Shift+Tab')
  await expect(button(page, '下一步')).toBeFocused()
  await button(page, 'English').click()
  const guide = page.getByRole('dialog', { name: 'Getting started' })
  await expect(guide).toHaveAttribute('lang', 'en')
  const titles = [
    'Welcome to Txt2Pcap Studio',
    'Choose a project',
    'Start from a template',
    'Build a session',
    'Create a batch',
    'Check a capture',
    'Find saved work',
    'Learn as you go',
  ]
  for (const [i, title] of titles.entries()) {
    await expect(guide.getByRole('heading')).toHaveText(title)
    await expect(guide.getByRole('group')).toHaveAccessibleName('Step ' + (i + 1) + ' of 8')
    expect(await guide.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true)
    if (i < 7) await button(page, 'Next').click()
  }
  await page.keyboard.press('ArrowLeft')
  await expect(guide.getByRole('heading')).toHaveText(titles[6])
  await button(page, '简体中文').click()
  await expect(page.getByRole('dialog', { name: '新手指导' })).toContainText('在任务中心追踪结果')
  await button(page, 'English').click()
  await page.keyboard.press('ArrowRight')
  await button(page, 'Finish').click()
  await expect(guide).toHaveCount(0)
  await page.reload()
  await expect(page.locator('html')).toHaveAttribute('lang', 'en')
  await expect(page.getByRole('dialog')).toHaveCount(0)
})

test('English first-capture labs use real local jobs and download the inspected packets', async ({
  page,
}) => {
  const errors: string[] = []
  page.on('pageerror', (e) => errors.push(e.message))
  await page.goto('/')
  await button(page, 'English').click()
  await button(page, 'Create my first PCAP').click()
  await expect(page).toHaveURL(/#\/learn$/)
  await expect(page.getByRole('heading', { name: 'Your first capture in 60 seconds' })).toBeVisible()
  await expect(page.locator('.lab-first')).toContainText('It never contacts the target.')
  await page.getByLabel('Request path', { exact: true }).fill('example.test')
  await expect(button(page, 'Generate capture')).toBeDisabled()
  await expect(page.getByText('Enter a path starting with / and no spaces.')).toBeVisible()
  for (const [lab, label, value, index, expected] of [
    ['HTTP GET', 'Request path', '/test-lab', 4, 'GET /test-lab HTTP/1.1'],
    ['DNS lookup', 'Domain name', 'offline.example.test', 2, 'offline'],
    ['Ping', 'Echo payload', 'ping-lab', 2, 'ping-lab'],
  ] as const) {
    await button(page, lab).click()
    await page.getByLabel(label, { exact: true }).fill(value)
    await button(page, 'Generate capture').click()
    const download = button(page, 'Download PCAP')
    await expect(download).toBeDisabled()
    await button(page, 'Inspect packet ' + index).click()
    await expect(button(page, 'Choose packet ' + index)).toHaveAttribute('aria-pressed', 'true')
    await expect(page.locator('.lesson-inspector')).toContainText('Packet ' + index + ' ·')
    await page.locator('.lesson-inspector summary').filter({ hasText: 'HEX and ASCII' }).click()
    await expect(page.locator('.lesson-inspector pre').last()).toContainText(expected)
    const pending = page.waitForEvent('download')
    await download.click()
    const file = await readFile(await (await pending).path())
    expect(file.readUInt32LE(0)).toBe(0xa1b2c3d4)
    expect(file.includes(Buffer.from(expected))).toBe(true)
    await expect(page.getByText(/Lab complete/)).toBeVisible()
    await page.setViewportSize({ width: 390, height: 844 })
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  }
  expect(errors).toEqual([])
})
