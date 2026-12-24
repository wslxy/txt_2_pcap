import { defineConfig } from '@playwright/test'
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const local = resolve(root, process.platform === 'win32' ? '.venv/Scripts/python.exe' : '.venv/bin/python')
const python = existsSync(local) ? '"' + local + '"' : 'python'
const baseURL = 'http://127.0.0.1:18179'

export default defineConfig({
  testDir: './e2e',
  workers: 1,
  timeout: 60000,
  expect: { timeout: 15000 },
  reporter: [['list'], ['junit', { outputFile: 'test-results/browser.xml' }]],
  use: { baseURL, locale: 'zh-CN', viewport: { width: 1536, height: 1024 }, screenshot: 'only-on-failure' },
  webServer: {
    cwd: root,
    command: python + ' -m frontend.e2e.server',
    url: baseURL + '/api/ready',
    reuseExistingServer: false,
    timeout: 60000,
    gracefulShutdown: { signal: 'SIGTERM', timeout: 5000 },
  },
})
