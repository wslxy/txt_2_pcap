# Txt2Pcap Studio 前端

使用 Node.js 22.12+ 和 npm。在仓库根目录先启动 Python 服务，然后在 frontend 目录启动前端。

    npm ci
    npm run dev

开发页默认为 http://127.0.0.1:5173/ ，Vite 将 /api 请求转发到 http://127.0.0.1:8000 。开发时可通过 PCAP_API_TARGET 修改转发目标，VITE_API_BASE_URL 可指定包含 /api 的前端接口根路径。路由使用 URL 中的 #，支持单独刷新任务详情。

    npm run typecheck
    npm run build

生产构建写入 frontend/dist，FastAPI 可在同一端口托管构建后的页面。打开根路径进入工作台，通过项目选择器切换任务和模板范围。

## 自动化回归

在仓库根目录安装 Python 开发依赖后，从 frontend 目录执行以下命令。Playwright 优先使用根目录 .venv，其次使用 PATH 中的 python。测试服务监听 127.0.0.1:18179，使用独立测试数据目录。完整流程见 [CI 与打包](../docs/ci.md)。

    npm run build
    npx playwright install chromium
    npm run test:e2e

## 浏览器验收

1. 新建项目，选择 HTTP GET 成功访问模板，更改两端地址和响应内容。
2. 查看包时间线、完整字段和 HEX / ASCII，确认验证结果后生成 PCAP。下载 PCAP、配置、JSON 与 Markdown 报告。
3. 将下载文件拖入 PCAP 验证，核对包数、标志位、字段及报告。任务中心可查看历史、配置和日志。
4. 在手动构造中切换专家模式，编辑单个包并应用。结构检查失败时，表单显示失败原因。
5. 保存自定义模板，验证复制、编辑和 JSON 导入导出。通过项目管理导出并重新导入 ZIP，核对模板和任务历史。
