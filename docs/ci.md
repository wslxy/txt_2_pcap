# 持续集成与打包

[GitHub Actions 工作流](../.github/workflows/ci.yml) 在推送到 main、目标为 main 的拉取请求或手动触发时执行。同一分支有更新时会取消旧的运行。

| 环境 | 内容 | 产物 |
|---|---|---|
| Ubuntu，Python 3.11、3.12、3.13 和 Windows，Python 3.13 | 使用 `constraints.txt` 安装已验证的 Python 依赖，执行 pip check，Node.js 22 安装锁定依赖，Python 编译、pytest、CLI 严格编码冒烟、TypeScript 类型检查、Vite 生产构建 | 每个环境独立的 reports 归档，包含 `.test-tmp/pytest.xml` |
| 上述 Ubuntu Python 3.13 环境 | 额外安装 Chromium，连接隔离的本机 Uvicorn 执行 Playwright，成功后构建发布包 | 浏览器 JUnit XML、失败时的截图，成功时另有 studio-bundle |

Ubuntu Python 3.13 任务安装并确认 TShark 可用，其他环境缺少工具时两条外部验证测试可跳过。两个版本都用 examples/edition-parity.json 检查 31 份按固定参数生成的文件。修改引擎后必须先确认协议和兼容影响再审查基准变更。Scapy 验证、模拟外部差异检查和构建仍会执行。对照结果应以实际安装 TShark 的验收记录为准。

## Windows 本地复现

在仓库根目录的 PowerShell 执行。产品矩阵会调用 TypeScript，故先运行 npm ci。浏览器回归需要空闲的 127.0.0.1:18179，测试数据写入 frontend/test-results/studio-data，与日常项目分开。

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pip check
npm --prefix frontend ci
.\.venv\Scripts\python.exe -m compileall -q backend/app backend/batches.py capture_formats.py ipv4_reassembly.py packet_engine.py pcap_validation.py tshark_fields.py txt_2_pcap.py
python -c "from pathlib import Path; Path('.test-tmp').mkdir(exist_ok=True)"
.\.venv\Scripts\python.exe -m pytest -q --tb=short --junitxml=.test-tmp/pytest.xml
.\.venv\Scripts\python.exe txt_2_pcap.py examples/http.csv smoke.pcap --seed 42 --start-time 1700000000 --strict-encoding
npm --prefix frontend run build
Push-Location frontend
npx playwright install chromium
Pop-Location
npm --prefix frontend run test:e2e
~~~

Linux 和 macOS 使用 .venv/bin/python，进入 frontend 安装 Chromium 后回到仓库根目录。`requirements*.txt` 保留兼容范围，实际安装由根目录的 `constraints.txt` 固定。升级 Python 依赖时，先在 Python 3.11、3.12、3.13 和 Windows smoke 矩阵通过，再更新 constraints 文件和验收记录。Linux 运行器上使用 `npx playwright install --with-deps chromium`。单独验证外部工具对照时运行 `python -m pytest tests/test_wire_regression.py -q -s -rs`，核对是否出现跳过。

## 核对打包结果

在干净的 Git 工作区用刚刚通过测试的版本和 frontend/dist 运行以下命令。测试报告放在被 Git 忽略的 `.test-tmp` 目录中，避免打包前留下未跟踪的 `pytest.xml`。

~~~powershell
.\.venv\Scripts\python.exe scripts/package_studio.py
Get-FileHash -Algorithm SHA256 -Path release/studio-*.zip
~~~

将摘要与同名 .sha256 文件比较。ZIP 包含已跟踪的项目文件、前端生产构建和 build.json。该文件记录版本、Git 提交、Python 解释器及当前虚拟环境的依赖清单。包内不带 Python 运行时、虚拟环境、node_modules 或用户项目。解压后按 [启动说明](../README.md#启动) 安装 Python 依赖并启动 Uvicorn，可以省去 npm 构建。工作流仅上传 Actions 制品，不自动创建 GitHub Release。
