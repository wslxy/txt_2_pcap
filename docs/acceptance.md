# Txt2Pcap Studio 本地验收记录

## 1.4.0 本地回归

本轮基于 b45129d，使用 Windows x64、Python 3.13.17、Scapy 2.8.0、TShark 4.6.10 和 Chromium 156。项目及实验文件均使用隔离目录。实际抓包复用此前采集的自建 Windows 本机回环 HTTP 会话。

| 检查 | 结果 |
|---|---|
| 本地自动化 | 标准版 pytest 339 项通过，无跳过。Playwright 24 条通过。新增会话对比、原始 HTTP、临时草稿、错误行修复、覆盖范围、预览及分享回归 |
| 批量 | examples/review.jsonl 快速检查可构造 2 行，完整预检通过 1 行，定位第 2 行第 5 包 tcp.ack 及第 3 行 ttl。修复后仅执行第 2、3 行，复用第 1 行，种子保持 42、43、44 |
| 精简预览 | 相同 128 KiB 响应体，固定种子 42、起始时间 100。完整接口 JSON 813974 字节，精简接口 49327 字节，减少 93.94%。逐一核对 142 帧，字段与原始字节一致。该数值不包含后续详情传输，也不代表耗时或内存改善比例 |
| 分享 | 任务和项目分别下载 JSON 及 Markdown，四份摘要都不含测试标记、其十六进制表示、原始正文和任务标识。项目 ZIP 保留原件，不能当作脱敏摘要 |
| 跨版本 | 31 个 IPv4、IPv6、VLAN 固定样本的 SHA-256 与 1.3.1 一致，208 帧和 2504 次 TShark 字段对照零差异。1.2.1 归档 6 个任务恢复，4 种被修改的归档被拒绝并回滚 |
| 视口与数据流 | 1536×1024 与 390×844 检查原始 HTTP、批量错误、分享、会话和对比。9 与 11 帧的同内容样本文件不同、载荷一致。HTTP 404 与正文变化能跳转至差异包。另对照已有 11 帧回环实抓和同载荷合成样本 |

不涵盖其他实体电脑、物理网卡和长时间生产并发。剪贴板受限和 TShark 勾选等界面分支有受控模拟，外部解码另由实际 TShark 独立执行。后续历史记录仅对应各自版本。

## 1.3.1 本地回归

本轮在 Windows 11 x64 上复测。使用 Python 3.13.17、Scapy 2.8.0、TShark 4.6.10、Node.js 24 及 Playwright Chromium。所有写入均使用隔离的测试目录。

| 范围 | 实测结果 |
|---|---|
| Python | 修复前 228 项通过。修复后 270 项通过，未跳过。新增 21 项[协议检查](../tests/test_protocol_regression.py)、20 项[上传、归档与重试](../backend/tests/test_artifact_regression.py)及低磁盘清理与恢复测试 |
| 合成样本和独立实抓 | 16 个模板、31 组网络层与 VLAN 组合，共 208 帧，TShark 对照 2504 个字段，无差异或未比较项。复用上次独立采集的 Windows 回环原件，11 帧、2.4598 毫秒，461 项校验通过，原件摘要不变 |
| Web | TypeScript 类型检查和生产构建通过，11 条浏览器用例通过。验证中文文件名、批量单行后缀、下载失败重试、验证失败后从详情重试及低空间提醒。下载 404 和就绪 503 的页面分支使用受控响应，后端另有真实文件和数据库集成测试 |
| 历史兼容 | 1.2.1 归档的 6 个任务成功恢复，重新下载的单个文件及批量文件字节保持一致。4 种不一致归档均被拒绝并回滚。CLI 固定样例为 18 帧，摘要与 1.2.1 一致 |
| 测试范围 | 1536×1024、390×844 使用 Chromium 桌面及移动视口模拟。没有采集新的业务流量。已编码 HTTP 正文检查传输长度，未解压时不判断其文字编码 |

## 1.3.0 本地验收

基线为标准版 1.2.1 的 790d82a。使用 Windows 11 x64、CPython 3.13.17、Scapy 2.8.0、TShark 4.6.10、Node.js 24 和 Chromium 156。验证使用隔离项目和本机自建回环会话，没有采集业务网络流量。

| 检查 | 结果 |
|---|---|
| 完整回归 | pytest 228 项通过，无跳过。新增 18 项[抓包特征与时序](../tests/test_capture_quality.py)、33 项[回环格式](../tests/test_loopback_capture.py)及 28 项[WebSocket](../tests/test_websocket_checks.py) |
| 模板交叉验证 | 16 个模板在 VLAN 73 下生成 31 组 IPv4/IPv6 样本，共 208 帧。TShark 实际比较 2504 个字段，差异和未比较项均为 0。ARP 仅测试 IPv4 |
| HTTP 对照 | 同一请求 38 字节，响应 52 字节。种子 42 与起始时间 1700000000 下，旧版 9 帧 800 毫秒。局域网模拟使用 RTT 2 毫秒和处理时间 5 毫秒，9 帧 11.43 毫秒。单独确认末次响应和首个 FIN 后为 11 帧 11.675 毫秒 |
| 自建 Windows 回环实抓 | 11 帧 2.4598 毫秒，链路 NULL，原件校验通过 461 项。四次挥手样本与原件逐帧 TCP 方向、Flags、相对 Seq、相对 Ack 和载荷字节一致，各 147 项 TShark 对照无差异。链路、地址、端口、时间、MSS 和窗口仍有差异 |
| 边界复验 | 三轮 HTTP 流水线、128 字节窗口下，未确认数据峰值从 357 降至 119 字节。第 4 包时间改至起点后 350 毫秒，TSval 及下一包 TSecr 由 301 修正为 351。PCAPNG 中间隔 2 纳秒的记录可区分，颠倒顺序会被拒绝 |
| 兼容性 | 1.2.1 归档的 6 项任务恢复。原 PCAP、批量 ZIP 和配置字节保持一致。两个模拟写入失败任务按旧快照重试成功，4 种篡改归档均拒绝并回滚。单任务校验报告导入时按新规则重新生成。CLI 默认样例仍为 18 帧，摘要与 1.2.1 相同 |
| 页面验收 | 离线 npm ci、类型检查、生产构建和 8 条 Playwright 用例通过。1536×1024 和 390×844 视口验证时序切换、生成下载、实抓上传、HEX 字节、报告、刷新及再次上传。未观察到页面空白、错误遮罩、横向溢出或控制台异常 |

以上结果适用于本机和本批样本。回环时延和 MSS 无法代表物理网卡或广域网。移动尺寸为 Chromium 模拟。本轮未执行远程 CI、跨机或现场验收。

## 1.2.1 历史结果

基于 main 的 a8ddabc 继续修复并验收，在 Windows x64 上使用 Python 3.13.17、Scapy 2.8.0、TShark 4.6.10、Node.js 24.22.3 和 Playwright 1.64.1 验收。复现命令及远程矩阵见 [持续集成与打包](ci.md)。

| 检查 | 实测结果 |
|---|---|
| 全仓 pytest | 149 项通过，失败、错误、跳过均为 0。含 24 项[可靠性测试](../backend/tests/test_reliability.py)和 13 项[报文回归](../tests/test_wire_regression.py) |
| 真实 TShark 字段对照 | 16 个内置模板覆盖 31 组 IPv4 和 IPv6 样例，带 VLAN 73，ARP 仅用 IPv4。共 208 帧，1953 次字段比较无差异。另有模拟差异用例检查错误定位 |
| 新增报文范围 | Ethernet PCAPNG 读取与经典格式转换、IPv4 分片重组、IPv6 扩展链、WebSocket RFC6455 帧、多轮 HTTP/1.1、HTTP 流水线、长连接压力、模板预期字段与编码检测 |
| 任务与存储 | 数据库备份和回滚、锁竞争、磁盘不足、后台取消、任务失败隔离、中断后重试、单次任务源文件摘要重试、项目归档后源文件重试、清理确认、包分页与原始下载 |
| CLI 兼容 | examples/http.csv 使用 --seed 42 --start-time 1700000000 --strict-encoding，生成 18 帧。SHA-256 为 `6c5e2abbc206804bc13e854c4bdd113585b11326add94afd5af182c6b984fdaa` |
| 前端与 [Chromium 回归](../frontend/e2e/studio.spec.ts) | 类型检查和生产构建通过，7 条浏览器用例通过，包含任务详情重试入口和下载失败反馈。覆盖新手指导、受限存储、移动导航、路由恢复、模板及专家编辑、下载再上传、多轮会话、矩阵批量、项目 ZIP 往返与清理确认 |
| 本机启动与预览 | 从数据库版本 1 升级至 2，已生成旧库备份。就绪检查通过。1536×1024 与 390×844 视口下检查新手指导、首页、手动构造。两轮 HTTP 的 12 帧预览分别通过 613 项检查，无警告、失败、跳过或页面控制台错误。工作台状态统计、批量异常筛选、表格语义和移动指导焦点均复验通过。新增 WebSocket、IPv6 扩展链、HTTP 流水线和 8 并发长连接回归通过 |

测试使用本机构造的抓包和隔离的项目数据。移动视口由 Chromium 模拟。上述结果不覆盖其他浏览器、真机、生产流量或长时间高并发运行。协议未覆盖范围以报告中的 scope_warnings 为准。以下为 1.0 历史记录，旧版协议限制保留供对照。

## 1.0 历史验收

以下内容是 1.0 版本的历史记录，不能作为当前 1.2.1 能力范围的说明。当前版本的验收结果和限制以本文件前面的「1.2.1 本轮结果」以及验证报告中的 scope_warnings 为准。

2026-12-23 至 2026-12-24，在 Windows x64 本机完成。Git 基线为 57e4803，验收对象包含工作区中的 CLI 改造、服务端、前端与测试。临时服务使用独立 SQLite 目录和回环端口。日常运行入口使用 127.0.0.1 的 8000 端口。

### 环境与复验命令

Python 3.13.17、Scapy 2.8.0、Pydantic 2.14.4、FastAPI 0.168.4、Uvicorn 0.58.0、Starlette 1.11.2、pytest 9.2.0、httpx2 2.18.1、Node.js 24.22.3、npm 11.19.1、Vite 8.4.5、TShark 4.6.10。前端依赖从 package-lock.json 安装。程序使用标准库 SQLite 和进程内线程池，浏览器使用 React、TypeScript、React Router 和 TanStack Query。

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pip check
npm --prefix frontend ci
.\.venv\Scripts\python.exe -m pytest -q --tb=short
.\.venv\Scripts\python.exe -m compileall -q backend/app backend/batches.py packet_engine.py pcap_validation.py txt_2_pcap.py
npm --prefix frontend run typecheck
npm --prefix frontend run build
.\.venv\Scripts\python.exe txt_2_pcap.py examples/http.csv output.pcap --start-time 1700000000 --seed 42
git diff --check
~~~

### 自动化回归

全新虚拟环境中共通过 107 项，失败、错误、跳过均为 0。用例中包含对可选 TShark 的实机调用，缺少工具时仅该实机用例会跳过。依赖检查、Python 编译、TypeScript 类型检查、Vite 生产构建和 Git 空白检查通过。Windows Git 提示检出时会转换 LF 和 CRLF。

| 测试文件 | 通过数 | 核验重点 |
|---|---:|---|
| [test_txt_2_pcap.py](../test_txt_2_pcap.py) | 9 | 公开调用、Host、正文空白、错误跳过、GB18030、空文件、覆盖保护 |
| [test_packet_engine.py](../test_packet_engine.py) | 39 | 真实帧、TCP 回绕和握手关闭、窗口、分段重组、乱序重传、HTTP、IPv6、VLAN、DNS、UDP、ICMP、ARP、MQTT、Modbus、截断、校验和、TShark |
| [test_store.py](../backend/tests/test_store.py) | 8 | 并发重名、受限路径、活动任务、重启恢复 |
| [test_studio.py](../backend/tests/test_studio.py) | 10 | API 成功与错误、全部预设、单次下载、再上传、模板版本竞争、ZIP 恢复及回滚、写报告失败、重做批量任务 |
| [test_batches.py](../backend/tests/test_batches.py) | 16 | 三种输入、四列兼容、矩阵、行号、失败策略、队列暂停和取消、重试、逐行下载、路径和数量限制 |
| [test_function_matrix.py](../tests/test_function_matrix.py) | 25 | 产品级功能矩阵。健康与 OpenAPI、16 模板、CLI 示例、项目/模板/生成/上传/下载/ZIP、批量部分失败、错误边界、前端入口 |

前端首次使用引导也做了独立浏览器回归。已验证首次显示、步骤跳转、上一步/下一步、Esc 关闭、跳过后的 localStorage 持久化、工作台重新打开、完成后刷新不再自动显示、桌面和移动视口布局，以及控制台无错误。

早期 7 项原有测试通过。共享引擎和后端首轮合并回归通过 56 项。前端接入时为 63 项，批量和协议补充后为 82 项。产品级功能矩阵追加 25 项，当前整仓回归为 107 passed。初次合并测试的 Windows 临时目录创建失败已修复，默认 pytest 每次分配独立临时目录，功能矩阵额外使用仓库内 .test-tmp/matrix-* 并在测试结束清理。开发依赖改用当前 Starlette 支持的 httpx2。初期前端尚在建立，首轮完整类型检查与构建在界面接入时执行，后续多轮均重新构建并重测 CLI。

### 功能矩阵回归说明

tests/test_function_matrix.py 是面向产品入口的快速回归层。它不会替代协议细节测试，而是沿用户路径验证路由、状态和制品是否仍然连通。

| 矩阵区域 | 实际断言 |
|---|---|
| 启动与接口 | /api/health、TShark 状态、OpenAPI 必要路径、前端路由和 package scripts |
| 预制模板 | 16 个模板逐个通过 /api/generate，下载真实 PCAP，检查包数和报告 |
| CLI | examples/http.csv 生成 18 帧并回读，通过完整 PCAP 校验 |
| 项目与模板 | 新建项目、项目默认参数、自定义模板、生成、上传、配置下载、ZIP 导出导入和制品字节一致 |
| 批量 | JSONL 预览、成功与部分失败、manifest、单条重验、单条 PCAP 下载、失败行禁止下载 |
| 错误边界 | 未知模板、非法地址、非法端口、无效专家包号返回结构化错误且不产生任务副作用 |
| 前端构建 | 在当前 Node/npm 环境执行 npm run typecheck，Windows 使用 npm.cmd 兼容入口 |

该测试层只使用 FastAPI TestClient 和仓库内临时目录，不依赖真实监听端口、外部 URL、用户数据目录或系统网络状态。浏览器流程仍使用独立 Playwright 验收记录复核。

### 真实报文核验

1. CLI 示例输出 1577 字节、两条会话、18 帧，时间从 1700000000.000000 到 1700000001.700000。Scapy 检查 8080 和 80 端口、两组目标 IP 与中文正文。校验器通过 494 次，警告和失败均为 0，CLI 默认未启用外部工具，记 1 项未检查。另用 TShark 命令读取，识别到 GET、200、POST、201。重复运行的 PCAP SHA-256 为 6C5E2ABBC206804BC13E854C4BDD113585B11326ADD94AFD5AF182C6B984FDAA。
2. 16 个模板逐一通过真实 HTTP 接口生成。分别使用 IPv4 与 IPv6，ARP 只用 IPv4，均带 VLAN 73、优先级 3、种子 616 和起始时间 1700000000。31 组均从下载链接取回，Scapy 检查 208 帧的链路类型、IP 版本、VLAN、帧数。生成报告累计通过 8833 次，警告、失败、未检查均为 0。每组 TShark 退出码均为 0，读包数与配置和回读结果一致。协议列包括 HTTP、HTTP/JSON、TCP、UDP、DNS、ICMP、ICMPv6、ARP、MQTT、Modbus/TCP。
3. 浏览器从 GET 模板开始，客户端 192.0.2.38 端口 50275，服务端 203.0.113.77 端口 8080，路径 /notes，Host 为 example.test:8080。响应正文含前导空格、中文和末尾换行，共 29 字节。种子 2026，起始时间 1700000000，间隔 0.1 秒。启用增强校验后生成 778 字节、9 帧，通过 355 次。上传同一文件通过 251 次。两份报告均为零警告、零失败、零未检查。上传验证没有原始场景约束，因此检查次数较少。两次解析的包数组完全一致。
4. 从相同配置直接再次生成、刷新历史任务后重新载入并生成、重启服务后再次下载，均与首个文件逐字节一致。SHA-256 为 11F701C90152F61D84E334FBFA657926BE23BDE2B08141DEEA8C0D6739FABA15。额外用 TShark 开启 IP 和 TCP 校验和检查，9 帧两列状态均为 1，表示正确。

以下命令可复查下载的 IPv4 HTTP 样本。请使用实际 TShark 安装位置和下载文件名。

~~~powershell
tshark -n -r enhanced.pcap -o tcp.check_checksum:TRUE -o ip.check_checksum:TRUE -T fields -e frame.number -e ip.checksum.status -e tcp.checksum.status -e http.request.method -e http.response.code -e http.content_length
~~~

### 浏览器验收

独立开发服务通过 npm run dev 在本机 18173 临时端口启动，首页及 /api/health 代理均返回 200。生产构建由 FastAPI 同源托管。8000 端口的工作台和 /docs 返回 200，/openapi.json 列出 23 个 API 路径。测试服务已关闭。

会话缺少 Browser 插件，使用 Playwright Chromium 访问实际 Uvicorn 服务。以 1536×1024 和 390×844 为主要视口，补查 320、375、440、620、768、820、930、980、1080、1280、1440 像素宽度。八个顶级页面均可访问，页面标题和路由匹配，页面有内容，无框架错误遮罩、页面级横向溢出或相关控制台错误。宽表可在内部滚动。首次进入日常服务检查为 1 个项目、16 个模板、0 个任务。手动构造页增强预览通过 355 次且未新增历史任务。

| 操作路径 | 实测结果 |
|---|---|
| 项目管理、模板中心 | 项目新建、编辑、复制、删除、ZIP 导入导出和切换正常。模板新增、复制、编辑、导入导出和删除正常。导入项目后可查看历史与模板 |
| 手动构造、包时间线 | 自动预览、完整字段、逐层展开、HEX / ASCII、专家模式第 4 包 TTL 改为 48、生成、下载配置与两种报告、重新上传均通过 |
| 批量制作 | 浏览器导入 CSV 生成 2 份共 18 帧，JSONL 生成 3 份共 13 帧，矩阵生成 8 份共 72 帧。矩阵重试的 8 份 PCAP 逐字节相同，单行直接下载与 ZIP 内对应文件相同 |
| 批量异常 | 一条有效 DNS、一个畸形 JSON、一个越界端口，结果为 1 成功、2 失败。100 条任务暂停、继续并取消，最后一轮实测完成 8 条，其余标为跳过。完成数随取消时间变化 |
| 验证中心 | 上传截断 DNS 文件，定位到 record.available_bytes。手动改坏 ACK、正文长度错误、校验和错误都能触发失败。失败生成任务的 PCAP 下载返回 404 |
| 任务中心 | 重新加载页面和重启服务后仍可查询报告、读取配置和下载报文。项目删除后恢复副本的下载继续有效 |
| 网络知识库 | 握手分步、HTTP 播放、Seq 回绕、/31 子网、中文十六进制往返、错误长度、Flags 切换、IPv6 过滤器生成和 DNS 示例跳转均完成 |

对照工作台和构造器设计图复核了首屏导航顺序、页名与主操作、统计栏、快捷入口、表格列、双栏编辑和包高亮。已调整桌面字号、手机任务布局、时间线表头和截断帧定位。首屏导航与操作名称符合设计，批量入口文案明确列出了三种格式，数据和包长使用实测值，增加了 IP 版本快捷填写及载荷摘要。

### 1.1 范围

本次覆盖本机单进程和 Chromium，移动尺寸通过浏览器视口模拟。当前验证器支持 Ethernet PCAP 和 PCAPNG 读取，可提供通过回读的经典 PCAP 转换文件。构造器支持同一 TCP 连接的多轮 HTTP/1.1 与流水线请求。验证器支持有限 IPv6 扩展链解析和 WebSocket RFC6455 Upgrade/帧检查。TLS 内容、WebSocket 非标准扩展、IPv6 Fragment 非零分片重组、其他浏览器、真实移动设备仍待专项验证。报告中的 scope_warnings 是判断具体文件覆盖范围的依据。

上传验证任务会在提交时把原始文件保存在任务目录，并保存大小和 SHA-256。单次失败任务可以使用任务详情中的重试入口。项目 ZIP 当前保留生成文件和验证报告，不迁移单次上传任务的内部源文件。导入后的旧上传任务仍可查看和下载，但不能保证继续使用单次重试，需要重新上传原始文件。
