# Txt2Pcap Studio

在本机构造、批量生成和验证 Ethernet PCAP。命令行与页面共用 Scapy 构造引擎，生成后重新打开磁盘文件，检查协议字段、时序和载荷。所有会话只写入文件，域名和 URL 仅作为报文内容。项目使用 MIT 许可。

## 启动

需要 Python 3.11+ 和 Node.js 22.12+。首次在仓库根目录执行以下命令。若只使用 CLI，可省去两条 npm 命令和 Uvicorn 启动命令。示例使用 Windows PowerShell。Linux 和 macOS 将虚拟环境解释器路径改为 .venv/bin/python 即可。

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
npm --prefix frontend ci
npm --prefix frontend run build
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
~~~

打开 [工作台](http://127.0.0.1:8000/)，以后只需执行最后一条命令，按 Ctrl+C 停止。开发前端时另开终端运行 `npm --prefix frontend run dev`，Vite 将 `/api` 代理给本机 8000 端口。接口、参数、错误码和可运行示例见 [本地 API 手册](backend/API.md)，服务还提供 [交互式接口文档](http://127.0.0.1:8000/docs) 与 [OpenAPI JSON](http://127.0.0.1:8000/openapi.json)。

第一次打开工作台会出现「新手指导」。它用 8 步介绍项目、模板、手动构造、批量制作、PCAP 验证、任务中心和网络知识库。可以点选步骤、使用上一步/下一步、键盘左右方向键或 Esc。跳过或完成后不会再次自动弹出，工作台右上角的「新手指导」可以随时重新打开。

## 从模板生成第一份 PCAP

1. 在「项目管理」新建项目，或使用默认项目。每个项目可设置标签、描述和默认网络参数。
2. 打开「模板中心」，选择「HTTP GET 成功访问」，点击「使用模板」。修改两端 IP、请求路径和响应体。域名写入 Host，网络层地址单独填写。
3. 在「更多参数」设置随机种子 42 和起始时间 1700000000。构造器自动预览，点击时间线中的包查看逐层字段、HEX / ASCII 与校验结果。点击「显示完整字段」展开时间、地址、端口、Seq、Ack 和载荷长度。
4. 点击「生成 PCAP」下载抓包、配置和 JSON 或 Markdown 报告。将文件拖进「PCAP 验证」再次检查。需要还原会话时，从任务详情点击「载入构造器」。固定全部输入、种子、时间与引擎版本可以复现文件字节。

### 预设与专家编辑

| 场景 | 可调整的内容 |
|---|---|
| HTTP/1.1 | GET、POST JSON、表单登录、401、403、404、500、文件下载，支持自定义方法、逐行首部、正文、自动长度和分块编码 |
| TCP | 握手、连接重置、完整双向载荷，支持窗口、MSS、初始序号、时间戳选项 |
| UDP、DNS、ICMP、ARP | 数据报、A/AAAA 查询与应答、回显、IPv4 地址解析 |
| MQTT、Modbus TCP | MQTT 3.1.1 CONNECT/CONNACK，Modbus 功能码 03 读取一个保持寄存器 |

16 个内置模板可复制到项目中编辑，也可在构造器保存新模板或在模板中心导入 [中文响应示例](examples/template.json)。专家模式下选择包，点击编辑，填写单帧覆盖值。修改后会先校验结构。例如把请求包 TTL 改为 48 可以通过，把应答 ACK 改为不连续值会显示失败的字段与修正建议。清空覆盖值可恢复自动计算。

### 批量制作

选择格式后导入文件或粘贴原文。预览会给出有效数、包数和错误行。配置全局种子、起始时间、并发上限及命名规则，再开始制作。每条记录产生独立 PCAP。

| 输入 | 示例 | 使用方法 |
|---|---|---|
| CSV | [两条 HTTP 记录](examples/batch.csv) | 首行为字段名，也可导入下方的四列 CLI 示例。浏览器可识别 UTF-8 和 GB18030 |
| JSONL | [HTTP、DNS 和 ICMPv6](examples/batch.jsonl) | 每行一个 JSON 对象，可按行指定模板 ID、种子和逐包覆盖 |
| 参数矩阵 | [八种参数组合](examples/matrix.json) | 每个字段为非空数组，按笛卡尔积展开 |

任务可以暂停、继续、取消和按原配置重试。暂停与取消以记录为单位，已开始的记录会写完。遇错停止按顺序运行，遇错继续最多并发四条。结束后点击成功行的文件名即可单独查看、复验并下载，也可下载整批 ZIP。清单 `manifest.json` 列出每条输入的行号、种子、状态、包数和文件位置。ZIP 内 `success/` 存放验证通过的文件，`failed/` 存放失败详情，`reports/` 存放逐条回读报告。

### 项目、历史与学习

任务中心按项目留存配置快照、种子、起止时间、引擎与 Scapy 版本、日志、错误和下载地址。默认数据目录为 `backend/data/`，启动前可通过 `TXT2PCAP_DATA` 改到其他本地目录。配置、请求首部和原始报文按输入明文保存。项目复制只复制设置和用户模板。ZIP 导出包含任务、场景、模板、制品和报告。导入分配新 ID，并重读生成文件核验。删除项目也会删除它的历史与制品。

「网络知识库」可搜索 21 个知识点。从文章进入构造器，或运行 TCP 握手和 HTTP 交互演示、序号计算、IPv4 子网划分与地址转换、十六进制和 ASCII 转换、HTTP Header 查看、TCP Flags 查询、Wireshark 显示过滤器生成。

## 兼容命令行

在已安装依赖的 Python 环境中，原有命令继续可用。按上面的虚拟环境方式安装后，可用 .\.venv\Scripts\python.exe 代替 python。

~~~powershell
python txt_2_pcap.py examples/http.csv output.pcap --seed 42 --start-time 1700000000
python txt_2_pcap.py --help
~~~

CSV 首行为标题，前四列依次为请求头、请求体、响应头、响应体。含换行、逗号或双引号的字段按 CSV 规则引用，多行 HTTP 头使用真实换行。见 [两条 HTTP 会话](examples/http.csv)。默认尝试 UTF-8（含 BOM）、GB18030、Latin-1，可通过 `--encoding` 指定。数字 Host 提供目标 IP 和可选端口，域名请配合 `--server-ip 203.0.113.10` 指定离线目的地址。程序保留原 Host 字段。IPv6 地址在 Host 内带方括号，配合同族 `--client-ip`。

`csv_to_pcap(input_csv, output_pcap)` 返回成功转换的记录数。`generate_tcp_stream`、`calculate_tcp_length`、`build_http_layer`、`parse_host` 和 `NetworkConfig` 仍可从 `txt_2_pcap` 导入。命令行按原始 HTTP 文本写入，规范化头部换行并保留正文空白和声明的长度。默认严格校验，`--skip-errors` 可跳过单行构造或回读校验失败的记录，警告使用含标题的逻辑记录编号。空输入、全部无效、写入或最终校验失败时返回非零退出码并保护已有目标文件。多条会话按实际包数顺排，短 HTTP 默认 9 帧，长正文按 MSS、接收窗口和 MTU 分段，序号按 32 位回绕。

## 验证和适用范围

- 文件支持经典 Ethernet PCAP，大端或小端，微秒或纳秒时间精度，单层 802.1Q。PCAPNG 请先在 Wireshark 中另存为经典 PCAP。单文件最多 16 MiB、5000 帧，每帧至多 65535 字节。一个正文最多 262144 个 UTF-8 字节，UDP 和 ICMP 单条载荷至多 65000 字节。
- 重读时核对全局头、记录长度、截断、时间、重复帧、协议字段、校验和、TCP 连接状态、序列号回绕、重组和 HTTP 正文。自动生成的单会话还要与原配置生成的参考帧比较。出现失败项时，生成任务保留报告和配置，正常下载入口只发布通过校验的 PCAP。上传验证会保留用户提供的原文件。
- 报告统计通过、警告、失败和未检查次数。通过项每种规则展示第一条样本，细节列表限制约 2000 项。警告保留在报告中，例如合法重传或零窗口。IPv4 分片和 IPv6 扩展首部后的上层解析记为未检查。HTTP 校验针对每条连接一次请求和响应。长连接多轮交换、截获半条连接、复杂乱序和网卡校验和卸载可能需要人工复核。
- 可选的 TShark 增强验证在本地检查通过后调用，通过 `-n` 关闭名称解析，记录版本、参数、退出码、协议列表、帧数和错误输出。程序搜索 PATH、Windows 应用注册信息及常用安装目录。缺少工具时对应检查记为未检查，本地 Scapy 校验仍可使用。
- 一份数据目录供一个本地 Uvicorn 工作进程使用。服务重启会把中断任务标为失败，可通过快照重试。单批上限 500 条、10000 包，展开快照上限 6 MiB。项目 ZIP 上限 64 MiB，展开上限 128 MiB、4096 个条目。

## 开发和验收

~~~powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
npm --prefix frontend run typecheck
npm --prefix frontend run build
~~~

实测环境、回归范围、浏览器路径和重验步骤见 [验收记录](docs/acceptance.md)。
