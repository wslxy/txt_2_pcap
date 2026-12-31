# Txt2Pcap Studio 本地 API

从仓库根目录启动服务。

~~~powershell
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
~~~

访问 [本地页面](http://127.0.0.1:8000/) 或 [交互式 API 文档](http://127.0.0.1:8000/docs)。机器可读说明位于 `/openapi.json`。生产页面使用 `frontend/dist`，开发时 Vite 代理 `/api`。下表路径均相对 `http://127.0.0.1:8000/api`，响应中的下载 URL 已包含 `/api` 前缀。

默认数据目录为 `backend/data`，可在启动前设置环境变量 `TXT2PCAP_DATA`。一个数据目录使用一个 Uvicorn 工作进程。SQLite 保存任务与项目，文件位于 `artifacts/<task_id>/`。服务重启时，仍在运行的任务会转为 `failed` 并记录 `INTERRUPTED`，批量任务可从冻结的配置重试。由于配置、HTTP 头、原始包、上传源文件和导出归档会保留输入明文，建议使用演示数据。

## 1.4.0 接口补充

启用 TShark 时，后端用二进制标准输入传递已回读的文件，参数为 `-n -r -`。这样外部工具不需要访问工作区路径。原有文件大小限制、字段检查、超时和退出码记录仍然生效。

以下路径均位于 /api 下。既有同步生成、上传和完整预览保持兼容。

| 请求 | 输入与语义 |
|---|---|
| POST /preview?compact=true | 同原预览请求。scenario 仅含已解析的 seed 和 start_time。与发出预览时的场景合并后再生成。返回 preview_id、packets 摘要及 report，仍执行写盘回读 |
| GET /preview/{preview_id}/packets/{index} | 包号从 1 开始。返回同一次回读中的字段、HEX 与 ASCII，过期或被回收时返回 410 PREVIEW_EXPIRED，重建预览即可。缓存仅在当前服务内存中，5 分钟过期，至多 12 份，预算 24 MiB |
| GET /analysis | 必填 left，选填 right、project_id（默认 default）。值为已有单文件任务 ID。多连接使用从 1 开始的 left_flow 与 right_flow，翻页使用 left_page 与 right_page。每方向 64 KiB。返回 left、right 和 comparison。file_equal 对照文件 SHA-256，stream_equal 对照所选会话各方向的完整内容，无法判断时为 null。含原始明文，禁止当作分享摘要 |
| GET /tasks/{id}/share 或 /projects/{id}/share | format 取 md 或 json，默认 md。按允许列表生成统计。单文件任务最多附带报告中前 100 条非通过记录的规则分类、状态与包号。未知字段值替换为 unknown，不包含原始抓包、地址、名称、输入、自由文本或日志 |
| POST /batches/preview | 快速校验与构造，返回有效行、原始记录、解析的 seed、start_time 和 fingerprint。edits 用从 1 开始的逻辑序号替换整行输入，原始行号保留 |
| POST /batches/preflight | 提交和预览相同的请求体，回填 seed 与 start_time。可加 indices 数组选行，省略则检查全部。建议以查询参数 fingerprint 绑定预览。返回 HTTP 202 及预检 id |
| GET /batches/preflight/{id} | 轮询 running、cancelling、completed、cancelled、failed。逐行给出包号、字段、建议和检查范围。失败时核对 code、message。内存结果保留约 10 分钟，最多保留 16 份已完成记录。并行预检最多 2 份 |
| POST /batches/preflight/{id}/cancel | 请求在行之间停止，临时文件会清除。预检不发布 PCAP，也不写任务历史 |
| POST /batches?fingerprint=… | 正式制作再次检查配置、模板和解析后的输入。已变化时返回 409 STALE_PREVIEW，预检后台执行时会在结果里报告相同错误码。正式制作仍需独立回读 |
| POST /batches/{id}/repair | 传 edits 对失败行打字段补丁，include_skipped=true 时包含跳过行。例见下方。创建新的子批次，保留原始序号、可用的时间和种子、模板版本。成功文件只有摘要和回读均通过才复用。完整重跑仍用 /retry |

~~~json
{"edits":{"2":{"overrides":[]},"3":{"ttl":55}},"include_skipped":false}
~~~

任务及清单的 wire_status 和 semantic_status 分别表示结构与语义。partial 表示未完成全部语义检查。未知值不计为通过。sensitive_categories 是本地识别出的可能敏感类别，不包含匹配值。修订清单 revision 记录原任务 ID、重试和修改的原记录序号。原始模板已失效时需在修订中明确提交 template_id 为 null 和所需场景字段。

## 第一次生成

在仓库根目录安装依赖并启动服务后，可直接运行以下 Python 示例。它使用 POST 模板生成含中文正文的 HTTP 会话，下载实际 PCAP、JSON 配置和验证报告，再用 Scapy 打开文件。

~~~python
import json
from pathlib import Path
from urllib.request import Request, urlopen
from scapy.utils import rdpcap

base = "http://127.0.0.1:8000"
payload = {
    "name": "演示请求",
    "project_id": "default",
    "template_id": "http-post",
    "scenario": {
        "client_ip": "192.0.2.7",
        "server_ip": "203.0.113.10",
        "request_body": '{"message":"你好"}',
        "response_status": 200,
        "seed": 42,
        "start_time": 1700000000,
    },
}
request = Request(base + "/api/generate", data=json.dumps(payload).encode(),
                  headers={"Content-Type": "application/json"})
with urlopen(request) as response:
    task = json.load(response)
assert task["status"] == "success", task.get("error_message")
for key, suffix in {"pcap": "pcap", "config": "config.json", "report": "report.json"}.items():
    with urlopen(base + task["downloads"][key]) as response:
        Path(task["id"] + "." + suffix).write_bytes(response.read())
packets = rdpcap(task["id"] + ".pcap")
assert len(packets) == task["packet_count"] == 9
~~~

## 项目和模板

| 方法 | 路径 | 请求与结果 |
|---|---|---|
| GET | /health | 返回 status、version 与 tshark 的可用性、版本和原因 |
| GET | /ready | 检查数据库写事务、schema_version、制品写权限、可用空间和两类队列。任一必要条件不满足返回 503，frontend_built 只表示页面是否已构建 |
| GET、POST | /projects | 列出项目或新建项目，名称必填，可带 description、tags、defaults |
| GET、PUT、DELETE | /projects/{id} | 查询、更新或删除项目，更新需给出 name。默认项目 default 可编辑，保留为初始入口。活动项目需先完成或取消任务再删除 |
| POST | /projects/{id}/cleanup | 先仅传 days 预览历史，再附上原样返回的任务 ID 列表 confirmed_ids 执行永久清理 |
| POST | /projects/{id}/copy | 复制项目配置、标签和用户模板。副本从空任务历史开始 |
| GET | /projects/{id}/export | 下载 ZIP。包含 project.json、templates、scenarios、batch_jobs、validation_reports、artifacts |
| POST | /projects/import | multipart 字段 file 上传项目 ZIP。创建新项目、新模板与新任务 ID，重建下载地址并重新校验 PCAP |
| GET、POST | /templates | 查询时使用 project_id，compact=true 可省略 scenario。创建时提交 name、scenario，可选 project_id、category、description、difficulty、lesson |
| GET、PUT、DELETE | /templates/{id} | 查询时带 project_id。更新时提交完整模板编辑字段，版本号递增。内置模板可先复制 |
| POST | /templates/{id}/copy | 指定 project_id，在项目内生成用户模板 |
| GET | /templates/{id}/export | 以 project_id 选择项目，下载 JSON 模板 |
| POST | /templates/import | 以 project_id 选择项目，multipart 字段 file 上传 JSON 模板 |

就绪响应包含 `database`、`artifacts_writable`、`free_bytes`、`reserve_bytes`、`pending_deletions`、`queue` 和 `jobs`。默认磁盘预留 32 MiB，可用 `TXT2PCAP_RESERVE_MIB` 设置。`pending_deletions` 表示尚未清理完成的任务目录数。启动时会重试删除。升级旧数据库前自动创建并检查备份，数据库版本为 2。

清理示例为 `POST /projects/default/cleanup`，请求体 `{"days":30}`。返回 `count`、`bytes`、`task_ids` 和 `deleted:false`。确认时把返回的完整列表放入同一路径的 `confirmed_ids`，保留原 `days`。运行中、正在下载和未到期的任务不会进入预览。列表变化时返回 409 与 `CLEANUP_CHANGED`，需重新预览。确认会永久移除任务记录、日志与制品，0 天包含所有符合条件的终态任务。

未指定项目时，模板和生成使用 `default`。项目默认配置 `defaults` 为会话字段的子集。内置模板 ID 为 http-get、http-post、http-login、http-401、http-403、http-404、http-500、http-download、tcp-handshake、tcp-rst、udp、dns、icmp、arp、mqtt、modbus。每个模板包含 parameters、scenario、rule、expected_packets、expected_protocol、expected_result、lesson 和 version。预期包数对应模板原始配置，改变 MSS 或正文长度后可能重新分段。

## 预览、生成和校验

| 方法 | 路径 | 请求与结果 |
|---|---|---|
| POST | /preview | 接收与生成相同的 JSON，写入临时 PCAP 后重读，返回实际会话配置 scenario、packets、packet_count、report。预览结束自动清除临时文件 |
| POST | /generate | 接收 name、project_id、template_id、scenario、tshark。同步返回完整任务。要复现预览，请传回预览响应中的 scenario |
| POST | /validate | multipart 字段 file 上传经典 PCAP（Ethernet、NULL 或 LOOP）或 Ethernet PCAPNG。可选查询参数 project_id、tshark，返回含包时间线和报告的完整任务 |
| POST | /jobs | 与 /generate 请求相同。HTTP 202 返回任务，后台生成、回读并验证 |
| POST | /jobs/validate | 与 /validate 请求相同。收完文件后 HTTP 202 返回任务，后台验证 |
| GET | /jobs/{id} | 与 /tasks/{id} 相同。轮询时可带 compact=true，只取摘要时间线，按包读取详细字段 |
| POST | /jobs/{id}/cancel | 请求取消单次任务。已进入发布阶段或已结束返回 409，批量任务用对应的批次接口 |
| POST | /jobs/{id}/retry | 重新提交失败或取消的单次生成或验证任务。生成任务使用原快照，上传验证使用任务目录中的源文件摘要。成功、运行中、批量或源文件损坏时返回结构化 409 |
| GET | /tasks | 返回任务摘要数组。可选 project_id 过滤，省略大体积的包、日志、报告、快照和批量明细 |
| GET | /tasks/{id} | 返回任务、配置快照、日志、验证报告、包详情或批量明细 |
| GET | /tasks/{id}/packets | 单次任务按页获取完整数据包。offset 从 0 开始，limit 为 1 至 100，默认 100。返回 total、offset、packets |
| GET | /tasks/{id}/packets/{index} | 单个包的完整字段、HEX 与 ASCII。index 从 1 开始 |
| GET | /tasks/{id}/report | 单次任务返回不含包列表的验证报告，批次返回汇总报告 |
| GET | /tasks/{id}/logs | 任务日志 |
| GET | /tasks/{id}/files/{key} | 通过 downloads 中已登记的 URL 下载制品，单次任务可有 pcap、config、report、markdown，可转换的 PCAPNG 另有 classic，批量还可有 zip 和 manifest |

后台生成与验证共用两个工作线程，最多接收 6 个未结束任务。失败或取消的单次任务可以调用 `POST /jobs/{id}/retry`。生成重试使用保存的 SessionSpec、种子和时间，上传验证重试使用提交时保存的 `source.pcap` 或 `source.pcapng`，每次重试前检查文件大小和 SHA-256。HTTP 202 表示已受理。根据返回的 `id` 轮询 `GET /jobs/{id}?compact=true`，状态为 `queued`、`running` 或 `cancelling` 时继续等待，最终检查 `success`、`failed` 或 `cancelled`。取消在构造、验证和发布之间生效，已取消的生成任务不发布 PCAP。原有同步入口保持可用。下载时一律使用返回的 `downloads` 中的地址。

会话配置优先级从低到高依次为引擎默认值、模板、项目默认值、本次 `scenario`。省略种子和起始时间时，服务生成对应值并写入 `input_snapshot`。网络地址使用字面 IP，Host 只进入 HTTP 报文。可用字段与默认值可从 `GET /templates/http-get` 的 scenario 查看，类型和约束见 [SessionSpec、PacketSpec](../packet_engine.py)。

| 字段组 | 字段或取值 |
|---|---|
| 协议 | protocol 取 http、tcp、udp、icmp、dns、arp、mqtt、modbus |
| 网络 | client_ip、server_ip、client_mac、server_mac、client_port、server_port、ttl、vlan、vlan_priority |
| 时间与随机数 | seed、start_time 秒、capture_profile（fixed 或 lan）、interval 秒、rtt_ms、server_delay_ms |
| TCP | tcp_mode 取 full、handshake 或 rst。window、mss、tcp_timestamp、separate_fin_acks、client_isn、server_isn |
| HTTP | method、url、host、request_headers、response_headers、response_status、auto_content_length、request_body、response_body、exchanges、http_pipelining |
| 其他 | icmp_type、icmp_code、reply、dns_name、dns_answer、mqtt_client_id、modbus_unit、modbus_register、modbus_value |
| 专家编辑 | overrides 数组，每项指定从 1 开始的 index，可修改 time、src、dst、src_mac、dst_mac、ttl、sport、dport、flags、seq、ack、window、icmp_type、icmp_code、payload_hex |

多轮 HTTP/1.1 使用 `scenario.exchanges` 追加最多 31 轮，第一轮沿用上面的基础字段，要求开启自动长度。`http_pipelining=true` 时会先发送所有请求，再按顺序发送响应，用于验证 HTTP/1.1 流水线。默认值为 false。验证器会重组同一 TCP 连接中的请求和响应，检查响应数量、Content-Length、分块正文和顺序。流水线仍受单文件 5000 帧限制。各轮共用地址、端口和 TCP 连接，按请求顺序配对。例如把以下请求提交到 `POST /jobs`，在同一连接中依次访问两条路径。

~~~json
{
  "template_id": "http-get",
  "scenario": {
    "url": "/first",
    "exchanges": [{"method":"GET", "url":"/second", "response_status":404, "response_body":"未找到"}]
  }
}
~~~

验证报告区分 `format`、报文结构 `wire_status` 和协议语义 `semantic_status`。遇到分片缺失或未完成的上层解析时，查看 `partial` 和 `scope_warnings`。启用 TShark 后，`tshark.compared_fields`、`unchecked_fields` 和 `mismatch_count` 记录字段覆盖情况，`external_mismatches` 最多保存前 200 个差异。上传 PCAPNG 时 `downloads.pcap` 为原件。时间戳可转换且经典 PCAP 通过回读时，`downloads.classic` 提供微秒精度的转换文件。接口与注释元数据保留在原件。

响应中的 `status` 表示任务结果，report.status 表示校验结果。生成任务仅在回读有包、report.passed 为真且失败数为零时进入 success。警告单独保留。原始上传即使校验失败也能下载，生成任务校验失败时保留报告和配置。校验项有 status、packet、field、expected、actual、message 和 suggestion。相同规则的成功项只展示首条，统计按实际检查次数。tshark 默认为关闭，可显式传入 true。工具缺失时本地校验照常执行，增强项计入 skipped。

### 抓包时序与来源

直接调用时，未设置时序且未引用模板的场景沿用 fixed 和每包 0.1 秒。内置模板使用 lan。在更高优先级提交 interval 且未指定 capture_profile 时，强制使用 fixed，允许 interval 为 0。lan 使用客户端观察点，rtt_ms 为 0.01 至 60000 毫秒，默认 2。server_delay_ms 为 0 至 60000 毫秒，默认 5，仅用于应用应答。完整 TCP 会话可设置 separate_fin_acks 为 true，额外确认末次响应及首个 FIN。tcp_clock 默认为 capture，legacy_index 仅供旧任务还原。CSV、JSONL 和矩阵也可直接使用上述场景字段。

~~~json
{"template_id":"http-get","scenario":{"seed":42,"start_time":1700000000,"capture_profile":"lan","rtt_ms":2,"server_delay_ms":5,"separate_fin_acks":true}}
~~~

每个新报告都含 capture_summary。生成任务 source 为 synthetic，上传为 unknown。profile 为场景选项或 null。link_type 显示 Ethernet、NULL、LOOP 或 null。duration_ms 和 interval_us（min、median、max）按原始记录计算，缺失时间戳或时间倒退时为 null。ipv4_packets、ipv4_id_unique、tcp_mss、short_ethernet_frames、over_mtu_packets 和 notes 属于观察结果，不参与成功判定。时间线 timestamp_ns 为十进制字符串，可在 JavaScript 中保留纳秒精度。经典回环 PCAP 保留四字节链路头，layers.Loopback 给出 linktype、family、header_length 和 byte_order。仅接受地址族 2、24、28 和 30。PCAPNG 转换保留帧字节，时间舍入到微秒。

## 批量制作

| 方法 | 路径 | 请求与结果 |
|---|---|---|
| POST | /batches/preview | 提交批量配置，返回 total、valid、packet_count、seed、start_time、items。逐行显示 line、protocol、seed、packet_count 和 error |
| POST | /batches | 提交同样的配置，HTTP 202 返回排队任务。可把预览的 seed 与 start_time 填回请求以固定随机参数 |
| GET | /batches/{id} | 查询 status、completed、total、succeeded、failed_count、items、logs 和 downloads |
| GET | /batches/{id}/items/{index} | 从已完成批次的 ZIP 中读取成功记录，返回重验报告和包时间线。index 取清单中从 1 开始的记录编号 |
| GET | /batches/{id}/items/{index}/pcap | 直接下载相应的 PCAP 字节，失败与跳过项返回 404 |
| POST | /batches/{id}/pause、/resume、/cancel | 暂停分配新行、继续或请求取消。正在写入的行处理完后再打包 |
| POST | /batches/{id}/retry | 按快照创建新批次。INTERRUPTED 中断的批次会复验已保存的成功项，摘要与报文均匹配才复用，其他条目重新生成。普通重试重做整批 |

~~~json
{
  "project_id": "default",
  "name": "响应状态码组合",
  "format": "matrix",
  "source": "{\"method\":[\"GET\",\"POST\"],\"response_status\":[200,404]}",
  "template_id": "http-get",
  "seed": 42,
  "start_time": 1700000000,
  "filename": "case-{index}-{protocol}",
  "concurrency": 2,
  "fail_fast": false
}
~~~

format 取 csv、jsonl 或 matrix，source 传原文。CSV 表头和 JSONL 键使用会话字段，可按行指定 template_id、seed、start_time。矩阵为字段到非空数组的 JSON 对象。单行种子覆盖全局值，缺省按全局种子加零基记录序号计算，最大值为 2 的 53 次方减 1，到达上限后回绕。起始时间默认在提交时固定。CSV 多行记录按首个物理行定位。文件名可含文字、数字、短横线、下划线及 {index}、{protocol}、{seed}。自动补齐序号及扩展名。

每批最多 500 条、10000 包，输入最多 2097152 个字符，展开的配置快照上限 6 MiB。队列最多容纳 8 个任务，同时调度 2 批，共用 4 个工作线程。concurrency 取 1 至 4，fail_fast 为 true 时按单线程顺序处理并在首个错误处停止。终态有 success、partial、failed、cancelled。ZIP 中有 manifest.json、config.json、report.json、report.md、success/、reports/、failed/。各行实际文件名取清单中的 file，失败原因取 error。暂停或取消以记录为单位，取消后的 ZIP 包含已完成的结果及跳过的行号。

### 1.3.1 的兼容行为

- 同步与后台上传验证都会保留原件、文件名、大小和 SHA-256。任务详情可重试失败或取消的验证。旧版同步任务没有原件摘要时可查看和导出，重试返回 409 SOURCE_UNAVAILABLE，需要重新上传。原件摘要不一致返回 409 SOURCE_CORRUPT。
- 生成任务在排队时保存配置。已成功写入配置的任务即使提前失败或取消，也能下载配置。生成失败不会发布 PCAP。验证失败仍可下载用户上传的原件。
- 项目导入会核对上传原件、下载副本、任务快照和已声明的摘要。文件不一致时返回 422 INVALID_ARCHIVE，并回滚本次导入。校验用于发现不一致，不能证明归档来源。
- 只有磁盘可用空间不足且数据库、制品目录及队列正常时，GET /ready 返回 503 和 LOW_DISK_SPACE。已保存的任务可查看、下载和导出。新任务返回 507。清理历史需单独预览和确认，再执行就绪检查。
- 上传回读支持协商 ECN、末次握手 ACK 携带首段数据、合法的 SYN 和 FIN 重传，重传以警告显示。压缩正文按传输字节核对长度，未解码的字符集检查标记为部分检查。ICMPv6 Echo 会沿可解析的扩展首部链进行检查。

## 错误和限制

- 业务输入错误返回 JSON 对象，包含 code、message、details。HTTP 422 表示字段或归档无效，404 表示对象或文件缺失，409 表示任务状态冲突，413 表示超出大小限制，429 表示队列繁忙，503 表示服务暂时不可用或数据库忙，507 表示磁盘可用空间不足。
- 已完成的验证请求即使发现损坏文件，也会正常返回 HTTP 200 与 status=failed 的任务，便于查看失败包和字段。检查任务状态后再选择下载项。
- 单个 PCAP 或 PCAPNG 最多 16 MiB、5000 包。单个正文上限 262144 UTF-8 字节，UDP 数据报另受协议大小限制。普通 JSON 入口上限 4 MiB，模板导入上限 3 MiB。
- 项目 ZIP 最大 64 MiB，展开后最大 128 MiB，最多 4096 个条目。导入使用新目录并按内部标识重建路径。归档中的批量清单保留原任务标识和配置快照，导入后应通过新任务的 downloads 下载。
- 服务面向本机单用户，使用同源页面或本机开发代理。前端构建完成后从根路径进入，页面路由刷新由后端回退到 index.html。
