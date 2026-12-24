# Txt2Pcap Studio 本地 API

从仓库根目录启动服务。

~~~powershell
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
~~~

访问 [本地页面](http://127.0.0.1:8000/) 或 [交互式 API 文档](http://127.0.0.1:8000/docs)。机器可读说明位于 `/openapi.json`。生产页面使用 `frontend/dist`，开发时 Vite 代理 `/api`。下表路径均相对 `http://127.0.0.1:8000/api`，响应中的下载 URL 已包含 `/api` 前缀。

默认数据目录为 `backend/data`，可在启动前设置环境变量 `TXT2PCAP_DATA`。一个数据目录使用一个 Uvicorn 工作进程。SQLite 保存任务与项目，文件位于 `artifacts/<task_id>/`。服务重启时，仍在运行的任务会转为 `failed` 并记录 `INTERRUPTED`，批量任务可从冻结的配置重试。由于配置、HTTP 头、原始包和导出归档会保留输入明文，建议使用演示数据。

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
| GET、POST | /projects | 列出项目或新建项目，名称必填，可带 description、tags、defaults |
| GET、PUT、DELETE | /projects/{id} | 查询、更新或删除项目，更新需给出 name。默认项目 default 可编辑，保留为初始入口。活动项目需先完成或取消任务再删除 |
| POST | /projects/{id}/copy | 复制项目配置、标签和用户模板。副本从空任务历史开始 |
| GET | /projects/{id}/export | 下载 ZIP。包含 project.json、templates、scenarios、batch_jobs、validation_reports、artifacts |
| POST | /projects/import | multipart 字段 file 上传项目 ZIP。创建新项目、新模板与新任务 ID，重建下载地址并重新校验 PCAP |
| GET、POST | /templates | 查询时使用 project_id。创建时提交 name、scenario，可选 project_id、category、description、difficulty、lesson |
| GET、PUT、DELETE | /templates/{id} | 查询时带 project_id。更新时提交完整模板编辑字段，版本号递增。内置模板可先复制 |
| POST | /templates/{id}/copy | 指定 project_id，在项目内生成用户模板 |
| GET | /templates/{id}/export | 以 project_id 选择项目，下载 JSON 模板 |
| POST | /templates/import | 以 project_id 选择项目，multipart 字段 file 上传 JSON 模板 |

未指定项目时，模板和生成使用 `default`。项目默认配置 `defaults` 为会话字段的子集。内置模板 ID 为 http-get、http-post、http-login、http-401、http-403、http-404、http-500、http-download、tcp-handshake、tcp-rst、udp、dns、icmp、arp、mqtt、modbus。每个模板包含 parameters、scenario、rule、expected_packets、expected_protocol、expected_result、lesson 和 version。预期包数对应模板原始配置，改变 MSS 或正文长度后可能重新分段。

## 预览、生成和校验

| 方法 | 路径 | 请求与结果 |
|---|---|---|
| POST | /preview | 接收与生成相同的 JSON，写入临时 PCAP 后重读，返回实际会话配置 scenario、packets、packet_count、report。预览结束自动清除临时文件 |
| POST | /generate | 接收 name、project_id、template_id、scenario、tshark。同步返回完整任务。要复现预览，请传回预览响应中的 scenario |
| POST | /validate | multipart 字段 file 上传经典 Ethernet PCAP。可选查询参数 project_id、tshark，返回含包时间线和报告的完整任务 |
| GET | /tasks | 返回任务摘要数组。可选 project_id 过滤，省略大体积的包、日志、报告、快照和批量明细 |
| GET | /tasks/{id} | 返回任务、配置快照、日志、验证报告、包详情或批量明细 |
| GET | /tasks/{id}/files/{key} | 通过 downloads 中已登记的 URL 下载制品，单次任务可有 pcap、config、report、markdown，批量还可有 zip 和 manifest |

会话配置优先级从低到高依次为引擎默认值、模板、项目默认值、本次 `scenario`。省略种子和起始时间时，服务生成对应值并写入 `input_snapshot`。网络地址使用字面 IP，Host 只进入 HTTP 报文。可用字段与默认值可从 `GET /templates/http-get` 的 scenario 查看，类型和约束见 [SessionSpec、PacketSpec](../packet_engine.py)。

| 字段组 | 字段或取值 |
|---|---|
| 协议 | protocol 取 http、tcp、udp、icmp、dns、arp、mqtt、modbus |
| 网络 | client_ip、server_ip、client_mac、server_mac、client_port、server_port、ttl、vlan、vlan_priority |
| 时间与随机数 | seed、start_time 秒、interval 秒 |
| TCP | tcp_mode 取 full、handshake 或 rst。window、mss、tcp_timestamp、client_isn、server_isn |
| HTTP | method、url、host、request_headers、response_headers、response_status、auto_content_length、request_body、response_body |
| 其他 | icmp_type、icmp_code、reply、dns_name、dns_answer、mqtt_client_id、modbus_unit、modbus_register、modbus_value |
| 专家编辑 | overrides 数组，每项指定从 1 开始的 index，可修改 time、src、dst、src_mac、dst_mac、ttl、sport、dport、flags、seq、ack、window、icmp_type、icmp_code、payload_hex |

响应中的 `status` 表示任务结果，report.status 表示校验结果。生成任务仅在回读有包、report.passed 为真且失败数为零时进入 success。警告单独保留。原始上传即使校验失败也能下载，生成任务校验失败时保留报告和配置。校验项有 status、packet、field、expected、actual、message 和 suggestion。相同规则的成功项只展示首条，统计按实际检查次数。tshark 默认为关闭，可显式传入 true；工具缺失时本地校验照常执行，增强项计入 skipped。

## 批量制作

| 方法 | 路径 | 请求与结果 |
|---|---|---|
| POST | /batches/preview | 提交批量配置，返回 total、valid、packet_count、seed、start_time、items。逐行显示 line、protocol、seed、packet_count 和 error |
| POST | /batches | 提交同样的配置，HTTP 202 返回排队任务。可把预览的 seed 与 start_time 填回请求以固定随机参数 |
| GET | /batches/{id} | 查询 status、completed、total、succeeded、failed_count、items、logs 和 downloads |
| GET | /batches/{id}/items/{index} | 从已完成批次的 ZIP 中读取成功记录，返回重验报告和包时间线。index 取清单中从 1 开始的记录编号 |
| GET | /batches/{id}/items/{index}/pcap | 直接下载相应的 PCAP 字节，失败与跳过项返回 404 |
| POST | /batches/{id}/pause、/resume、/cancel | 暂停分配新行、继续或请求取消。正在写入的行处理完后再打包 |
| POST | /batches/{id}/retry | 使用已保存的场景、种子和时间重做整批，返回新任务和新下载地址 |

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

## 错误和限制

- 业务输入错误返回 JSON 对象，包含 code、message、details。HTTP 422 表示字段或归档无效，404 表示对象或文件缺失，409 表示任务状态冲突，413 表示超出大小限制，429 表示队列繁忙。
- 已完成的验证请求即使发现损坏文件，也会正常返回 HTTP 200 与 status=failed 的任务，便于查看失败包和字段。检查任务状态后再选择下载项。
- 单个 PCAP 最多 16 MiB、5000 包。单个正文上限 262144 UTF-8 字节，UDP 数据报另受协议大小限制。普通 JSON 入口上限 4 MiB，模板导入上限 3 MiB。
- 项目 ZIP 最大 64 MiB，展开后最大 128 MiB，最多 4096 个条目。导入使用新目录并按内部标识重建路径。归档中的批量清单保留原任务标识和配置快照，导入后应通过新任务的 downloads 下载。
- 服务面向本机单用户，使用同源页面或本机开发代理。前端构建完成后从根路径进入，页面路由刷新由后端回退到 index.html。
