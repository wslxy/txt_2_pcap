"""Versioned offline templates. All bodies and addresses are documentation examples."""

from __future__ import annotations

import tempfile
from copy import deepcopy
from functools import lru_cache
from pathlib import Path

from packet_engine import SessionSpec, build_packets, write_pcap
from pcap_validation import validate_pcap

from .schemas import Template
from .store import APIError, new_id


def _parameters(protocol: str) -> list[str]:
    fields = ["client_ip", "server_ip", "client_mac", "server_mac", "vlan", "capture_profile", "rtt_ms"]
    if protocol not in {"icmp", "arp"}:
        fields.extend(["client_port", "server_port", "server_delay_ms"])
    if protocol in {"tcp", "http", "modbus", "mqtt"}:
        fields.append("separate_fin_acks")
    fields.extend({
        "http": ["method", "url", "host", "request_headers", "request_body", "response_status", "response_body", "exchanges"],
        "tcp": ["tcp_mode", "window", "mss"],
        "dns": ["dns_name", "dns_answer"],
        "udp": ["request_body", "response_body", "reply"],
        "icmp": ["icmp_type", "icmp_code", "reply"],
        "mqtt": ["mqtt_client_id"],
        "modbus": ["modbus_unit", "modbus_register", "modbus_value"],
    }.get(protocol, []))
    return fields


def make_template(request: Template, *, workspace: Path | None = None, template_id=None, version="1.0") -> dict:
    spec = request.scenario
    packets = build_packets(spec)
    if workspace and (spec.overrides or not spec.auto_content_length):
        with tempfile.TemporaryDirectory(dir=workspace) as temp:
            path = Path(temp) / "template.pcap"
            write_pcap(path, packets)
            report = validate_pcap(path, expected=spec)
        if not report["passed"]:
            failures = [item for item in report["checks"] if item["status"] == "failed"]
            raise APIError(422, "INVALID_TEMPLATE", "请先修正模板中的协议结构错误", failures[:20])
    protocol = spec.protocol
    rules = {
        "http": "TCP 握手、HTTP 请求与响应、确认和关闭",
        "tcp": {"handshake": "三次握手", "rst": "建立连接后复位", "full": "双向收发后关闭"}[spec.tcp_mode],
        "udp": "UDP 数据报",
        "icmp": "ICMP 消息",
        "arp": "ARP 地址解析",
        "dns": "UDP 承载 DNS 问答",
        "mqtt": "TCP 承载 MQTT CONNECT 与 CONNACK",
        "modbus": "TCP 承载 Modbus 读保持寄存器请求与响应",
    }
    return {
        **request.model_dump(mode="json"),
        "id": template_id or new_id(), "builtin": workspace is None,
        "project_id": None if workspace is None else request.project_id,
        "version": version, "parameters": _parameters(protocol), "rule": rules[protocol],
        "expected_protocol": protocol.upper(), "expected_packets": len(packets),
        "expected_result": "passed",
    }


def custom_template(source: dict, project_id: str) -> Template:
    fields = {k: v for k, v in source.items() if k in Template.model_fields}
    fields["project_id"] = project_id
    return Template.model_validate(fields)


@lru_cache(maxsize=1)
def _catalog() -> list[dict]:
    templates = []

    def add(identifier: str, name: str, description: str, lesson: str,
            protocol: str = "http", category: str = "HTTP", difficulty: str = "入门", **fields) -> None:
        scenario = SessionSpec(protocol=protocol, capture_profile="lan", **fields)
        data = Template(name=name, category=category, description=description, difficulty=difficulty,
                        lesson=lesson, scenario=scenario)
        templates.append(make_template(data, template_id=identifier, version="1.1"))

    add("http-get", "HTTP GET 成功访问", "获取首页并返回 200 OK。",
        "请求行指定路径，Host 指定站点。比较响应体字节数和 Content-Length。",
        method="GET", url="/", host="example.test", response_body="Hello, world!")
    add("http-post", "HTTP POST JSON", "提交一条含中文的 JSON 消息。",
        "UTF-8 中文通常占三个字节，TCP 序号按发送的字节数推进。", method="POST",
        url="/api/messages", host="example.test", request_headers="Content-Type: application/json",
        request_body='{"message":"你好"}', response_headers="Content-Type: application/json",
        response_body='{"saved":true}')
    add("http-login", "HTTP 登录", "表单提交与会话 Cookie 示例。",
        "对照表单编码和 Set-Cookie 响应头，观察会话建立时的字段。", method="POST",
        url="/login", host="example.test", request_headers="Content-Type: application/x-www-form-urlencoded",
        request_body="username=demo&password=sample", response_headers="Set-Cookie: session=example; HttpOnly",
        response_body="Welcome")
    for code, title, message, lesson in (
        (401, "未授权", "Unauthorized", "响应中的 WWW-Authenticate 指明服务端接受的身份验证方案。"),
        (403, "禁止访问", "Forbidden", "服务端理解了请求，但拒绝授予访问权限。"),
        (404, "页面不存在", "Not Found", "对照 URI 与响应状态，确认资源定位错误发生在应用层。"),
        (500, "服务端错误", "Internal Server Error", "即使 TCP 会话正常，应用处理也可能失败。"),
    ):
        add(f"http-{code}", f"HTTP {code} {title}", f"模拟 {message} 响应。", lesson,
            method="GET", url="/resource", host="example.test", response_status=code,
            response_headers='WWW-Authenticate: Basic realm="demo"' if code == 401 else "",
            response_body=message)
    add("http-download", "HTTP 文件下载", "下载 UTF-8 文本文件。",
        "Content-Disposition 指定建议文件名，响应体仍然在同一 TCP 字节流中。",
        method="GET", url="/guide.txt", host="example.test",
        response_headers='Content-Type: text/plain; charset=utf-8\r\nContent-Disposition: attachment; filename="guide.txt"',
        response_body="网络实验记录\n")
    add("tcp-handshake", "TCP 三次握手", "观察 SYN、SYN-ACK 与 ACK。",
        "SYN 占用一个序号，纯 ACK 不推进序号。", "tcp", "传输层", tcp_mode="handshake")
    add("tcp-rst", "TCP 连接重置", "观察复位标志及连接中止。",
        "RST 立即结束连接。对照正常关闭中的 FIN 与 ACK。", "tcp", "传输层", "进阶", tcp_mode="rst")
    add("udp", "UDP 请求响应", "两个方向各发送一条数据报。",
        "响应交换地址和端口，UDP 长度包含八字节首部。", "udp", "传输层",
        server_port=9000, request_body="ping", response_body="pong", reply=True)
    add("dns", "DNS 查询", "查询 example.test 的 A 记录。",
        "比较请求、响应中的事务 ID 和应答记录。", "dns", "应用层", server_port=53,
        dns_name="example.test", dns_answer="203.0.113.10", reply=True)
    add("icmp", "ICMP Ping", "观察回显请求与应答。",
        "对照两包的类型、标识符和序号。", "icmp", "网络层", icmp_code=0, reply=True)
    add("arp", "ARP 请求响应", "通过 IPv4 地址查询链路层地址。",
        "请求使用广播，响应携带被查询主机的 MAC 地址。", "arp", "链路层", reply=True)
    add("mqtt", "MQTT 连接", "查看客户端连接和服务端确认。",
        "TCP 建立后再交换 CONNECT 与 CONNACK，应用层会话从这里开始。",
        "mqtt", "物联网", "进阶", server_port=1883)
    add("modbus", "Modbus TCP 读寄存器", "读取保持寄存器的请求与应答。",
        "功能码 03 表示读取保持寄存器，MBAP 事务标识关联应答。",
        "modbus", "工业协议", "进阶", server_port=502)
    return templates


def builtins() -> list[dict]:
    return deepcopy(_catalog())
