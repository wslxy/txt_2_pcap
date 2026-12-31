"""Aggregate allowlisted facts only. Never interpolate archive, task or packet text."""
from __future__ import annotations

from collections import Counter
from typing import Literal

from fastapi import APIRouter
from fastapi.responses import JSONResponse, Response

from capture_privacy import CATEGORIES
from ..store import Store
from .reports import timeline

_KINDS = {"generate": "生成", "validate": "验证", "batch": "批量"}
_STATES = {"success": "已完成", "failed": "失败", "partial": "部分完成", "cancelled": "已取消",
           "queued": "排队", "running": "运行中", "paused": "暂停", "cancelling": "取消中"}
_COVERAGE = {"passed": "通过", "failed": "失败", "partial": "部分检查", "unknown": "未记录"}
_PROTOCOLS = {"tcp", "udp", "icmp", "http", "dns", "mqtt", "modbus", "arp", "websocket", "batch", "pcap"}
# Never echo a field from an imported report just because it has a plausible prefix.
_RULES = frozenset({
    "tcp.ack", "tcp.seq", "tcp.checksum", "tcp.handshake", "tcp.fin", "tcp.retransmission", "tcp.close",
    "tcp.in_flight", "tcp.reassembly", "ip.checksum", "ip.fragment", "ip.protocol", "ip.total_length",
    "http.utf8", "http.content_length", "http.host", "http.status", "http.chunked", "http.headers",
    "udp.checksum", "udp.length", "pcap.linktype", "pcap.size", "record.duplicate", "record.timestamp_order",
    "pcapng.timestamp", "pcapng.block", "websocket.accept", "websocket.extensions", "icmp.echo.data", "tshark",
})
_FORMAT = Literal["json", "md"]


def _choice(value, allowed):
    return value if isinstance(value, str) and value in allowed else "unknown"


def _count(value, maximum=10_000_000) -> int:
    return value if type(value) is int and 0 <= value <= maximum else 0


def summary(tasks: list[dict], report: dict | None = None) -> dict:
    result = {"schema": "studio-share-v1", "tasks": len(tasks),
              "packets": sum(_count(t.get("packet_count")) for t in tasks)}
    for key, choices in (("kind", _KINDS), ("protocol", _PROTOCOLS), ("status", _STATES),
                         ("wire_status", _COVERAGE), ("semantic_status", _COVERAGE)):
        result[key] = dict(Counter(_choice(t.get(key), choices) for t in tasks))
    result["sensitive_categories"] = sorted({category for t in tasks for category in t.get("sensitive_categories", [])
                                              if isinstance(category, str) and category in CATEGORIES})
    if report is not None:
        counts = report.get("counts")
        if isinstance(counts, dict):
            result["checks"] = {key: _count(counts.get(key)) for key in ("passed", "failed", "warning", "skipped")}
        issues = []
        for item in report.get("checks", []):
            if not isinstance(item, dict) or item.get("status") not in ("failed", "warning", "skipped"):
                continue
            issues.append({"rule": _choice(item.get("field"), _RULES), "status": item["status"],
                           "packet": _count(item.get("packet"), 5000) or None})
            if len(issues) == 100:
                break
        result["findings"] = issues
    return result


def _markdown(data: dict) -> str:
    def series(key, labels):
        return "、".join(f"{labels.get(k, k)} {n}" for k, n in data[key].items()) or "无"
    checks = {"passed": "通过", "failed": "失败", "warning": "警告", "skipped": "未检查"}
    lines = ["# PCAP 验证分享摘要", "", f"共 {data['tasks']} 项任务，{data['packets']} 个包。", "",
             "| 统计 | 结果 |", "|---|---|"]
    for title, key, labels in (("类型", "kind", _KINDS), ("协议", "protocol", {}), ("任务状态", "status", _STATES),
                               ("报文结构", "wire_status", _COVERAGE), ("协议语义", "semantic_status", _COVERAGE),
                               ("校验项", "checks", checks)):
        if key in data:
            lines.append(f"| {title} | {series(key, labels)} |")
    if data["sensitive_categories"]:
        lines.extend(["", "原始数据可能涉及" + "、".join(data["sensitive_categories"]) + "。"])
    if data.get("findings"):
        lines.extend(["", "## 检查记录（最多 100 项）", "", "| 包号 | 规则 | 状态 |", "|---|---|---|"])
        for item in data["findings"]:
            lines.append(f"| {item['packet'] or '—'} | {item['rule']} | {checks[item['status']]} |")
    lines.extend(["", "仅含统计及受控分类，不含抓包、原文、任务标识、地址、配置或日志。", ""])
    return "\n".join(lines)


def _response(data: dict, fmt: _FORMAT) -> Response:
    headers = {"Content-Disposition": f'attachment; filename="studio-summary.{fmt}"'}
    if fmt == "md":
        return Response(_markdown(data), media_type="text/markdown", headers=headers)
    return JSONResponse(data, headers=headers)


def register_sharing(api: APIRouter, store: Store) -> None:
    @api.get("/projects/{project_id}/share")
    def share_project(project_id: str, format: _FORMAT = "md"):
        return _response(summary(store.list_tasks(project_id)), format)

    @api.get("/tasks/{task_id}/share")
    def share_task(task_id: str, format: _FORMAT = "md"):
        with store.hold_files(task_id):
            task = store.get_task(task_id, include_report=False)
            report = None
            if task["kind"] != "batch" and "report" in task["files"]:
                report = timeline(store, task)["report"]
                for key in ("wire_status", "semantic_status"):
                    task[key] = report.get(key)
            return _response(summary([task], report), format)
