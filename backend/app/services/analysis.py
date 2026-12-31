"""Read-only connection views for saved captures. No payloads are cached on disk."""
from __future__ import annotations

import hashlib
import re
import struct
import threading
from bisect import bisect_right
from dataclasses import dataclass, field
from itertools import zip_longest
from typing import Literal

from fastapi import APIRouter, Query
from pydantic import Field
from scapy.error import Scapy_Exception

from ipv4_reassembly import FragmentSource, Fragments
from packet_engine import MASK32, MAX_PACKETS
from pcap_validation import (
    _Checks, _decode_frame, _flow_key, _message_end, _opening_syn, _reassemble,
    _records, _sequence_delta, _summary, _verify_frame,
)
from ..schemas import Name, RequestModel
from ..store import APIError, Store
from .capture_io import verified_capture

PAGE_SIZE = 64 * 1024
DIRECTIONS = ("c2s", "s2c")
SEARCH_BYTES = 256
SEARCH_LIMIT = 100


class StreamSearch(RequestModel):
    project_id: Name = "default"
    task_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    flow: int = Field(ge=1, le=MAX_PACKETS, strict=True)
    direction: Literal["both", "c2s", "s2c"] = "both"
    mode: Literal["utf8", "hex"] = "utf8"
    query: str = Field(min_length=1, max_length=1024, repr=False)

    def needle(self) -> bytes:
        try:
            data = bytes.fromhex(self.query) if self.mode == "hex" else self.query.encode("utf-8")
        except ValueError as exc:
            raise APIError(422, "INVALID_SEARCH", "请提供有效的 UTF-8 文本或成对的十六进制字节") from exc
        if not 1 <= len(data) <= SEARCH_BYTES:
            raise APIError(422, "INVALID_SEARCH", f"请查找 1 至 {SEARCH_BYTES} 字节的内容")
        return data


@dataclass
class _Stream:
    data: bytes
    # Exclusive byte ends and the original frame responsible for each new range.
    ends: list[int]
    packets: list[int]
    # UDP datagrams, unlike original IP fragments, are search/comparison boundaries.
    datagram_ends: list[int] = field(default_factory=list)

    def packet(self, offset: int) -> int | None:
        index = bisect_right(self.ends, offset)
        return self.packets[index] if index < len(self.ends) else None

    def sources(self, start: int, last: int) -> list[int]:
        return self.packets[bisect_right(self.ends, start):bisect_right(self.ends, last) + 1]

    def _continuation(self, offset: int) -> int:
        # Complete a valid UTF-8 character on its starting page, without moving
        # the byte boundaries used by HEX, checksums or packet positions.
        if not 0 < offset < len(self.data) or self.data[offset] & 0xC0 != 0x80:
            return 0
        pos = offset - 1
        while pos > 0 and offset - pos < 3 and self.data[pos] & 0xC0 == 0x80:
            pos -= 1
        for extra in (1, 2, 3):
            try:
                if len(self.data[pos:offset + extra].decode()) == 1:
                    return extra
            except UnicodeDecodeError:
                continue
        return 0

    def page(self, number: int) -> dict:
        start = (number - 1) * PAGE_SIZE
        data = self.data[start:start + PAGE_SIZE]
        end = start + len(data)
        return {"length": len(self.data), "offset": start, "hex": data.hex(),
                "utf8_skip": self._continuation(start), "utf8_tail": self.data[end:end + self._continuation(end)].hex(),
                "packet": self.packet(start), "sha256": hashlib.sha256(self.data).hexdigest()}


@dataclass
class _Flow:
    id: int
    transport: str
    first: dict
    frames: list[dict] = field(default_factory=list)
    chunks: tuple[list, list] = field(default_factory=lambda: ([], []))
    starts: list[int | None] = field(default_factory=lambda: [None, None])
    fin: set = field(default_factory=set)
    reset: bool = False
    application: str | None = None

    def add(self, row: dict, payload: bytes, parts: tuple[FragmentSource, ...]) -> None:
        reverse = (row["src"], row["sport"]) != (self.first["src"], self.first["sport"])
        flags = row["flags"]
        if row["protocol"] in {"HTTP", "DNS"}:
            self.application = row["protocol"]
        if "S" in flags:
            self.starts[reverse] = (row["seq"] + 1) & MASK32
        if "F" in flags:
            self.fin.add(reverse)
        self.reset |= "R" in flags
        frame = {"index": row["index"], "direction": DIRECTIONS[reverse], "flags": flags,
                 "length": len(payload), "seq": row["seq"], "ack": row["ack"], "ns": row["timestamp_ns"]}
        if parts:
            # The reassembly completion frame need not contain any specific payload byte.
            # Keep frames in capture order and map byte ownership separately in IP order.
            header = row["layers"]["Fragment"]["reassembled_bytes"] - len(payload)
            ranges = []
            for part in parts:
                start, end = max(0, part.start - header), max(0, part.end - header)
                item = {**frame, "index": part.index, "ns": part.timestamp_ns, "length": end - start,
                        "fragment_offset": part.start, "fragment_payload_start": start,
                        "fragment_payload_end": end, "duplicate": part.duplicate}
                if part.start or part.end < header:
                    item.update(flags="", seq=None, ack=None)
                self.frames.append(item)
                if end > start and not part.duplicate:
                    ranges.append((end, part.index))
            ranges.sort()
        else:
            ranges = [(len(payload), row["index"])]
            self.frames.append(frame)
        if payload or self.transport == "UDP":
            seq = (row["seq"] + int("S" in flags)) & MASK32 if self.transport == "TCP" else None
            self.chunks[reverse].append(({"index": row["index"], "seq": seq, "ranges": ranges}, payload))

    def overview(self) -> dict:
        first, last = self.frames[0], self.frames[-1]
        duration = None
        if all(item["ns"] is not None for item in self.frames) and last["ns"] >= first["ns"]:
            duration = (last["ns"] - first["ns"]) / 1_000_000
        row = self.first
        layers = row["layers"]
        return {"id": self.id, "transport": self.transport, "application": self.application,
                "src": row["src"], "dst": row["dst"],
                "sport": row["sport"], "dport": row["dport"], "packet_count": len(self.frames),
                "first": first["index"], "last": last["index"], "duration_ms": duration,
                "vlan": layers.get("VLAN", {}).get("id"), "interface": layers.get("PCAPNG", {}).get("interface"),
                "section": layers.get("PCAPNG", {}).get("section"),
                "ttl": layers.get("IPv4", {}).get("ttl", layers.get("IPv6", {}).get("hop_limit")),
                "mss": layers.get("TCP", {}).get("mss"), "window": layers.get("TCP", {}).get("window"),
                "ending_flags": [p["flags"] for p in self.frames[-5:]] if self.transport == "TCP" else [],
                "close": "RST" if self.reset else f"FIN × {len(self.fin)}" if self.transport == "TCP" else None}

    def assemble(self, reverse: int, warnings: list[str]) -> _Stream:
        chunks = self.chunks[reverse]
        if not chunks:
            return _Stream(b"", [], [])
        ends, packets, datagrams = [], [], []

        def append_ranges(row: dict, offset: int) -> None:
            for boundary, packet in row["ranges"]:
                end = offset + boundary
                if not ends or end > ends[-1]:
                    ends.append(end)
                    packets.append(packet)

        if self.transport == "TCP":
            checks = _Checks()
            content = _reassemble(chunks, self.starts[reverse], checks)
            if checks.counts["failed"]:
                first = next(c for c in checks.rows if c["status"] == "failed")
                warnings.append(f"#{first['packet']} 存在缺口或冲突重传，该方向无法可靠重组。")
                return _Stream(b"", [], [])
            anchor = chunks[0][0]["seq"]
            ordered = sorted(chunks, key=lambda part: _sequence_delta(part[0]["seq"], anchor))
            origin = ordered[0][0]["seq"]
            for row, _ in ordered:
                append_ranges(row, _sequence_delta(row["seq"], origin))
        else:
            content = b"".join(data for _, data in chunks)
            for row, chunk in chunks:
                offset = datagrams[-1] if datagrams else 0
                append_ranges(row, offset)
                datagrams.append(offset + len(chunk))
        return _Stream(content, ends, packets, datagrams)


def _read(store: Store, task_id: str, project_id: str, expected: str | None = None) -> tuple[dict, list[_Flow]]:
    task = store.get_task(task_id, include_report=False)
    if task["project_id"] != project_id:
        raise APIError(404, "NOT_FOUND", "该项目中没有此任务")
    if task["kind"] not in {"generate", "validate"} or "pcap" not in task["files"]:
        raise APIError(409, "NO_CAPTURE", "请选择有可下载抓包的单次生成或验证任务")
    path = store.download_path(task, "pcap")
    data, digest = verified_capture(task, path)
    if expected is not None and digest != expected:
        raise APIError(409, "CAPTURE_CHANGED", "抓包与当前页面的摘要不一致，请刷新后重新选择")
    checks, fragments = _Checks(), Fragments(track_sources=True)
    flows, active = [], {}
    decoded = []
    unmapped_fragments = 0
    count = 0
    try:
        for count, stamp, raw, metadata in _records(data, checks):
            loopback = metadata if checks.linktype in (0, 108) else None
            row = _summary(count, stamp, stamp, raw, _decode_frame(raw, loopback), loopback, include_dump=False)
            if metadata and not loopback:
                row["layers"]["PCAPNG"] = metadata
            row["timestamp_ns"] = checks.timestamps_ns.get(count)
            payload = _verify_frame(raw, row, checks, fragments)
            ip = row["layers"].get("IPv4", {})
            fragmented = "Fragment" in row["layers"] or ip.get("fragment_offset") or "MF" in ip.get("flags", "")
            if fragmented or any(e["type"] == "Fragment" and (e.get("offset") or e.get("more"))
                                 for e in row["layers"].get("IPv6", {}).get("extensions", [])):
                unmapped_fragments += 1
            key = _flow_key(row)
            if payload is None or key[0] not in {"TCP", "UDP", "ICMP", "ARP"}:
                continue
            parts = fragments.completed if fragmented else ()
            if fragmented and not parts:
                # A conflicting overlap can complete a datagram from the remaining
                # segments. Never present those bytes as an unambiguous original.
                continue
            unmapped_fragments -= len(parts)
            decoded.append((parts[0].index if parts else count, key, row, payload, parts))

        # An interleaved datagram can finish after the next message in the flow.
        for _, key, row, payload, parts in sorted(decoded, key=lambda item: item[0]):
            if key[0] == "ICMP":
                key += (row["layers"]["ICMP"].get("id"),)
            flow = active.get(key)
            # Distinguish port reuse from retransmitted opening SYNs.
            if flow and _opening_syn(row["flags"], False):
                if (flow.reset or flow.fin or flow.chunks[0] or flow.chunks[1]
                        or any(row[k] != flow.first[k] for k in ("src", "sport", "seq"))):
                    flow = None
            if not flow:
                flow = _Flow(len(flows) + 1, key[0], row)
                flows.append(flow)
                active[key] = flow
            flow.add(row, payload, parts)
    except (ValueError, TypeError, AttributeError, IndexError, KeyError, struct.error,
            RecursionError, Scapy_Exception, OverflowError, OSError) as exc:
        raise APIError(422, "INVALID_CAPTURE", "无法读取完整数据包，请查看原任务的校验结果") from exc
    fragments.finish(checks)
    if not flows:
        if unmapped_fragments:
            raise APIError(422, "UNMAPPED_FRAGMENTS", "分片缺失、冲突或暂不支持，无法定位原始包，请查看任务时间线")
        raise APIError(422, "NO_SESSIONS", "该文件没有可识别的会话，请查看原任务的校验结果")
    for flow in flows:
        flow.frames.sort(key=lambda frame: frame["index"])
    warnings = []
    missing = count - sum(len(flow.frames) for flow in flows) - unmapped_fragments
    if unmapped_fragments:
        warnings.append(f"{unmapped_fragments} 个分片无法可靠定位，已排除并停用会话预选，请在任务时间线核对。")
    if missing:
        warnings.append(f"{missing} 个无法解析的帧未列入会话。")
    if task["status"] != "success" or checks.counts["failed"] or checks.unchecked.intersection({"ip.fragment", "ip.protocol"}):
        warnings.append("抓包缺失、含未解析的协议或校验未通过，仅展示已捕获内容。")
    return {"task_id": task_id, "sha256": digest, "format": checks.format, "packet_count": count,
            "flows": [item.overview() for item in flows], "warnings": warnings,
            "subset_ready": not unmapped_fragments,
            "link_type": {0: "NULL", 108: "LOOP", 1: "Ethernet"}[checks.linktype]}, flows


def _messages(streams: list[_Stream], warnings: list[str]) -> list[dict]:
    request, response = streams
    if not (b" HTTP/1." in request.data[:8192] or response.data.startswith(b"HTTP/1.")):
        return []
    messages, methods = [], []
    for reverse, stream in enumerate(streams):
        pos, index, round_id = 0, 0, 1
        data = stream.data
        while pos < len(data):
            if index >= 512:
                warnings.append("单向 HTTP 消息超过 512 条，未继续解析。")
                break
            index += 1
            head = reverse and round_id <= len(methods) and methods[round_id - 1] == b"HEAD"
            end = _message_end(data, pos, bool(reverse), bool(head))
            sep = data.find(b"\r\n\r\n", pos, end)
            if sep < 0 or sep - pos > 65535:
                warnings.append("部分 HTTP 消息首部不完整。")
                break
            line = data[pos:data.find(b"\r\n", pos, end)]
            code = 0
            if reverse:
                status = re.match(rb"HTTP/1\.[01] ([1-5]\d{2})\b", line)
                if not status:
                    warnings.append("未能定位 HTTP 响应状态行。")
                    break
                code = int(status[1])
            else:
                methods.append(line.partition(b" ")[0])
            messages.append({"direction": DIRECTIONS[reverse], "round": round_id, "start": pos, "end": end,
                             "interim": 100 <= code < 200 and code != 101,
                             "packet": stream.packet(pos), "line": line[:256].decode("utf8", "replace"),
                             "body_offset": sep + 4, "body_bytes": end - sep - 4})
            pos = end
            if code == 101:
                break
            if not reverse or code >= 200:
                round_id += 1
    if len(methods) != sum(m["direction"] == "s2c" and not m["interim"] for m in messages):
        warnings.append("HTTP 请求与最终响应数量不一致，无法完整配对。")
    return messages


def _select(info: dict, flows: list[_Flow], choice: int | None, page: int) -> list[_Stream] | None:
    if choice is None and len(flows) != 1:
        info["selected"] = None
        return None
    if choice is not None and choice > len(flows):
        raise APIError(404, "FLOW_NOT_FOUND", "会话不存在，请重新选择")
    flow = flows[(choice or 1) - 1]
    warnings = info["warnings"]
    if (flow.first["src"], flow.first["sport"]) == (flow.first["dst"], flow.first["dport"]):
        warnings.append("两端地址和端口完全相同，无法区分方向。")
    if flow.transport == "TCP":
        if None in flow.starts or not _opening_syn(flow.first["flags"], False):
            warnings.append("未观察到完整握手，以首次出现的方向为准。")
        if not flow.reset and (len(flow.fin) != 2 or flow.frames[-1]["flags"] != "A"):
            warnings.append("未观察到完整的连接结束过程。")
    elif flow.transport != "UDP":
        warnings.append("该协议仅提供会话统计和包号，未进行传输层字节流比对。")
    streams = [flow.assemble(side, warnings) for side in range(2)]
    messages = _messages(streams, warnings) if flow.transport == "TCP" else []
    if messages:
        flow.application = "HTTP"
        info["flows"][flow.id - 1]["application"] = "HTTP"
    pages = max(1, max((len(s.data) + PAGE_SIZE - 1) // PAGE_SIZE for s in streams))
    start_ns = flow.frames[0]["ns"]
    frames = []
    for entry in flow.frames:
        item = entry.copy()
        ns = item.pop("ns")
        item["relative_ms"] = (ns - start_ns) / 1e6 if ns is not None and start_ns is not None else None
        if flow.transport == "TCP":
            side = item["direction"] == "s2c"
            for key, base in (("seq", flow.starts[side]), ("ack", flow.starts[not side])):
                if item[key] is None or (key == "ack" and "A" not in item["flags"]):
                    item[key] = None
                elif base is not None:
                    item[key] = (item[key] - base + 1) & MASK32
                else:
                    item[key] = None
        frames.append(item)
    info["selected"] = {**flow.overview(), "messages": messages, "frames": frames,
                        "streams": [s.page(min(page, pages)) for s in streams],
                        "page": min(page, pages), "pages": pages, "page_size": PAGE_SIZE}
    return streams


def _mismatch(a: bytes, b: bytes) -> int | None:
    if a == b:
        return None
    # Compare blocks first so a difference near the end of a large flow is inexpensive.
    for i in range(0, min(len(a), len(b)), 4096):
        x, y = a[i:i + 4096], b[i:i + 4096]
        if x != y:
            return i + next((k for k, pair in enumerate(zip(x, y)) if pair[0] != pair[1]), min(len(x), len(y)))
    return min(len(a), len(b))


def _by_round(selected: dict, side: int) -> dict:
    # An optional 100 Continue or 103 Early Hints must not shift every final response.
    counts, messages = {}, {}
    for row in selected["messages"]:
        if row["direction"] == DIRECTIONS[side]:
            key = (row["round"], row["interim"])
            counts[key] = counts.get(key, 0) + 1
            messages[(*key, counts[key])] = row
    return messages


def _compare(a: dict, b: dict, left: list[_Stream] | None, right: list[_Stream] | None) -> dict:
    result = {"file_equal": a["sha256"] == b["sha256"], "stream_equal": None,
              "directions": [], "messages": [], "reason": None}
    if left is None or right is None:
        result["reason"] = "文件包含多条会话，请手工选择要对照的会话。"
        return result
    first, second = a["selected"], b["selected"]
    if first["transport"] != second["transport"]:
        result["reason"] = "两侧传输协议不同，不能直接对照载荷。"
        return result
    if a["warnings"] or b["warnings"]:
        result["reason"] = "存在未完整解析的内容，仅对照已捕获字段。"
        return result
    if not any(s.data for s in left + right):
        result["reason"] = "所选会话没有可比较的载荷。"
        return result
    for side, (src, dst) in enumerate(zip(left, right)):
        offset = _mismatch(src.data, dst.data)
        if first["transport"] == "UDP" and src.datagram_ends != dst.datagram_ends:
            boundary = next(min(v for v in pair if v is not None) for pair in zip_longest(src.datagram_ends, dst.datagram_ends)
                            if pair[0] != pair[1])
            offset = min(boundary, offset) if offset is not None else boundary
        result["directions"].append({"direction": DIRECTIONS[side], "offset": offset,
                                     "left_packet": src.packet(offset) if offset is not None else None,
                                     "right_packet": dst.packet(offset) if offset is not None else None})
        am, bm = _by_round(first, side), _by_round(second, side)
        for key in sorted(am.keys() | bm.keys()):
            x, y = am.get(key), bm.get(key)
            if x and y:
                header = _mismatch(src.data[x["start"]:x["body_offset"]], dst.data[y["start"]:y["body_offset"]])
                body = _mismatch(src.data[x["body_offset"]:x["end"]], dst.data[y["body_offset"]:y["end"]])
                if header is None and body is None:
                    continue
                changed = "正文" if body is not None else "首部"
                if x["line"] != y["line"]:
                    changed = "起始行与正文" if body is not None else "起始行"
                start, diff = ("body_offset", body) if body is not None else ("start", header)
                lp = src.packet(min(x["end"] - 1, x[start] + diff))
                rp = dst.packet(min(y["end"] - 1, y[start] + diff))
            else:
                changed = "临时响应缺失" if key[1] else "消息缺失"
                lp, rp = x and x["packet"], y and y["packet"]
            result["messages"].append({"round": (x or y)["round"], "direction": DIRECTIONS[side],
                                       "changed": changed, "left_packet": lp, "right_packet": rp})
    result["stream_equal"] = all(row["offset"] is None for row in result["directions"])
    return result


def _stream_hits(stream: _Stream, needle: bytes, datagrams: bool):
    """Match literal bytes including overlapping hits. Never join two UDP datagrams."""
    start = 0
    for end in stream.datagram_ends if datagrams else [len(stream.data)]:
        while (offset := stream.data.find(needle, start, end)) >= 0:
            last = offset + len(needle) - 1
            yield {"offset": offset, "end": last + 1, "page": 1 + offset // PAGE_SIZE,
                   "end_page": 1 + last // PAGE_SIZE, "packet": stream.packet(offset),
                   "end_packet": stream.packet(last), "packets": stream.sources(offset, last)}
            start = offset + 1
        start = end


def _search(flow: _Flow, direction: str, needle: bytes, warnings: list[str]) -> dict:
    if flow.transport not in {"TCP", "UDP"}:
        raise APIError(422, "UNSUPPORTED_STREAM", "全流查找仅支持 TCP 或 UDP 会话")
    hits, truncated, unavailable = [], [], []
    searched = 0
    for side, name in enumerate(DIRECTIONS):
        if direction not in ("both", name):
            continue
        stream = flow.assemble(side, warnings)
        if flow.transport == "TCP" and not stream.data and flow.chunks[side]:
            unavailable.append(name)
            continue
        searched += len(stream.data)
        for i, hit in enumerate(_stream_hits(stream, needle, flow.transport == "UDP")):
            if i >= SEARCH_LIMIT:
                truncated.append(name)
                break
            hits.append({"direction": name, **hit})
    return {"matches": hits, "truncated": truncated, "unavailable": unavailable,
            "limit_per_direction": SEARCH_LIMIT, "stream_bytes": searched, "warnings": warnings}


def register_analysis(api: APIRouter, store: Store) -> None:
    slots = threading.BoundedSemaphore(2)

    @api.post("/analysis/search")
    def search(body: StreamSearch):
        """Search one pinned capture. Only offsets and packet positions leave this handler."""
        needle = body.needle()
        with slots, store.hold_files(body.task_id):
            info, flows = _read(store, body.task_id, body.project_id, body.sha256)
            if body.flow > len(flows):
                raise APIError(404, "FLOW_NOT_FOUND", "会话不存在，请重新选择")
            return _search(flows[body.flow - 1], body.direction, needle, info["warnings"])

    @api.get("/analysis")
    def analyze(left: str = Query(pattern=r"^[0-9a-f]{32}$"), right: str | None = Query(None, pattern=r"^[0-9a-f]{32}$"),
                project_id: str = Query("default", min_length=1, max_length=120),
                left_flow: int | None = Query(None, ge=1, le=MAX_PACKETS),
                right_flow: int | None = Query(None, ge=1, le=MAX_PACKETS),
                left_page: int = Query(1, ge=1, le=256), right_page: int = Query(1, ge=1, le=256)):
        def inspect(key, choice, page):
            with store.hold_files(key):
                data, flows = _read(store, key, project_id)
                return data, _select(data, flows, choice, page)

        with slots:
            a, first = inspect(left, left_flow, left_page)
            b, comparison = None, None
            if right:
                b, second = inspect(right, right_flow, right_page)
                comparison = _compare(a, b, first, second)
            return {"left": a, "right": b, "comparison": comparison}
