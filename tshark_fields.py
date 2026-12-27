"""Field-level checks using TShark's tab-separated output, with bounded diagnostics."""

from __future__ import annotations

import ipaddress
from collections import Counter

FIELDS = (
    "frame.number",
    "_ws.col.Protocol",
    "ip.src",
    "ip.dst",
    "ip.id",
    "ip.ttl",
    "ipv6.src",
    "ipv6.dst",
    "ipv6.hlim",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.flags",
    "tcp.seq_raw",
    "tcp.ack_raw",
    "tcp.window_size_value",
    "tcp.options.mss_val",
    "tcp.options.timestamp.tsval",
    "tcp.options.timestamp.tsecr",
    "ip.checksum.status",
    "tcp.checksum.status",
    "udp.checksum.status",
    "http.request.method",
    "http.response.code",
    "dns.qry.name",
    "dns.a",
    "dns.aaaa",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
)


def _expected(row: dict) -> dict:
    layers = row["layers"]
    values = {"frame.number": row["index"]}
    if "ARP" in layers:
        values.update({"arp.src.proto_ipv4": row["src"], "arp.dst.proto_ipv4": row["dst"]})
        return values
    net = "ipv6" if "IPv6" in layers else "ip"
    values.update({net + ".src": row["src"], net + ".dst": row["dst"]})
    if net == "ip":
        values["ip.checksum.status"] = 1
        values.update({"ip.id": layers["IPv4"]["id"], "ip.ttl": layers["IPv4"]["ttl"]})
    else:
        values["ipv6.hlim"] = layers["IPv6"]["hop_limit"]
    if "Fragment" in layers:
        return values
    if "TCP" in layers:
        tcp = layers["TCP"]
        for key, field in (("mss", "mss_val"), ("tsval", "timestamp.tsval"), ("tsecr", "timestamp.tsecr")):
            if tcp.get(key) is not None:
                values["tcp.options." + field] = tcp[key]
        values.update(
            {
                "tcp.srcport": row["sport"],
                "tcp.dstport": row["dport"],
                "tcp.seq_raw": row["seq"],
                "tcp.ack_raw": row["ack"],
                "tcp.window_size_value": tcp["window"],
                "tcp.flags": sum(1 << "FSRPAUECN".index(bit) for bit in row["flags"]),
                "tcp.checksum.status": 1,
            }
        )
    elif "UDP" in layers:
        values.update({"udp.srcport": row["sport"], "udp.dstport": row["dport"]})
        if layers["UDP"]["checksum"]:
            values["udp.checksum.status"] = 1
    if "DNS" in layers:
        dns = layers["DNS"]
        if dns.get("name"):
            values["dns.qry.name"] = dns["name"].rstrip(".").lower()
        if dns.get("answer"):
            try:
                answer = ipaddress.ip_address(dns["answer"])
            except ValueError:
                pass  # Non-address answers have no dns.a/aaaa field.
            else:
                values["dns.a" if answer.version == 4 else "dns.aaaa"] = str(answer)
    return values


def compare_fields(rows: list[dict], stdout: str, checks) -> dict:
    lines = stdout.splitlines()
    checks.check(None, "tshark.packet_count", len(rows), len(lines), "核对两种解析器的读包数量")
    protocols = set()
    mismatches = []
    compared = Counter()
    skipped = Counter()
    different = 0
    # TCP reassembly can move an HTTP header to a later frame. Track the messages
    # in each direction and only compare fields where TShark emits the header.
    pending_http = {}
    for row, line in zip(rows, lines):
        number = row["index"]
        columns = line.split("\t")
        if len(columns) >= 2 and columns[1]:
            protocols.add(columns[1])
        if not checks.check(
            number, "tshark.columns", len(FIELDS), len(columns), "核对 TShark 版本和字段输出"
        ):
            continue
        external = dict(zip(FIELDS, columns))
        values = _expected(row)
        http = row["layers"].get("HTTP")
        if http:
            key = (row["src"], row["dst"], row["sport"], row["dport"], http.get("stream_id"))
            if "status_code" in http:
                field, value = "http.response.code", str(http["status_code"])
            else:
                field, value = "http.request.method", http.get("start_line", "").split(" ", 1)[0]
            if not http.get("multiple"):
                pending_http.setdefault(key, [field, value, False])
                if external[field]:
                    values[field] = value
                    pending_http[key][2] = True
            else:
                skipped["http.multiple"] += 1
        for field, expected in values.items():
            actual = external[field]
            if field.endswith(".status") and actual in {"", "2", "3", "4"}:
                skipped[field] += 1
                continue
            if field.startswith("dns.") and not actual:
                skipped[field] += 1
                continue
            if field in {"tcp.flags", "ip.id"}:
                try:
                    actual = str(int(actual, 0))
                except ValueError:
                    pass
            elif field == "dns.qry.name":
                actual = actual.rstrip(".").lower()
            elif field in ("ipv6.src", "ipv6.dst", "dns.aaaa"):
                try:
                    actual = str(ipaddress.IPv6Address(actual))
                except ValueError:
                    pass
            compared[field] += 1
            if not checks.check(
                number, "tshark." + field, str(expected), actual[:256], "请核对本地解析结果与 TShark 解码字段"
            ):
                different += 1
                if len(mismatches) < 200:
                    mismatches.append(
                        dict(packet=number, field=field, expected=str(expected), actual=actual[:256])
                    )
    for field, _, seen in pending_http.values():
        if not seen:
            skipped[field] += 1
    for field, count in skipped.items():
        checks.add(
            "skipped",
            None,
            "tshark." + field,
            "可交叉检查",
            count,
            "外部解析未提供可对照的值，或存在多条消息",
            "检查解码端口和重组设置",
        )
    return dict(
        packet_count=len(lines),
        protocols=sorted(protocols),
        compared_fields=dict(compared),
        unchecked_fields=dict(skipped),
        mismatch_count=different,
        external_mismatches=mismatches,
    )
