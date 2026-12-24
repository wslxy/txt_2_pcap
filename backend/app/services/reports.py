"""Index packet byte offsets so the web UI only retrieves the selected frame's dump."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from ..store import APIError, Store, atomic_bytes, encode


def write_report(folder: Path, report: dict) -> None:
    overview = {key: value for key, value in report.items() if key != "packets"}
    offsets = []
    rows = []
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=folder, suffix=".tmp", delete=False) as target:
            temporary = Path(target.name)
            target.write(encode(overview).encode()[:-1] + b',"packets":[')
            for packet in report["packets"]:
                if rows:
                    target.write(b",")
                data = encode(packet).encode()
                offsets.append((target.tell(), len(data)))
                target.write(data)
                rows.append({k: v for k, v in packet.items() if k not in {"hex", "ascii", "layers"}})
            target.write(b"]}")
        os.replace(temporary, folder / "report.json")
        atomic_bytes(
            folder / "timeline.json", encode({"report": overview, "rows": rows, "offsets": offsets}).encode()
        )
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def timeline(store: Store, task: dict) -> dict:
    path = store.download_path(task, "report")
    cache = path.with_name("timeline.json")
    try:
        if cache.is_file() and cache.stat().st_mtime_ns >= path.stat().st_mtime_ns:
            data = json.loads(cache.read_bytes())
            if (
                len(data["offsets"]) != len(data["rows"])
                or len(data["rows"]) != data["report"]["packet_count"]
            ):
                raise ValueError("时间线索引不一致")
            return data
        # Archives and old tasks may predate indexed reports. Preserve the original bytes.
        report = json.loads(path.read_bytes())
        return {"rows": report.pop("packets"), "report": report, "offsets": []}
    except (TypeError, ValueError, KeyError, AttributeError, RecursionError) as exc:
        raise APIError(500, "DAMAGED_REPORT", "本地验证报告损坏") from exc


def packet_page(store: Store, task: dict, offset: int, limit: int) -> dict:
    data = timeline(store, task)
    rows = data["rows"][offset : offset + limit]
    if data["offsets"]:
        try:
            with store.download_path(task, "report").open("rb") as source:
                for index, (pos, size) in enumerate(data["offsets"][offset : offset + limit]):
                    if not 1 <= size <= 1024 * 1024 or pos < 0:
                        raise ValueError
                    source.seek(pos)
                    packet = json.loads(source.read(size))
                    if packet["index"] != rows[index]["index"]:
                        raise ValueError
                    rows[index] = packet
        except (TypeError, ValueError, KeyError, OverflowError, RecursionError) as exc:
            raise APIError(500, "DAMAGED_REPORT", "报文与本地时间线索引不匹配") from exc
    return {"total": len(data["rows"]), "offset": offset, "packets": rows}
