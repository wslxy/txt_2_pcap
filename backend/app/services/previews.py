"""Short-lived, bounded preview details. No draft or capture is written to the task store."""
from __future__ import annotations

import json
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass

from pcap_validation import packet_dump
from ..store import APIError, encode


@dataclass
class _Entry:
    project: str
    deadline: float
    frames: list[tuple[bytes, bytes]]
    size: int
    timer: threading.Timer


class PreviewCache:
    def __init__(self, *, ttl: int = 300, capacity: int = 12, budget: int = 24 * 1024**2):
        self.ttl = ttl
        self.capacity = capacity
        self.budget = budget
        self._size = 0
        self._entries: OrderedDict[str, _Entry] = OrderedDict()
        self._lock = threading.RLock()

    def _discard(self, token: str) -> None:
        with self._lock:
            entry = self._entries.pop(token, None)
            if entry:
                entry.timer.cancel()
                self._size -= entry.size

    def clear(self, project: str | None = None) -> None:
        with self._lock:
            for token, entry in list(self._entries.items()):
                if project is None or entry.project == project:
                    self._discard(token)

    def save(self, project: str, rows: list[dict], raw: list[bytes]) -> str:
        # Keep the exact reread bytes. Generate the much larger HEX/ASCII only on demand.
        frames = [(encode(row).encode(), data) for row, data in zip(rows, raw, strict=True)]
        size = sum(len(meta) + len(data) + 160 for meta, data in frames)
        if size > self.budget:
            raise APIError(413, "PREVIEW_TOO_LARGE", "预览超过内存预算，请缩小会话或拆分输入")
        token = secrets.token_urlsafe(24)
        timer = threading.Timer(self.ttl, self._discard, args=(token,))
        timer.daemon = True
        with self._lock:
            while self._entries and (len(self._entries) >= self.capacity or self._size + size > self.budget):
                self._discard(next(iter(self._entries)))
            self._entries[token] = _Entry(project, time.monotonic() + self.ttl, frames, size, timer)
            self._size += size
            timer.start()
        return token

    def packet(self, token: str, index: int) -> dict:
        with self._lock:
            entry = self._entries.get(token)
            if not entry or entry.deadline <= time.monotonic():
                self._discard(token)
                raise APIError(410, "PREVIEW_EXPIRED", "预览已过期，请点击顶部的「预览」重新构造。")
            if not 1 <= index <= len(entry.frames):
                raise APIError(404, "PACKET_NOT_FOUND", "预览中没有该数据包")
            meta, data = entry.frames[index - 1]
        return {**json.loads(meta), **packet_dump(data)}
