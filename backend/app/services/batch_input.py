"""Bounded, data-only CSV / JSONL / Cartesian product input for offline jobs."""
from __future__ import annotations

import csv
import io
import itertools
import json
import math
import re
import secrets
import time
from collections.abc import Iterator
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from packet_engine import MAX_PAYLOAD, SessionSpec, build_packets, parse_host
from ..schemas import Name, RequestModel, input_issue, merge_session
from ..store import APIError, Store, encode

MAX_ROWS = 500
MAX_BATCH_PACKETS = 10_000
MAX_SNAPSHOT = 6 * 1024 * 1024
MAX_SEED = 2**53 - 1
# csv.field_size_limit is process-wide. Set it once, never swap it per request.
csv.field_size_limit(max(csv.field_size_limit(), 3 * MAX_PAYLOAD))


class BatchJob(RequestModel):
    project_id: Name = "default"
    name: Name = "批量制作"
    format: Literal["csv", "jsonl", "matrix"]
    source: str = Field(min_length=1, max_length=2_097_152)
    template_id: Name | None = None
    seed: int | None = Field(default=None, ge=0, le=MAX_SEED)
    start_time: float | None = Field(default=None, ge=0, lt=2**32)
    concurrency: int = Field(default=2, ge=1, le=4)
    fail_fast: bool = False
    filename: str = Field(default="case-{index}-{protocol}", min_length=1, max_length=64)

    @field_validator("filename")
    @classmethod
    def safe_pattern(cls, value: str) -> str:
        stem = re.sub(r"\{(?:index|protocol|seed)\}", "x", value)
        if not re.fullmatch(r"[\w-]+", stem):
            raise ValueError("文件名仅允许文字、数字、下划线、短横线与 {index} {protocol} {seed}")
        return value


class BatchItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    line: int = Field(ge=1)
    scenario: SessionSpec | None = None
    template_id: str | None = None
    error: str = Field(default="", max_length=512)
    packet_count: int = Field(default=0, ge=0)

    def summary(self) -> dict:
        return dict(line=self.line, template_id=self.template_id, error=self.error,
                    protocol=self.scenario.protocol if self.scenario else None,
                    seed=self.scenario.seed if self.scenario else None,
                    packet_count=self.packet_count)


def _json(text: str):
    def invalid(_):
        raise ValueError("JSON 数字必须是有限值")

    try:
        return json.loads(text, parse_constant=invalid)
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON 格式错误，请检查第 {exc.lineno} 行第 {exc.colno} 列的引号和分隔符") from exc


def _csv_rows(source: str) -> Iterator[tuple[int, dict, str]]:
    reader = csv.reader(io.StringIO(source, newline=""), strict=True)
    keys = [key.strip() for key in next(reader, [])]
    if not keys or not all(keys) or len(set(keys)) != len(keys):
        raise ValueError("CSV 需要非空且唯一的字段名")
    previous = reader.line_num
    for values in reader:
        line = previous + 1
        previous = reader.line_num
        if not values:
            continue
        if len(values) != len(keys):
            yield line, {}, f"CSV 需要 {len(keys)} 列，实际 {len(values)} 列"
            continue
        record = {k: v for k, v in zip(keys, values) if v or k in {"request_body", "response_body"}}
        try:
            for key in ("overrides", "exchanges"):
                if key in record:
                    record[key] = _json(record[key])
        except ValueError:
            yield line, {}, f"{key} 需要 JSON 数组"
            continue
        yield line, record, ""


def _rows(job: BatchJob) -> Iterator[tuple[int, dict, str]]:
    source = job.source.removeprefix("\ufeff")
    if job.format == "csv":
        yield from _csv_rows(source)
    elif job.format == "jsonl":
        for number, line in enumerate(io.StringIO(source), 1):
            if not line.strip():
                continue
            try:
                value = _json(line)
                if not isinstance(value, dict):
                    raise ValueError("每行应为一个 JSON 对象")
                yield number, value, ""
            except ValueError as exc:
                yield number, {}, str(exc)
    else:
        matrix = _json(source)
        if not isinstance(matrix, dict) or not matrix or not all(
            isinstance(v, list) and v for v in matrix.values()
        ):
            raise ValueError("参数矩阵需要一个 JSON 对象，每个字段的值为非空数组")
        if len(matrix) > 64 or math.prod(len(v) for v in matrix.values()) > MAX_ROWS:
            raise ValueError(f"矩阵最多展开 {MAX_ROWS} 行，最多 64 个维度")
        for number, values in enumerate(itertools.product(*matrix.values()), 1):
            yield number, dict(zip(matrix, values)), ""


def _resolve(job: BatchJob, record: dict, index: int, defaults: dict, templates: dict) -> tuple:
    template_id = record.pop("template_id", job.template_id)
    values = {}
    if template_id is not None:
        if not isinstance(template_id, str) or template_id not in templates:
            raise ValueError("当前项目中找不到此模板")
        values.update(templates[template_id]["scenario"])
    merge_session(values, defaults)
    raw = record.get("request_headers")
    # An original four-column CSV carries its own Host, port and wire headers.
    if isinstance(raw, str) and re.match(r"^\S+ \S+ HTTP/1\.[01]", raw.strip()):
        host, port = parse_host(raw)
        if "server_ip" not in record and "server_ip" not in values:
            record["server_ip"] = host
        record.setdefault("server_port", port)
        record.setdefault("auto_content_length", False)
    merge_session(values, record)
    if record.get("seed") is None:
        values["seed"] = (job.seed + index) % (MAX_SEED + 1)
    if record.get("start_time") is None:
        values["start_time"] = job.start_time
    spec = SessionSpec.model_validate(values)
    if not 0 <= spec.seed <= MAX_SEED:
        raise ValueError("行种子应为 0 到 9007199254740991 的整数")
    return spec, template_id


def _prepare(job: BatchJob, store: Store) -> list[BatchItem]:
    defaults = store.get_project(job.project_id)["defaults"]
    templates = {t["id"]: t for t in store.list_templates(job.project_id)}
    if job.template_id and job.template_id not in templates:
        raise ValueError("模板不存在，请重新选择")
    rows = []
    total_packets = 0
    size = len(encode(job.model_dump()).encode())
    for index, (line, record, error) in enumerate(_rows(job)):
        if index >= MAX_ROWS:
            raise ValueError(f"每个任务最多 {MAX_ROWS} 行")
        try:
            if error:
                raise ValueError(error)
            if not record:
                raise ValueError("记录为空")
            spec, template_id = _resolve(job, record, index, defaults, templates)
            count = len(build_packets(spec))
            row = BatchItem(line=line, scenario=spec, template_id=template_id, packet_count=count)
        except ValidationError as exc:
            first = input_issue(exc.errors(include_input=False)[0])
            row = BatchItem(line=line, error=f"{first['field']} · {first['message']}"[:512])
        except ValueError as exc:
            row = BatchItem(line=line, error=str(exc)[:512])
        total_packets += row.packet_count
        size += len(row.model_dump_json().encode())
        if total_packets > MAX_BATCH_PACKETS or size > MAX_SNAPSHOT:
            raise ValueError("超过单次 10000 包或 6 MiB 配置限制，请拆分任务")
        rows.append(row)
    if not rows:
        raise ValueError("未找到可处理的记录")
    return rows


def prepare(job: BatchJob, store: Store) -> list[BatchItem]:
    if job.seed is None:
        job.seed = secrets.randbits(32)
    if job.start_time is None:
        job.start_time = round(time.time(), 6)
    try:
        return _prepare(job, store)
    except (csv.Error, ValueError, RecursionError) as exc:
        raise APIError(422, "BATCH_INPUT", str(exc)[:512]) from exc
