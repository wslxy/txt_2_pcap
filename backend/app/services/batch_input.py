"""Bounded, data-only CSV / JSONL / Cartesian product input for offline jobs."""
from __future__ import annotations

import csv
import hashlib
import io
import itertools
import json
import math
import re
import secrets
import time
from collections.abc import Iterator
from threading import Event
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, ValidationError, field_validator

from packet_engine import MAX_PAYLOAD, SessionSpec, build_packets, parse_host
from .. import VERSION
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
    # Each correction replaces a single logical record, not its physical CSV lines.
    edits: dict[int, dict] = Field(default_factory=dict, max_length=MAX_ROWS)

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
    template_version: str | None = None
    # Preserve effective defaults even for inputs that did not parse into a SessionSpec.
    unresolved: dict | None = None
    error: str = Field(default="", max_length=512)
    packet_count: int = Field(default=0, ge=0)

    def summary(self) -> dict:
        seed = self.scenario.seed if self.scenario else (self.unresolved or {}).get("seed")
        if isinstance(seed, str) and seed.isdecimal() and len(seed) <= 16:
            seed = int(seed)
        return dict(line=self.line, template_id=self.template_id, template_version=self.template_version, error=self.error,
                    protocol=self.scenario.protocol if self.scenario else None,
                    seed=seed if type(seed) is int and 0 <= seed <= MAX_SEED else None,
                    packet_count=self.packet_count, wire_status=None, semantic_status=None)


class BatchRepair(RequestModel):
    include_skipped: bool = False
    edits: dict[int, dict] = Field(default_factory=dict, max_length=MAX_ROWS)


class BatchRevision(RequestModel):
    parent_task_id: str = Field(pattern="^[a-f0-9]{32}$")
    retry_indices: list[StrictInt] = Field(min_length=1, max_length=MAX_ROWS)
    edited_indices: list[StrictInt] = Field(max_length=MAX_ROWS)
    include_skipped: bool

    def validate_indices(self, count: int):
        retried, edited = set(self.retry_indices), set(self.edited_indices)
        if (sorted(retried) != self.retry_indices or sorted(edited) != self.edited_indices
                or not edited.issubset(retried) or min(retried) < 1 or max(retried) > count):
            raise ValueError("无效修订序号")


def _json(text: str):
    def invalid(_):
        raise ValueError("JSON 数字必须是有限值")

    try:
        value = json.loads(text, parse_constant=invalid)
        # Exponent overflow and unpaired surrogates cannot be persisted as UTF-8 JSON.
        encode(value).encode()
        return value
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


def _resolve(values: dict, record: dict) -> SessionSpec:
    raw = record.get("request_headers")
    # An original four-column CSV carries its own Host, port and wire headers.
    if isinstance(raw, str) and re.match(r"^\S+ \S+ HTTP/1\.[01]", raw.strip()):
        host, port = parse_host(raw)
        values.setdefault("server_ip", host)
        if "server_port" not in record:
            values["server_port"] = port
        if "auto_content_length" not in record:
            values["auto_content_length"] = False
    spec = SessionSpec.model_validate(values)
    if not 0 <= spec.seed <= MAX_SEED:
        raise ValueError("行种子应为 0 到 9007199254740991 的整数")
    return spec


def resolve_row(job: BatchJob, index: int, line: int, record: dict, error: str,
                defaults: dict, templates: dict) -> BatchItem:
    template_id = record.get("template_id", job.template_id)
    template = templates.get(template_id) if isinstance(template_id, str) else None
    values = dict(template["scenario"]) if template else {}
    merge_session(values, defaults)
    merge_session(values, {k: v for k, v in record.items() if k != "template_id"})
    if record.get("seed") is None:
        values["seed"] = (job.seed + index - 1) % (MAX_SEED + 1)
    if record.get("start_time") is None:
        values["start_time"] = job.start_time
    fields = dict(line=line, template_id=template_id if template else None,
                  template_version=template["version"] if template else None)
    try:
        if error or not record:
            raise ValueError(error or "记录为空")
        if template_id is not None and template is None:
            raise ValueError("当前项目中找不到此模板")
        spec = _resolve(values, record)
        return BatchItem(**fields, scenario=spec, packet_count=len(build_packets(spec)))
    except ValidationError as exc:
        first = input_issue(exc.errors(include_input=False)[0])
        error = f"{first['field']} · {first['message']}"
    except ValueError as exc:
        error = str(exc)
    if template_id is not None and template is None:
        values["template_id"] = template_id
    return BatchItem(**fields, error=error[:512], unresolved=values)


def _prepare(job: BatchJob, store: Store, cancelled: Event | None) -> list[BatchItem]:
    defaults = store.get_project(job.project_id)["defaults"]
    templates = {t["id"]: t for t in store.list_templates(job.project_id)}
    if job.template_id and job.template_id not in templates:
        raise ValueError("模板不存在，请重新选择")
    rows = []
    total_packets = 0
    preview_bytes = 0
    size = len(encode(job.model_dump()).encode())
    for index, (line, record, error) in enumerate(_rows(job), 1):
        if cancelled is not None and cancelled.is_set():
            return []
        if index > MAX_ROWS:
            raise ValueError(f"每个任务最多 {MAX_ROWS} 行")
        if index in job.edits:
            record, error = job.edits[index], ""
        # An invalid template_id in a matrix may be expanded hundreds of times,
        # even if its value is omitted from the failed row's resolved scenario.
        preview_bytes += len(encode(record).encode())
        if preview_bytes > MAX_SNAPSHOT:
            raise ValueError("展开后的原始记录超过 6 MiB，请拆分任务")
        row = resolve_row(job, index, line, record, error, defaults, templates)
        total_packets += row.packet_count
        size += len(row.model_dump_json().encode())
        if total_packets > MAX_BATCH_PACKETS or size > MAX_SNAPSHOT:
            raise ValueError("超过单次 10000 包或 6 MiB 配置限制，请拆分任务")
        rows.append(row)
    if not rows:
        raise ValueError("未找到可处理的记录")
    if any(index < 1 or index > len(rows) for index in job.edits):
        raise ValueError("修订序号超出当前输入范围，需重新预览")
    return rows


def prepare(job: BatchJob, store: Store, cancelled: Event | None = None) -> list[BatchItem]:
    if job.seed is None:
        job.seed = secrets.randbits(32)
    if job.start_time is None:
        job.start_time = round(time.time(), 6)
    try:
        return _prepare(job, store, cancelled)
    except (csv.Error, ValueError, RecursionError) as exc:
        raise APIError(422, "BATCH_INPUT", str(exc)[:512]) from exc


def fingerprint(job: BatchJob, rows: list[BatchItem], expected: str | None = None) -> str:
    """Bind a preview to the resolved template, defaults, engine and per-row clocks."""
    data = [VERSION, job.model_dump(), [row.model_dump() for row in rows]]
    token = hashlib.sha256(json.dumps(data, ensure_ascii=False, sort_keys=True,
                                      separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    if expected is not None and expected != token:
        raise APIError(409, "STALE_PREVIEW", "输入、模板或项目配置已变化，请重新预览并检查")
    return token


def preview_items(job: BatchJob, rows: list[BatchItem]) -> list[dict]:
    return [dict(**row.summary(), index=i, record=job.edits.get(i, record))
            for i, (row, (_, record, _)) in enumerate(zip(rows, _rows(job)), 1)]


def repair_rows(job: BatchJob, rows: list[BatchItem], task: dict, request: BatchRepair) -> dict:
    """Patch frozen values, keeping original line numbers even for multi-line CSV."""
    eligible = {"failed", "skipped"} if request.include_skipped else {"failed"}
    indices = [item["index"] for item in task["items"] if item["status"] in eligible]
    if not indices or not set(request.edits).issubset(indices):
        raise APIError(422, "INVALID_REPAIR", "请选择本批次中失败或已勾选的跳过记录，成功行不可修改")
    # A pre-1.4 snapshot may lack the invalid row's effective input. Use just
    # the archived record, never current templates or project defaults.
    legacy = {}
    if any(rows[i - 1].scenario is None and rows[i - 1].unresolved is None for i in request.edits):
        try:
            for i, (_, record, _) in enumerate(_rows(job), 1):
                if i > MAX_ROWS:
                    raise ValueError
                legacy[i] = record
        except (ValueError, csv.Error, RecursionError) as exc:
            raise APIError(422, "INVALID_SNAPSHOT", "旧批次缺少可读取的原始输入") from exc
    frozen = job.model_copy(update={"template_id": None})
    for i, patch in request.edits.items():
        old = rows[i - 1]
        values = old.scenario.model_dump() if old.scenario else dict(old.unresolved or legacy.get(i, {}))
        if "template_id" in values and (old.unresolved is not None or not old.template_id):
            if "template_id" not in patch or patch["template_id"] is not None:
                raise APIError(422, "INVALID_REPAIR", "原模板缺失。请填 template_id 为 null 并提供完整会话参数")
        elif "template_id" in patch:
            raise APIError(422, "INVALID_REPAIR", "修订沿用原模板，请直接修改会话字段")
        values.pop("template_id", None)
        # Null can remove a misspelled or unsupported input key.
        for k, v in patch.items():
            if v is None and k not in SessionSpec.model_fields:
                values.pop(k, None)
        merge_session(values, {k: v for k, v in patch.items() if v is not None or k in SessionSpec.model_fields})
        revised = resolve_row(frozen, i, old.line, values, "", {}, {})
        revised.template_id, revised.template_version = old.template_id, old.template_version
        rows[i - 1] = revised
    if sum(row.packet_count for row in rows) > MAX_BATCH_PACKETS:
        raise APIError(422, "BATCH_INPUT", "修订后的批次超过 10000 个包")
    return BatchRevision(parent_task_id=task["id"], retry_indices=sorted(indices),
                         edited_indices=sorted(request.edits), include_skipped=request.include_skipped).model_dump()
