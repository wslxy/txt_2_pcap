"""Portable, project-scoped archives with regenerated local IDs and download links."""

from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import tempfile
import zlib
from pathlib import Path
from typing import Literal
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile

from pydantic import BaseModel, Field

from capture_formats import MAX_CAPTURE_SIZE, PCAPNG, classic_bytes
from capture_privacy import sensitive_categories
from pcap_validation import report_markdown, validate_pcap

from ..schemas import Name, Project, TaskLog
from ..store import ACTIVE, APIError, Store, atomic_bytes, encode, new_id, now, project_record
from ..templates import custom_template, make_template
from .capture_io import generation_snapshot, original_digest, verified_artifact
from .captures import SOURCE_NAMES, read_upload, upload_matches
from .batch_preflight import coverage
from .reports import write_report

MAX_ARCHIVE = 64 * 1024 * 1024
MAX_EXPANDED = 128 * 1024 * 1024
MAX_ENTRIES = 4096
FOLDERS = ("templates", "scenarios", "batch_jobs", "validation_reports", "artifacts")
EXTENSIONS = {"pcap": ".pcap", "report": ".json", "markdown": ".md", "config": ".json",
              "zip": ".zip", "manifest": ".json", "classic": ".pcap"}


class ArchivedTask(BaseModel):
    id: str = Field(pattern="^[a-f0-9]{32}$")
    name: Name
    kind: str = Field(pattern="^(generate|validate|batch)$")
    status: str = Field(pattern="^(success|partial|failed|cancelled)$")
    protocol: Name
    input_snapshot: dict
    random_seed: int | None
    template_id: Name | None
    engine_version: Name
    scapy_version: Name
    started_at: Name
    finished_at: Name | None
    logs: list[TaskLog]
    error_code: str | None = None
    error_message: str | None = None
    packet_count: int = Field(ge=0)
    favorite: bool = Field(default=False, strict=True)
    config_only: bool = Field(default=False, strict=True)
    capture_sha256: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")
    total: int | None = None
    completed: int | None = None
    succeeded: int | None = None
    failed_count: int | None = None
    items: list[dict] = Field(default_factory=list)
    file_keys: list[str] = Field(max_length=len(EXTENSIONS))
    source_file: str | None = None
    tshark: bool = False
    wire_status: Literal["passed", "failed"] | None = None
    semantic_status: Literal["passed", "failed", "partial"] | None = None


def copy_project(store: Store, project_id: str) -> dict:
    project = project_record(store.get_project(project_id))
    project.pop("retention_days", None)
    project["name"] = project["name"][:115] + " 副本"
    templates = []
    for item in store.list_templates(project_id):
        if not item["builtin"]:
            templates.append({**item, "id": new_id(), "project_id": project["id"]})
    store.import_records(project, templates, [])
    return project


def _member(task_id: str, key: str) -> str:
    if key not in EXTENSIONS:
        raise APIError(422, "UNKNOWN_FILE", "项目包含未支持的文件类型")
    folder = "validation_reports" if key in {"report", "markdown"} else "artifacts"
    return f"{folder}/{task_id}/{key}{EXTENSIONS[key]}"


def _source_member(task_id: str, filename: str) -> str:
    if filename not in SOURCE_NAMES:
        raise APIError(422, "UNKNOWN_SOURCE", "项目包含未支持的上传源文件")
    return f"artifacts/{task_id}/{filename}"


def _too_large() -> APIError:
    return APIError(413, "ARCHIVE_TOO_LARGE", "项目压缩包上限 64 MiB，展开上限 128 MiB，最多 4096 个条目")


def export_project(store: Store, project_id: str, task_ids: set[str] | None = None) -> bytes:
    output = io.BytesIO()
    project = store.get_project(project_id)
    project["format_version"] = 1
    tasks = store.list_tasks(project_id)
    if task_ids is not None:
        tasks = [task for task in tasks if task["id"] in task_ids]
        if len(tasks) != len(task_ids):
            raise APIError(409, "ARCHIVE_CHANGED", "所选任务已变更或不在此项目中，请刷新后重选")
    if any(task["status"] in ACTIVE for task in tasks):
        raise APIError(409, "PROJECT_BUSY", "请在任务结束后再导出项目")
    total = 0
    with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        def add(name: str, data: bytes) -> None:
            nonlocal total
            total += len(data)
            if total > MAX_EXPANDED or len(archive.filelist) >= MAX_ENTRIES:
                raise _too_large()
            archive.writestr(name, data)

        add("project.json", encode(project).encode())
        for folder in FOLDERS:
            add(folder + "/", b"")
        for template in store.list_templates(project_id):
            if not template["builtin"]:
                add(f"templates/{template['id']}.json", encode(template).encode())
        for summary in reversed(tasks):
            task_id = summary["id"]
            task = store.get_task(task_id, include_report=False)
            folder = "batch_jobs" if task["kind"] == "batch" else "scenarios"
            task["file_keys"] = list(task["files"])
            source_data = None
            if task["kind"] == "validate" and task["input_snapshot"].get("source_file"):
                source_data = read_upload(store, task)
                task["source_file"] = task["input_snapshot"]["source_file"]
            record = ArchivedTask.model_validate(task)
            add(f"{folder}/{task_id}.json", record.model_dump_json().encode())
            for key in record.file_keys:
                path = store.download_path(task, key)
                if total + path.stat().st_size > MAX_EXPANDED:
                    raise _too_large()
                content = (verified_artifact(store, task, key)[0] if key in {"pcap", "classic"}
                           else path.read_bytes())
                if key == "pcap" and source_data is not None and content != source_data:
                    raise APIError(409, "SOURCE_CORRUPT", "下载文件与上传原件不一致，无法导出项目")
                add(_member(task_id, key), content)
            if source_data is not None:
                add(_source_member(task_id, record.source_file), source_data)
    if output.tell() > MAX_ARCHIVE:
        raise _too_large()
    return output.getvalue()


def _check_archive(archive: ZipFile) -> None:
    entries = archive.infolist()
    if len(entries) > MAX_ENTRIES or sum(entry.file_size for entry in entries) > MAX_EXPANDED:
        raise _too_large()
    names = set()
    for entry in entries:
        name = entry.filename
        if (entry.flag_bits & 1 or name in names or "\\" in name or ":" in name
                or any(part in {"", ".", ".."} for part in name.removesuffix("/").split("/"))):
            raise APIError(422, "UNSAFE_ARCHIVE", "压缩包存在重复、加密或不安全的文件条目")
        names.add(name)


def _json(archive: ZipFile, name: str) -> dict:
    result = json.loads(archive.read(name))
    if not isinstance(result, dict):
        raise ValueError("项目文件必须是 JSON 对象")
    return result


def _check_batch(task: dict, folder: Path) -> None:
    from backend.batches import restore_job

    _, rows = restore_job(task)
    if "zip" not in task["files"]:
        if task["status"] != "failed":
            raise ValueError("批量任务缺少 ZIP")
        return
    manifest = json.loads((folder / task["files"]["manifest"]).read_bytes())
    measured = coverage(task["items"])
    with ZipFile(folder / task["files"]["zip"]) as archive:
        _check_archive(archive)
        if (manifest != _json(archive, "manifest.json") or manifest["items"] != task["items"]
                or manifest.get("revision") != task["input_snapshot"].get("revision")
                or any(k in manifest and manifest[k] != value for k, value in measured.items())
                or task["input_snapshot"] != _json(archive, "config.json")
                or any(manifest.get(k) != task[k] for k in ("completed", "total", "succeeded", "failed_count", "packet_count"))
                or task["status"] != manifest["status"] or len(task["items"]) != len(rows)):
            raise ValueError("批量清单与归档任务不一致")
        seen = set()
        with tempfile.TemporaryDirectory(dir=folder) as temp:
            capture = Path(temp) / "check.pcap"
            for index, (row, item) in enumerate(zip(rows, task["items"]), 1):
                if item["index"] != index or item["line"] != row.line:
                    raise ValueError("批量记录顺序无效")
                if item["status"] != "success":
                    if task["status"] == "success":
                        raise ValueError("成功任务包含失败记录")
                    continue
                name = item["file"]
                if (not name.startswith("success/") or not name.endswith(".pcap") or name in seen
                        or not row.scenario or row.error):
                    raise ValueError("批量制品与配置不一致")
                seen.add(name)
                data = archive.read(name)
                if item.get('sha256') and hashlib.sha256(data).hexdigest() != item['sha256']:
                    raise ValueError('批量文件与原始摘要不符')
                capture.write_bytes(data)
                report = validate_pcap(capture, expected=row.scenario)
                if not report["passed"] or report["packet_count"] != item["packet_count"]:
                    raise ValueError("导入的批量制品未通过重新校验")
                if any(k in item and item[k] != report[k] for k in ("wire_status", "semantic_status")):
                    raise ValueError("导入的批量校验范围与制品不一致")
        if seen != {path for path in archive.namelist() if path.startswith("success/") and not path.endswith("/")}:
            raise ValueError("成功文件与批量清单不匹配")
    task["filename"] = task["files"]["zip"]


def _archived_upload(archive: ZipFile, record: ArchivedTask) -> bytes | None:
    """Keep older digest-less synchronous captures readable without making them retryable."""
    snapshot = record.input_snapshot
    declared = {"source_file", "source_size", "source_sha256"}.intersection(snapshot)
    present = {name for name in SOURCE_NAMES if _source_member(record.id, name) in archive.NameToInfo}
    if not declared and not present and record.source_file is None:
        return None
    if (record.kind != "validate" or record.source_file not in SOURCE_NAMES
            or present != {record.source_file} or record.source_file != snapshot.get("source_file")):
        raise ValueError("归档上传源文件与任务快照不一致")
    member = archive.getinfo(_source_member(record.id, record.source_file))
    if member.file_size > MAX_CAPTURE_SIZE:
        raise ValueError("归档上传源文件大小超过限制")
    data = archive.read(member)
    if not upload_matches(snapshot, data):
        raise ValueError("归档上传源文件摘要不匹配")
    return data


def _restore_task(archive: ZipFile, store: Store, record: ArchivedTask, project_id: str,
                  templates: dict, created: list[Path]) -> dict:
    task_id = new_id()
    folder = store.task_dir(task_id)
    folder.mkdir()
    created.append(folder)
    task = record.model_dump(exclude={"id", "file_keys", "source_file"})
    task.update(id=task_id, task_id=task_id, project_id=project_id, archived=True,
                artifact_path=None, validation_report_path=None, filename=None, downloads={}, files={},
                report=None, packets=[])
    task["template_id"] = templates.get(record.template_id, record.template_id)
    task["logs"].append({"time": now(), "message": "从项目归档恢复"})
    if len(record.file_keys) != len(set(record.file_keys)):
        raise ValueError("归档制品名称重复")
    if record.capture_sha256 and (record.kind == "batch" or "pcap" not in record.file_keys):
        raise ValueError("抓包摘要缺少对应的单文件制品")
    if record.config_only and (record.kind != "generate" or record.status != "success"
                               or record.file_keys != ["config"] or record.capture_sha256 is not None):
        raise ValueError("仅保留配置的记录只适用于成功的单次生成任务")
    source_data = _archived_upload(archive, record)
    task["sensitive_categories"] = sensitive_categories(encode(record.input_snapshot).encode())
    if record.kind == "validate" and record.random_seed is not None:
        raise ValueError("验证任务不应包含生成种子")
    expected = generation_snapshot(task) if record.kind == "generate" else None
    for key in record.file_keys:
        data = archive.read(_member(record.id, key))
        if key == "config" and json.loads(data) != record.input_snapshot:
            raise ValueError("配置文件与任务快照不一致")
        if key == "pcap":
            digest = hashlib.sha256(data).hexdigest()
            if len(data) > MAX_CAPTURE_SIZE or (record.capture_sha256 and record.capture_sha256 != digest):
                raise ValueError("归档抓包超出大小限制或与原始摘要不一致")
            if not record.capture_sha256 and expected is not None and original_digest(expected) != digest:
                raise ValueError("旧版抓包与生成配置不符")
            task["capture_sha256"] = digest
        if key == "pcap" and record.kind == "validate":
            if len(data) != record.input_snapshot.get("size") or (source_data is not None and data != source_data):
                raise ValueError("验证任务的下载文件与原始上传不一致")
        name = {"pcap": f"capture-{task_id[:8]}.pcap", "zip": "batch.zip", "markdown": "report.md"}
        if key == "pcap" and data.startswith(PCAPNG):
            name["pcap"] += "ng"
        path = folder / name.get(key, key + EXTENSIONS[key])
        atomic_bytes(path, data)
        store.link_file(task, key, path.name)
    if source_data is not None:
        atomic_bytes(folder / record.source_file, source_data)
    if record.kind == "batch":
        _check_batch(task, folder)
        if task["items"]:
            task.update(coverage(task["items"]))
    elif "pcap" in task["files"]:
        if record.kind == "generate" and record.status != "success":
            raise ValueError("失败的生成任务不得发布文件")
        path = folder / task["files"]["pcap"]
        report = validate_pcap(path, expected=expected)
        if record.status == "success" and not report["passed"]:
            raise ValueError("导入制品重新校验失败")
        if "classic" in task["files"]:
            if report["format"] != "pcapng" or (folder / task["files"]["classic"]).read_bytes() != classic_bytes(path):
                raise ValueError("经典 PCAP 与上传文件不一致")
            report["classic_available"] = True
        write_report(folder, report)
        atomic_bytes(folder / "report.md", report_markdown(report).encode())
        store.link_file(task, "report", "report.json")
        store.link_file(task, "markdown", "report.md")
        task.update(packet_count=report["packet_count"],
                    wire_status=report["wire_status"], semantic_status=report["semantic_status"],
                    sensitive_categories=sorted(set(task["sensitive_categories"]) | set(report["sensitive_categories"])),
                    validation_status=report["status"], filename=path.name)
    elif record.status == "success" and not record.config_only:
        raise ValueError("成功任务缺少 PCAP 文件")
    elif "report" in task["files"]:
        report = _json(archive, _member(record.id, "report"))
        if (report.get("passed") is not False or not isinstance(report.get("packets"), list)
                or not isinstance(report.get("checks"), list) or not isinstance(report.get("counts"), dict)):
            raise ValueError("归档失败报告格式错误")
        task.update(validation_status="failed")
    return task


def import_project(store: Store, data: bytes) -> dict:
    store.initialize()
    created = []
    committed = False
    try:
        with ZipFile(io.BytesIO(data)) as archive:
            _check_archive(archive)
            values = _json(archive, "project.json")
            if values.get("format_version") != 1:
                raise ValueError("不支持此项目归档版本")
            fields = {key: val for key, val in values.items() if key in Project.model_fields}
            project = project_record(Project.model_validate(fields).model_dump(mode="json"))
            templates, tasks, remap = [], [], {}
            for name in archive.namelist():
                match = re.fullmatch(r"templates/([a-f0-9]{32})\.json", name)
                if match:
                    source = _json(archive, name)
                    version = source.get("version", "1.0")
                    if not re.fullmatch(r"1\.[0-9]{1,10}", version):
                        raise ValueError("模板版本无效")
                    template = make_template(custom_template(source, project["id"]), workspace=store.root,
                                             version=version)
                    templates.append(template)
                    remap[match[1]] = template["id"]
            for name in archive.namelist():
                if re.fullmatch(r"(scenarios|batch_jobs)/[a-f0-9]{32}\.json", name):
                    record = ArchivedTask.model_validate(_json(archive, name))
                    if not name.endswith(f"/{record.id}.json"):
                        raise ValueError("任务标识和文件名不匹配")
                    tasks.append(_restore_task(archive, store, record, project["id"], remap, created))
        store.import_records(project, templates, tasks)
        committed = True
        return project
    except (BadZipFile, zlib.error, KeyError, ValueError, TypeError, AttributeError,
            NotImplementedError, RecursionError, EOFError) as exc:
        raise APIError(422, "INVALID_ARCHIVE", "项目归档无效、缺失文件或重新验证失败") from exc
    finally:
        if not committed:
            for folder in created:
                shutil.rmtree(folder, ignore_errors=True)
