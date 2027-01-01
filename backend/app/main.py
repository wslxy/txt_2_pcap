"""Run with python -m uvicorn backend.app.main:app --host 127.0.0.1."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import asynccontextmanager
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, FastAPI, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError
from starlette.exceptions import HTTPException

from pcap_validation import MAX_CAPTURE_SIZE, tshark_info

from . import VERSION
from .migrations import SCHEMA_VERSION
from .schemas import Cleanup, Project, Scenario, Template, input_issue
from .services.capture_io import capture_response, verified_artifact
from .services.captures import generate, preview, validate_upload
from .services.analysis import register_analysis
from .services.sharing import register_sharing
from .services.drafts import register_drafts
from .services.export_parts import register_exports
from .services.history import register_history
from .services.rebuild import register_rebuild
from .services.inspection import register_inspection
from .services.subsets import register_subsets
from .services.jobs import CaptureJobs
from .services.previews import PreviewCache
from .services.reports import packet_page, timeline
from .services.projects import MAX_ARCHIVE, copy_project, export_project, import_project
from .store import APIError, Store, encode, public_task
from .templates import custom_template, make_template

BACKEND = Path(__file__).resolve().parents[1]
FRONTEND = BACKEND.parent / "frontend" / "dist"
MIB = 1024 * 1024
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "testserver"}
MIME = {
    "pcap": "application/vnd.tcpdump.pcap", "zip": "application/zip",
    "report": "application/json", "manifest": "application/json", "config": "application/json",
    "markdown": "text/markdown", "classic": "application/vnd.tcpdump.pcap",
}


def error(status: int, code: str, message: str, details=None) -> JSONResponse:
    return JSONResponse({"code": code, "message": message, "details": details}, status_code=status)


def _request_limit(path: str) -> int:
    if path == "/api/analysis/search":
        return 12 * 1024
    if path.startswith("/api/tasks/") and path.endswith("/subset"):
        return 64 * 1024
    if path == "/api/projects/import":
        return MAX_ARCHIVE + MIB
    if path in {"/api/validate", "/api/jobs/validate", "/api/inspect"} or path.startswith("/api/batches"):
        return MAX_CAPTURE_SIZE + MIB
    return 4 * MIB


class LocalRequests:
    """Reject cross-site writes and oversized bodies before parsing uploads."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        request = Request(scope)
        origin = request.headers.get("origin")
        limit = _request_limit(scope["path"].rstrip("/"))
        try:
            allowed = request.url.hostname in LOCAL_HOSTS and (not origin or urlsplit(origin).hostname in LOCAL_HOSTS)
            if request.client and request.client.host != "testclient":
                allowed = allowed and ip_address(request.client.host).is_loopback
            size = int(request.headers.get("content-length", 0))
        except ValueError:
            return await error(400, "BAD_REQUEST", "请求头无效")(scope, receive, send)
        if not allowed:
            return await error(403, "LOCAL_ONLY", "请使用本机地址访问")(scope, receive, send)
        if size > limit:
            return await error(413, "INPUT_TOO_LARGE", "请求超过此接口的大小上限")(scope, receive, send)
        received = 0

        async def bounded():
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > limit:
                raise HTTPException(413, "请求超过此接口的大小上限")
            return message

        async def no_cache(message):
            if message["type"] == "http.response.start" and scope["path"].startswith("/api/"):
                message["headers"].extend([(b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff")])
            await send(message)

        return await self.app(scope, bounded, no_cache)


def _upload(file: UploadFile, limit: int) -> bytes:
    data = file.file.read(limit + 1)
    if len(data) > limit:
        raise APIError(413, "FILE_TOO_LARGE", f"文件大小上限为 {limit // MIB} MiB")
    return data


def _errors(app: FastAPI) -> None:
    @app.exception_handler(APIError)
    async def business_error(_request, exc):
        return error(exc.status_code, exc.code, exc.message, exc.details)

    @app.exception_handler(HTTPException)
    async def http_error(_request, exc):
        return error(exc.status_code, f"HTTP_{exc.status_code}", str(exc.detail))

    @app.exception_handler(ValidationError)
    @app.exception_handler(RequestValidationError)
    async def input_error(_request, exc):
        issues = [input_issue(issue) for issue in exc.errors()[:100]]
        first = issues[0]
        return error(422, "INVALID_INPUT", f"{first['field']} {first['message']}".strip(), issues)

    @app.exception_handler(ValueError)
    async def value_error(_request, exc):
        return error(422, "INVALID_SCENARIO", str(exc)[:500])

    @app.exception_handler(OSError)
    @app.exception_handler(sqlite3.Error)
    async def io_error(_request, exc):
        if (getattr(exc, "sqlite_errorcode", 0) & 255) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            return error(503, "DATABASE_BUSY", "数据库正在写入，请稍后重试")
        return error(500, "IO_ERROR", "本地存储操作失败，请检查数据目录和可用空间")


def _project_routes(api: APIRouter, store: Store, previews: PreviewCache) -> None:
    @api.get("/projects")
    def projects():
        return store.list_projects()

    @api.post("/projects")
    def new_project(body: Project):
        return store.create_project(body.model_dump(mode="json"))

    @api.post("/projects/import")
    def upload_project(file: UploadFile):
        return import_project(store, _upload(file, MAX_ARCHIVE))

    @api.get("/projects/{project_id}")
    def project(project_id: str):
        return store.get_project(project_id)

    @api.put("/projects/{project_id}")
    def edit_project(project_id: str, body: Project):
        return store.update_project(project_id, body.model_dump(mode="json", exclude_unset=True))

    @api.delete("/projects/{project_id}")
    def remove_project(project_id: str):
        with store.file_lock:
            store.delete_project(project_id)
            previews.clear(project_id)
        return {"deleted": project_id}

    @api.post("/projects/{project_id}/copy")
    def duplicate_project(project_id: str):
        return copy_project(store, project_id)

    @api.post("/projects/{project_id}/cleanup")
    def cleanup(project_id: str, body: Cleanup):
        return store.cleanup(project_id, body.days, body.confirmed_ids)

    @api.get("/projects/{project_id}/export")
    def download_project(project_id: str):
        with store.file_lock:
            data = export_project(store, project_id)
        return Response(data, media_type="application/zip", headers={
            "Content-Disposition": f'attachment; filename="project-{project_id}.zip"'})


def _template_routes(api: APIRouter, store: Store) -> None:
    @api.get("/templates")
    def templates(project_id: str = "default", compact: bool = False):
        return store.list_templates(project_id, compact=compact)

    @api.post("/templates")
    def create_template(body: Template):
        return store.save_template(make_template(body, workspace=store.root))

    @api.post("/templates/import")
    def import_template(file: UploadFile, project_id: str = "default"):
        try:
            data = json.loads(_upload(file, 3 * MIB))
            if not isinstance(data, dict):
                raise ValueError
        except (ValueError, RecursionError) as exc:
            raise APIError(422, "INVALID_TEMPLATE", "请上传有效的 JSON 模板") from exc
        return store.save_template(make_template(custom_template(data, project_id), workspace=store.root))

    @api.get("/templates/{template_id}")
    def template(template_id: str, project_id: str = "default"):
        return store.get_template(template_id, project_id)

    @api.put("/templates/{template_id}")
    def edit_template(template_id: str, body: Template):
        current = store.get_template(template_id, body.project_id)
        if current["builtin"]:
            raise APIError(409, "BUILTIN_TEMPLATE", "请复制内置模板后编辑")
        template = make_template(body, workspace=store.root, template_id=template_id)
        return store.save_template(template, create=False)

    @api.delete("/templates/{template_id}")
    def remove_template(template_id: str):
        store.delete_template(template_id)
        return {"deleted": template_id}

    @api.post("/templates/{template_id}/copy")
    def duplicate_template(template_id: str, project_id: str = "default"):
        source = store.get_template(template_id, project_id)
        source["name"] = source["name"][:115] + " 副本"
        return store.save_template(make_template(custom_template(source, project_id), workspace=store.root))

    @api.get("/templates/{template_id}/export")
    def download_template(template_id: str, project_id: str = "default"):
        data = store.get_template(template_id, project_id)
        return Response(encode(data), media_type="application/json", headers={
            "Content-Disposition": f'attachment; filename="template-{template_id}.json"'})


def _task_routes(api: APIRouter, store: Store, jobs: CaptureJobs, previews: PreviewCache) -> None:
    slots = threading.BoundedSemaphore(4)

    @api.post("/jobs", status_code=202)
    def enqueue_capture(body: Scenario):
        return jobs.generate(body)

    @api.post("/jobs/validate", status_code=202)
    def enqueue_validation(file: UploadFile, project_id: str = "default", tshark: bool = False):
        return jobs.validate(project_id, file.filename or "", _upload(file, MAX_CAPTURE_SIZE), tshark)

    @api.post("/jobs/{task_id}/cancel")
    def cancel_job(task_id: str):
        return jobs.cancel(task_id)

    @api.post("/jobs/{task_id}/retry", status_code=202)
    def retry_job(task_id: str):
        return jobs.retry(task_id)

    @api.post("/preview")
    def preview_capture(body: Scenario, compact: bool = False):
        with slots:
            return preview(store, body, cache=previews if compact else None)

    @api.get("/preview/{preview_id}/packets/{index}")
    def preview_packet(preview_id: str, index: int):
        return previews.packet(preview_id, index)

    @api.post("/generate")
    def generate_capture(body: Scenario):
        with slots:
            return generate(store, body)

    @api.post("/validate")
    def validate_capture(file: UploadFile, project_id: str = "default", tshark: bool = False):
        with slots:
            return validate_upload(store, project_id, file.filename or "", _upload(file, MAX_CAPTURE_SIZE), tshark)

    @api.get("/tasks")
    def tasks(project_id: str | None = None):
        return store.list_tasks(project_id)

    @api.get("/jobs/{task_id}")
    @api.get("/tasks/{task_id}")
    def task(task_id: str, compact: bool = False, summary: bool = False):
        if summary:
            return store.task_summary(task_id)
        task = store.get_task(task_id, include_report=not compact)
        if compact and task["kind"] != "batch" and "report" in task["files"]:
            data = timeline(store, task)
            task.update(packets=data["rows"], report=data["report"], compact=True)
        return public_task(task)

    @api.get("/tasks/{task_id}/report")
    def report(task_id: str):
        task = store.get_task(task_id, include_report=False)
        if task["kind"] == "batch":
            return json.loads(store.download_path(task, 'report').read_bytes())
        return timeline(store, task)["report"]

    @api.get("/tasks/{task_id}/logs")
    def logs(task_id: str):
        return store.get_task(task_id, include_report=False)["logs"]

    @api.get("/tasks/{task_id}/packets")
    def packets(task_id: str, offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=100)):
        task = store.get_task(task_id, include_report=False)
        if task["kind"] == "batch":
            raise APIError(404, "USE_BATCH_ITEM", "请选择单条批量记录")
        return packet_page(store, task, offset, limit)

    @api.get("/tasks/{task_id}/packets/{index}")
    def packet(task_id: str, index: int):
        if index < 1 or not (page := packets(task_id, index - 1, 1)["packets"]):
            raise APIError(404, "PACKET_NOT_FOUND", "数据包不存在")
        return page[0]

    def hold_download(task_id: str):
        with store.hold_files(task_id):
            yield

    @api.get("/tasks/{task_id}/files/{key}", dependencies=[Depends(hold_download)])
    def download(task_id: str, key: str, request: Request):
        task = store.get_task(task_id, include_report=False)
        path = store.download_path(task, key)
        filename = path.name if key == "pcap" else f"{path.stem}-{task_id[:8]}{path.suffix}"
        mime = "application/x-pcapng" if path.suffix == ".pcapng" else MIME.get(key, "application/octet-stream")
        response = FileResponse(path, filename=filename, media_type=mime)
        if key not in {"pcap", "classic"}:
            return response
        data, digest = verified_artifact(store, task, key)
        return capture_response(request, response, data, digest)


def create_app(data_dir: Path | None = None) -> FastAPI:
    store = Store(data_dir or Path(os.environ.get("TXT2PCAP_DATA", BACKEND / "data")))
    jobs = CaptureJobs(store)
    previews = PreviewCache()

    @asynccontextmanager
    async def lifespan(_app):
        store.initialize()
        try:
            yield
        finally:
            previews.clear()
            jobs.shutdown()
            if shutdown:
                shutdown()

    app = FastAPI(title="Txt2Pcap Studio", version=VERSION, lifespan=lifespan)
    app.state.store = store
    app.state.jobs = jobs
    app.state.previews = previews
    app.add_middleware(LocalRequests)
    _errors(app)
    api = APIRouter(prefix="/api")

    @api.get("/health")
    def health():
        return {"status": "ok", "version": VERSION, "tshark": tshark_info()}

    @api.get("/ready")
    def ready():
        evidence = store.readiness()
        evidence["queue"] = app.state.batch_queue.stats()
        evidence["jobs"] = jobs.stats()
        evidence["frontend_built"] = (FRONTEND / "index.html").is_file()
        queues_open = evidence["queue"]["open"] and evidence["jobs"]["open"]
        evidence["ready"] = evidence["ready"] and queues_open
        if (queues_open and evidence["database"] and evidence["schema_version"] == SCHEMA_VERSION
                and evidence["artifacts_writable"] and evidence["free_bytes"] is not None
                and evidence["free_bytes"] <= evidence["reserve_bytes"]):
            evidence.update(code="LOW_DISK_SPACE", message="磁盘可用空间不足，已暂停接收新任务。")
        status_code = 200 if evidence["ready"] else 503
        return JSONResponse({"status": "ready" if evidence["ready"] else "not_ready", **evidence}, status_code=status_code)

    _project_routes(api, store, previews)
    _template_routes(api, store)
    _task_routes(api, store, jobs, previews)
    register_analysis(api, store)
    register_sharing(api, store)
    register_drafts(api, store)
    register_exports(api, store)
    register_history(api, store)
    register_rebuild(api, store)
    register_inspection(api, store)
    register_subsets(api, store)
    app.include_router(api)
    from backend.batches import register_batches

    shutdown = register_batches(app, store)
    app.mount("/assets", StaticFiles(directory=FRONTEND / "assets", check_dir=False), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        if path == "api" or path.startswith("api/"):
            raise APIError(404, "NOT_FOUND", "接口不存在")
        index = FRONTEND / "index.html"
        if not index.is_file():
            raise APIError(503, "UI_NOT_BUILT", "请先在 frontend 目录构建页面，API 文档见 /docs")
        return FileResponse(index, headers={"Cache-Control": "no-cache"})

    return app


app = create_app()
