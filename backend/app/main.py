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

from fastapi import APIRouter, FastAPI, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError
from starlette.exceptions import HTTPException

from pcap_validation import MAX_CAPTURE_SIZE, tshark_info

from . import VERSION
from .schemas import Project, Scenario, Template, input_issue
from .services.captures import generate, preview, validate_upload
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
    "markdown": "text/markdown",
}


def error(status: int, code: str, message: str, details=None) -> JSONResponse:
    return JSONResponse({"code": code, "message": message, "details": details}, status_code=status)


def _request_limit(path: str) -> int:
    if path == "/api/projects/import":
        return MAX_ARCHIVE + MIB
    if path == "/api/validate" or path.startswith("/api/batches"):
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
        return error(500, "IO_ERROR", "本地存储操作失败，请检查数据目录和可用空间")


def _project_routes(api: APIRouter, store: Store) -> None:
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
        store.delete_project(project_id)
        return {"deleted": project_id}

    @api.post("/projects/{project_id}/copy")
    def duplicate_project(project_id: str):
        return copy_project(store, project_id)

    @api.get("/projects/{project_id}/export")
    def download_project(project_id: str):
        data = export_project(store, project_id)
        return Response(data, media_type="application/zip", headers={
            "Content-Disposition": f'attachment; filename="project-{project_id}.zip"'})


def _template_routes(api: APIRouter, store: Store) -> None:
    @api.get("/templates")
    def templates(project_id: str = "default"):
        return store.list_templates(project_id)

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


def _task_routes(api: APIRouter, store: Store) -> None:
    slots = threading.BoundedSemaphore(4)

    @api.post("/preview")
    def preview_capture(body: Scenario):
        with slots:
            return preview(store, body)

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

    @api.get("/tasks/{task_id}")
    def task(task_id: str):
        return public_task(store.get_task(task_id))

    @api.get("/tasks/{task_id}/files/{key}")
    def download(task_id: str, key: str):
        task = store.get_task(task_id, include_report=False)
        path = store.download_path(task, key)
        filename = path.name if key == "pcap" else f"{path.stem}-{task_id[:8]}{path.suffix}"
        return FileResponse(path, filename=filename, media_type=MIME.get(key, "application/octet-stream"))


def create_app(data_dir: Path | None = None) -> FastAPI:
    store = Store(data_dir or Path(os.environ.get("TXT2PCAP_DATA", BACKEND / "data")))

    @asynccontextmanager
    async def lifespan(_app):
        store.initialize()
        try:
            yield
        finally:
            if shutdown:
                shutdown()

    app = FastAPI(title="Txt2Pcap Studio", version=VERSION, lifespan=lifespan)
    app.state.store = store
    app.add_middleware(LocalRequests)
    _errors(app)
    api = APIRouter(prefix="/api")

    @api.get("/health")
    def health():
        return {"status": "ok", "version": VERSION, "tshark": tshark_info()}

    _project_routes(api, store)
    _template_routes(api, store)
    _task_routes(api, store)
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
