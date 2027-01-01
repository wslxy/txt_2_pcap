"""Project-scoped size estimates and independently importable archives for selected tasks."""
from __future__ import annotations

from fastapi import APIRouter, Response
from pydantic import Field

from ..schemas import Name, RequestModel
from ..store import ACTIVE, APIError, Store, encode
from .projects import MAX_ARCHIVE, MAX_EXPANDED, MAX_ENTRIES, ArchivedTask, export_project


class Selection(RequestModel):
    task_ids: list[Name] = Field(min_length=1, max_length=4096)


def register_exports(api: APIRouter, store: Store):
    url = '/projects/{project_id}/export'

    @api.get(url + '/plan')
    def plan(project_id: str):
        with store.file_lock:
            project = store.get_project(project_id)
            tasks = store.list_tasks(project_id)
            templates = [t for t in store.list_templates(project_id) if not t['builtin']]
            size = len(encode({**project, 'format_version': 1}).encode()) + sum(len(encode(t).encode()) for t in templates)
            rows = []
            for summary in tasks:
                if summary['status'] in ACTIVE:
                    continue
                task = store.get_task(summary['id'], include_report=False)
                keys = list(task['files'])
                source = task['input_snapshot'].get('source_file') if task['kind']=='validate' else None
                info = ArchivedTask.model_validate({**task, 'file_keys':keys, 'source_file':source})
                content = sum(store.download_path(task,k).stat().st_size for k in keys)
                extra = task['input_snapshot'].get('source_size',0) if source else 0
                rows.append({'id':task['id'], 'name':task['name'], 'kind':task['kind'],
                             'entries':1+len(keys)+int(bool(source)),
                             'bytes':len(info.model_dump_json().encode())+content+extra})
            return {'tasks':rows, 'base_bytes':size, 'base_entries':6+len(templates),
                    'max_bytes':MAX_EXPANDED, 'max_zip':MAX_ARCHIVE, 'max_entries':MAX_ENTRIES}

    @api.post(url)
    def export_selection(project_id:str, body: Selection):
        with store.file_lock:
            data = export_project(store, project_id, set(body.task_ids))
        return Response(data, media_type='application/zip', headers={
            'Content-Disposition': f'attachment; filename="project-{project_id[:8]}-{body.task_ids[0][:8]}.zip"'})
