from concurrent.futures import ThreadPoolExecutor

import pytest

from backend.app.store import APIError, Store, checked_path


def test_concurrent_names_and_interrupt_recovery(tmp_path):
    store = Store(tmp_path)

    def create(index):
        task = store.new_task("batch", "default", "相同名称", {"seed": index}, index, status="queued")
        task_id = task["id"]
        store.save_json(task_id, "manifest.json", {"number": index})
        store.add_file(task_id, "manifest", "manifest.json")
        if index % 2:
            store.update_task(task_id, status="cancelled")
        return task_id

    with ThreadPoolExecutor(max_workers=4) as pool:
        ids = list(pool.map(create, range(10)))
    assert len(set(ids)) == 10
    assert len({store.get_task(key)["downloads"]["manifest"] for key in ids}) == 10
    resumed = Store(tmp_path)
    for index, task_id in enumerate(ids):
        task = resumed.get_task(task_id)
        assert task["status"] == ("cancelled" if index % 2 else "failed")
        assert task["error_code"] == (None if index % 2 else "INTERRUPTED")
        assert task["finished_at"]
        assert task["input_snapshot"] == {"seed": index}
        assert resumed.download_path(task, "manifest").read_text() == '{"number":%d}' % index


@pytest.mark.parametrize("unsafe", ["../x", "/home", "..\\x", "C:/x", "dir/a/../b", "x:stream"])
def test_artifacts_cannot_escape(tmp_path, unsafe):
    with pytest.raises(APIError, match="文件"):
        checked_path(tmp_path, unsafe)


def test_running_project_cannot_be_deleted(tmp_path):
    store = Store(tmp_path)
    project = store.create_project({"name": "测试"})
    task_id = store.new_task("batch", project["id"], "运行中", {}, status="paused")["id"]
    with pytest.raises(APIError) as err:
        store.delete_project(project["id"])
    assert err.value.code == "PROJECT_BUSY"
    store.update_task(task_id, status="cancelled")
    store.delete_project(project["id"])
    assert not store.task_dir(task_id).exists()
    with pytest.raises(APIError):
        store.get_task(task_id)


def test_readiness_reports_schema_and_writable_artifacts(tmp_path):
    store = Store(tmp_path)
    ready = store.readiness()
    assert ready["ready"] is True
    assert ready["database"] is True
    assert ready["artifacts_writable"] is True
    assert ready["schema_version"] == 2
