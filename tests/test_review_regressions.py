"""Independent-review regressions. Synthetic negative cases are not live evidence."""
import asyncio
import pytest

@pytest.mark.parametrize("path", ["a./uv.lock", "a /uv.lock", "CON/uv.lock", "aux.txt/uv.lock", "a?/uv.lock"])
def test_windows_ambiguous_paths_are_rejected(path):
    from reporisk.github import safe_path
    with pytest.raises(ValueError): safe_path(path)

def test_case_colliding_destinations_are_rejected():
    from reporisk.github import validate_destinations
    with pytest.raises(ValueError, match="collision"):
        validate_destinations([{"path":"a/uv.lock"}, {"path":"A/uv.lock"}])

def test_bad_cvss_falls_back_to_unknown_or_published_label():
    from reporisk.scanner import severity
    bad = {"id":"review-negative", "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/INVALID"}]}
    assert severity([bad])[0] == "Unknown"
    bad["database_specific"] = {"severity":"HIGH"}
    assert severity([bad])[0] == "High"

async def test_cancel_active_brief_preserves_other_cancelled_briefs(tmp_path, monkeypatch):
    from reporisk.storage import Store
    from reporisk.worker import Worker
    from reporisk.config import Settings
    store = Store(tmp_path / "history.db")
    r = store.create_scan({"repository_url":"https://github.com/a/b", "provider":"ollama"})
    store.finish_job(store.claim()["id"])
    r["status"] = "completed"
    r["findings"] = [{"id":k,"brief_status":"pending","brief":None,"brief_error":None} for k in ["a","b"]]
    store.save(r)
    store.enqueue_brief(r["id"], "a")
    store.enqueue_brief(r["id"], "b")
    worker = Worker(Settings(data_dir=tmp_path, _env_file=None), store)
    started = asyncio.Event()
    async def wait_for_cancel(*args):
        started.set()
        await asyncio.sleep(100)
    monkeypatch.setattr(worker.ai, "generate", wait_for_cancel)
    task = asyncio.create_task(worker.execute(store.claim()))
    await started.wait()
    worker.cancel(r["id"])
    await task
    assert [f["brief_status"] for f in store.get(r["id"])["findings"]] == ["unavailable","unavailable"]

async def test_submodule_exclusion_is_visible(tmp_path, monkeypatch):
    from reporisk.github import GitHub
    from reporisk.config import Settings
    from reporisk.models import ScanRequest
    gh = GitHub(Settings(_env_file=None))
    async def get(client, path, **kwargs):
        if "/commits/" in path:
            return {"sha":"a"*40,"commit":{"tree":{"sha":"b"*40}}}
        if "/git/trees/" in path:
            return {"truncated":False,"tree":[{"path":"vendor/library","type":"commit","mode":"160000","sha":"c"*40}]}
        return {"private":False,"default_branch":"main"}
    monkeypatch.setattr(gh, "get", get)
    async def stage(*args): pass
    with pytest.raises(ValueError, match="submodule"):
        await gh.acquire(ScanRequest(repository_url="https://github.com/a/b"), tmp_path, stage)

def test_history_preserves_summary_without_full_evidence(tmp_path, monkeypatch):
    from reporisk.storage import Store
    store = Store(tmp_path / "history.db")
    r = store.create_scan({"repository_url":"https://github.com/a/b", "provider":"ollama"})
    r["findings"] = [{"id":"x","large_advisory":"a"*1000000}]
    store.save(r)
    from reporisk import storage
    real_loads = storage.json.loads
    def bounded_loads(value):
        assert len(value) < 100000, "History should not deserialize complete large advisory reports"
        return real_loads(value)
    monkeypatch.setattr(storage.json, "loads", bounded_loads)
    summary = store.list_scans()[0]
    assert summary["id"] == r["id"]
    assert "findings" not in summary
