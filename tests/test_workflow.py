import json
import re
import pytest
import httpx
from fastapi.testclient import TestClient

def test_queue_is_bounded_and_claim_frees_waiting_slot(tmp_path):
    from reporisk.storage import Store, QueueFull
    store = Store(tmp_path / "db.sqlite")
    req = {"repository_url": "https://github.com/a/b", "provider": "ollama"}
    for _ in range(3):
        store.create_scan(req)
    with pytest.raises(QueueFull):
        store.create_scan(req)
    job = store.claim()
    assert job["kind"] == "scan"
    store.create_scan(req)
    assert len(store.list_scans()) == 4

def test_requirements_projection_preserves_only_exact_registry_versions():
    from reporisk.github import pinned_requirements
    original = b"# input validation case\nhttpx==0.28.1\n-r ../outside\n-e git+https://example.test/a\nfastapi>=0.1\n"
    projection, warnings = pinned_requirements(original)
    assert projection == b"httpx==0.28.1\n"
    assert len(warnings) == 3
    assert original.endswith(b"fastapi>=0.1\n")

async def test_github_rate_limit_and_size_cap():
    from reporisk.config import Settings
    from reporisk.github import GitHub
    settings = Settings(_env_file=None)
    gh = GitHub(settings)
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: httpx.Response(403, headers={"x-ratelimit-remaining": "0"}))) as client:
        with pytest.raises(ValueError, match="rate limit"):
            await gh.get(client, "/repos/a/b")
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: httpx.Response(200, content=b"x" * 20))) as client:
        with pytest.raises(ValueError, match="size limit"):
            await gh.get(client, "/repos/a/b", cap=10)

@pytest.mark.parametrize("tree,reason", [({"truncated":True,"tree":[]},"truncated"), ({"truncated":False,"tree":[{"path":"uv.lock","type":"blob","mode":"100644","size":5*1024*1024+1,"sha":"c"*40}]},"exceeds")])
async def test_github_incomplete_or_oversized_scope_fails(tmp_path, monkeypatch, tree, reason):
    from reporisk.github import GitHub
    from reporisk.config import Settings
    from reporisk.models import ScanRequest
    gh = GitHub(Settings(_env_file=None))
    async def get(client, path, **kwargs):
        if "/commits/" in path: return {"sha":"a"*40,"commit":{"tree":{"sha":"b"*40}}}
        if "/git/trees/" in path: return tree
        return {"private":False,"default_branch":"main"}
    monkeypatch.setattr(gh, "get", get)
    async def stage(value): pass
    with pytest.raises(ValueError, match=reason):
        await gh.acquire(ScanRequest(repository_url="https://github.com/a/b"),tmp_path,stage)

def test_api_csrf_history_and_exports(tmp_path, monkeypatch):
    from reporisk.config import Settings
    from reporisk.app import create_app
    from reporisk.worker import Worker
    monkeypatch.setattr(Worker, "start", lambda self: None)
    settings = Settings(data_dir=tmp_path, _env_file=None)
    with TestClient(create_app(settings), base_url="http://127.0.0.1:8765") as client:
        page = client.get("/")
        assert page.status_code == 200
        assert "httponly" in page.headers["set-cookie"].lower()
        token = re.search(r'name="csrf-token" content="([^"]+)"', page.text)[1]
        req = {"repository_url": "https://github.com/a/b", "provider": "ollama"}
        assert client.post("/api/scans", json=req).status_code == 403
        assert client.post("/api/scans", json=req, headers=[(b"Origin",b"http://127.0.0.1:8765"),(b"X-CSRF-Token",b"\xe9")]).status_code == 403
        headers = {"X-CSRF-Token": token, "Origin": "http://127.0.0.1:8765"}
        assert client.post("/api/scans", json=req, headers={**headers, "Origin": "https://evil.test"}).status_code == 403
        assert client.get("/", headers={"Host": "evil.test"}).status_code == 400
        response = client.post("/api/scans", json=req, headers=headers)
        assert response.status_code == 202
        scan_id = response.json()["id"]
        assert client.get("/api/scans").json()[0]["id"] == scan_id
        assert client.get(f"/scans/{scan_id}").status_code == 200
        for format in ["html", "json", "markdown"]:
            report = client.get(f"/api/scans/{scan_id}/report?format={format}")
            assert report.status_code == 200
            assert "attachment" in report.headers["content-disposition"]
        assert client.get(f"/api/scans/{scan_id}/report?format=exe").status_code == 422
        assert client.post(f"/api/scans/{scan_id}/cancel", headers=headers).status_code == 200
        assert client.get(f"/api/scans/{scan_id}").json()["status"] == "cancelled"
        assert client.post(f"/api/scans/{scan_id}/retry", headers=headers).status_code == 202

async def test_failed_worker_preserves_evidence_and_marks_failed(tmp_path, monkeypatch):
    from reporisk.config import Settings
    from reporisk.storage import Store
    from reporisk.worker import Worker
    store = Store(tmp_path / "db.sqlite")
    row = store.create_scan({"repository_url": "https://github.com/a/b", "provider": "ollama"})
    worker = Worker(Settings(data_dir=tmp_path, _env_file=None), store)
    async def fail(*args):
        raise ValueError("Discovery failed")
    monkeypatch.setattr(worker.github, "acquire", fail)
    await worker.execute(store.claim())
    result = store.get(row["id"])
    assert result["status"] == "failed"
    assert result["error"] == "Discovery failed"
    assert result["findings"] == []
