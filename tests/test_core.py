import pytest
import json
from pathlib import Path

def test_input_validation_and_provider_url():
    from reporisk.models import ScanRequest
    from reporisk.config import Settings
    r = ScanRequest(repository_url="https://github.com/langflow-ai/langflow", revision="main", subdirectory="src/frontend")
    assert r.slug == "langflow-ai/langflow"
    for url in ["https://evil.test/a/b", "https://user:secret@github.com/a/b", "http://github.com/a/b", "https://github.com/a/b/tree/main"]:
        with pytest.raises(ValueError):
            ScanRequest(repository_url=url)
    for path in ["../outside", "C:/Windows", "/etc", "a/../b", "a\\b"]:
        with pytest.raises(ValueError):
            ScanRequest(repository_url="https://github.com/a/b", subdirectory=path)
    s = Settings(hosted_base_url="https://api.example.test/v1", hosted_model="model", hosted_api_key="secret", _env_file=None)
    assert s.hosted_endpoint == "https://api.example.test/v1/chat/completions"
    assert "secret" not in str(s)

def test_real_alias_capture_deduplicates():
    from reporisk.scanner import normalize
    capture = Path(__file__).parent / "fixtures" / "real-alias-evidence.json"
    if not capture.exists():
        pytest.skip("Optional local scanner capture is excluded from publication")
    raw = json.loads(capture.read_text(encoding="utf-8"))
    result = normalize(raw)
    assert len(result["findings"]) == 1
    f = result["findings"][0]
    assert f["severity"] == "Critical"
    assert f["sources"] == [raw["results"][0]["source"]["path"]]
    assert len(f["advisories"]) == 2
    assert result["package_count"] == 1

def test_brief_rejects_unknown_citations_and_extra_facts():
    from reporisk.ai import validate_brief
    good = {"explanation": {"text": "Review this advisory", "evidence_ids": ["OSV-1"]}, "impact": [], "prerequisites": [], "review_questions": ["Is this used?"], "remediation": []}
    assert validate_brief(good, {"OSV-1"}).review_questions == ["Is this used?"]
    good["explanation"]["evidence_ids"] = ["invented"]
    with pytest.raises(ValueError):
        validate_brief(good, {"OSV-1"})
    good["explanation"]["evidence_ids"] = ["OSV-1"]
    good["fixed_version"] = "made-up"
    with pytest.raises(ValueError):
        validate_brief(good, {"OSV-1"})

def test_reports_escape_advisory_and_model_html():
    from reporisk.reports import render_export
    report = {"schema_version": 1, "id": "scan", "repository": "a/b", "commit": "a"*40, "status": "completed", "findings": [{"id": "f", "package": "<script>alert(1)</script>", "version": "1", "ecosystem": "npm", "severity": "Unknown", "sources": [], "advisories": [], "fixed_versions": [], "brief": None, "brief_status": "pending"}], "warnings": [], "files": []}
    html = render_export(report, "html")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert '"schema_version": 1' in render_export(report, "json")

def test_restart_interrupts_pending_jobs(tmp_path):
    from reporisk.storage import Store
    store = Store(tmp_path / "history.db")
    store.create_scan({"repository_url": "https://github.com/a/b", "provider": "ollama"})
    store.recover()
    assert store.list_scans()[0]["status"] == "interrupted"
