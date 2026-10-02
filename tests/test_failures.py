"""Simulated transport/process failures, never used as showcased scan evidence."""
import asyncio
import json
from types import SimpleNamespace
import pytest

@pytest.mark.parametrize("exit_code,message", [(128,"No packages found"),(127,"exit 127"),(129,"exit 129")])
async def test_scanner_failures_never_become_clean_results(tmp_path, monkeypatch, exit_code, message):
    from reporisk import scanner
    from reporisk.config import Settings
    (tmp_path / "inputs").mkdir()
    process = SimpleNamespace(returncode=exit_code, stdout=asyncio.StreamReader(), stderr=asyncio.StreamReader())
    process.stdout.feed_data(b"{}"); process.stdout.feed_eof()
    process.stderr.feed_eof()
    async def wait(): return exit_code
    process.wait = wait
    async def start(*args, **kwargs): return process
    async def version(*args): return "osv-scanner version: 2.6.0"
    monkeypatch.setattr(scanner.asyncio, "create_subprocess_exec", start)
    monkeypatch.setattr(scanner, "scanner_version", version)
    with pytest.raises(ValueError, match=message):
        await scanner.run_scanner(Settings(_env_file=None), tmp_path, [], asyncio.Event())

async def test_cancellation_stops_pending_operation():
    from reporisk.worker import cancellable
    from reporisk.scanner import ScanCancelled
    event, stopped = asyncio.Event(), asyncio.Event()
    async def pending():
        try:
            await asyncio.sleep(100)
        finally:
            stopped.set()
    task = asyncio.create_task(cancellable(pending(), event))
    await asyncio.sleep(0)
    event.set()
    with pytest.raises(ScanCancelled): await task
    assert stopped.is_set()

async def test_doctor_fails_when_selected_provider_unavailable(tmp_path, monkeypatch):
    from reporisk import cli
    from reporisk.config import Settings
    async def available(self):
        return [{"id":"ollama","available":False,"configured":True}]
    async def version(*args): return "osv-scanner version: 2.6.0"
    monkeypatch.setattr(cli.AI, "availability", available)
    monkeypatch.setattr(cli, "scanner_version", version)
    assert await cli.doctor(Settings(data_dir=tmp_path, _env_file=None)) == 1

def test_safe_links_and_secret_redaction():
    from reporisk.reports import safe_url
    from reporisk.config import Settings
    assert not safe_url("javascript:alert(1)")
    assert not safe_url("https://user:password@example.test")
    assert not safe_url("https://example.test/\n![tracker](https://evil.test/x)")
    settings = Settings(hosted_api_key="TOPSECRET", _env_file=None)
    assert "TOPSECRET" not in settings.redact("header TOPSECRET")

async def test_scanner_timeout_terminates_child(tmp_path, monkeypatch):
    from reporisk import scanner
    from reporisk.config import Settings
    (tmp_path / "inputs").mkdir()
    stopped = asyncio.Event()
    process = SimpleNamespace(returncode=None, stdout=asyncio.StreamReader(), stderr=asyncio.StreamReader())
    process.stdout.feed_eof(); process.stderr.feed_eof()
    async def wait():
        await stopped.wait()
        return process.returncode
    def kill():
        process.returncode = -9
        stopped.set()
    process.wait, process.kill = wait, kill
    async def start(*args, **kwargs): return process
    async def version(*args): return "osv-scanner version: 2.6.0"
    async def timeout(tasks, **kwargs): return set(), set(tasks)
    monkeypatch.setattr(scanner.asyncio, "create_subprocess_exec", start)
    monkeypatch.setattr(scanner, "scanner_version", version)
    monkeypatch.setattr(scanner.asyncio, "wait", timeout)
    with pytest.raises(ValueError, match="timed out"):
        await scanner.run_scanner(Settings(_env_file=None), tmp_path, [], asyncio.Event())
    assert process.returncode == -9
