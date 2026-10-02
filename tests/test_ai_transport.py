"""Simulated provider protocol/negative responses, distinct from real provider acceptance."""
import json
import httpx
import pytest

def finding():
    return {"package":"dep", "version":"1", "ecosystem":"PyPI", "sources":["uv.lock"], "fixed_versions":[], "advisories":[{"id":"OSV-1","summary":"Protocol test"}]}

async def test_malformed_brief_retries_once_without_fallback(monkeypatch):
    from reporisk import ai
    from reporisk.config import Settings
    real_client = httpx.AsyncClient
    calls = []
    def handle(request):
        calls.append(str(request.url))
        return httpx.Response(200, json={"choices":[{"message":{"content":"invalid json"}}]})
    monkeypatch.setattr(ai.httpx, "AsyncClient", lambda **kwargs: real_client(transport=httpx.MockTransport(handle)))
    settings = Settings(hosted_base_url="https://api.example.test/v1", hosted_model="model", hosted_api_key="secret", _env_file=None)
    with pytest.raises(ValueError, match="twice"):
        await ai.AI(settings).generate(finding(), "hosted")
    assert calls == ["https://api.example.test/v1/chat/completions"] * 2

async def test_provider_error_redacts_response_body(monkeypatch):
    from reporisk import ai
    from reporisk.config import Settings
    real_client = httpx.AsyncClient
    monkeypatch.setattr(ai.httpx, "AsyncClient", lambda **kwargs: real_client(transport=httpx.MockTransport(lambda request: httpx.Response(401, text="secret-key leaked by provider"))))
    settings = Settings(hosted_base_url="https://api.example.test/v1", hosted_model="model", hosted_api_key="secret-key", _env_file=None)
    with pytest.raises(ValueError) as exc:
        await ai.AI(settings).generate(finding(), "hosted")
    assert "secret-key" not in str(exc.value)
    assert "401" in str(exc.value)

async def test_reasoning_without_final_content_is_bounded_and_clear(monkeypatch):
    from reporisk import ai
    from reporisk.config import Settings
    real_client = httpx.AsyncClient
    budgets = []
    def handle(request):
        budgets.append(json.loads(request.content)["max_tokens"])
        return httpx.Response(200, json={"choices":[{"finish_reason":"length","message":{"content":None}}]})
    monkeypatch.setattr(ai.httpx, "AsyncClient", lambda **kwargs: real_client(transport=httpx.MockTransport(handle)))
    settings = Settings(hosted_base_url="https://api.example.test/v1", hosted_model="model", hosted_api_key="secret", _env_file=None)
    with pytest.raises(ValueError, match="twice"):
        await ai.AI(settings).generate(finding(), "hosted")
    assert budgets == [4096, 4096]

async def test_ai_network_timeout_does_not_fallback(monkeypatch):
    from reporisk import ai
    from reporisk.config import Settings
    real_client, requests = httpx.AsyncClient, []
    def fail(request):
        requests.append(str(request.url))
        raise httpx.ReadTimeout("Simulated deadline")
    monkeypatch.setattr(ai.httpx, "AsyncClient", lambda **kwargs: real_client(transport=httpx.MockTransport(fail)))
    settings = Settings(hosted_base_url="https://api.example.test/v1", hosted_model="model", hosted_api_key="secret", _env_file=None)
    with pytest.raises(ValueError, match="no alternate provider"):
        await ai.AI(settings).generate(finding(), "hosted")
    assert requests == ["https://api.example.test/v1/chat/completions"]
