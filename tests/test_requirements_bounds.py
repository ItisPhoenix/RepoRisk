"""Synthetic hostile inputs test safeguards, not showcase scan evidence."""
import pytest
from reporisk.github import pinned_requirements

def test_requirements_warning_amplification_is_bounded():
    with pytest.raises(ValueError, match="10,000"):
        pinned_requirements(b"a\n" * 25000)
    projection, warnings = pinned_requirements(b"a\n" * 1000 + b"requests==2.32.3\n")
    assert projection == b"requests==2.32.3\n"
    assert len(warnings) == 101
    assert "900 additional" in warnings[-1] and "total excluded: 1000" in warnings[-1]
    assert sum(map(len, warnings)) < 15000

def test_requirements_continuation_cannot_bypass_line_limit():
    with pytest.raises(ValueError, match="continuation"):
        pinned_requirements(("a" * 5000 + "\\\n" + "a" * 5000).encode())
    with pytest.raises(ValueError, match="8,192"):
        pinned_requirements(b"a" * 8193)
    assert pinned_requirements(b"# comment\nrequests==2.32.3 \\\n --hash=sha256:abc\n")[0] == b"requests==2.32.3\n"
    assert pinned_requirements(b"requests==2.32.3 \\\r --hash=sha256:abc\r")[0] == b"requests==2.32.3\n"

async def test_tree_warning_source_has_a_discovery_budget(tmp_path, monkeypatch):
    from reporisk.github import GitHub
    from reporisk.config import Settings
    from reporisk.models import ScanRequest
    gh = GitHub(Settings(_env_file=None))
    async def get(client, path, **kwargs):
        if '/commits/' in path:
            return {'sha':'a'*40,'commit':{'tree':{'sha':'b'*40}}}
        if '/git/trees/' in path:
            return {'truncated':False,'tree':[{'path':'link','type':'blob','mode':'120000'}]*10001}
        return {'private':False,'default_branch':'main'}
    monkeypatch.setattr(gh, 'get', get)
    async def stage(value): pass
    with pytest.raises(ValueError, match='10,000 tree entries'):
        await gh.acquire(ScanRequest(repository_url='https://github.com/a/b'),tmp_path,stage)
