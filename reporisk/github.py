import asyncio
import base64
import hashlib
import json
import re
from pathlib import Path, PurePosixPath
from urllib.parse import quote
import httpx
from packaging.requirements import Requirement, InvalidRequirement

SUPPORTED = {"uv.lock", "poetry.lock", "requirements.txt", "package-lock.json"}
MAX_FILE = 5 * 1024 * 1024
MAX_TOTAL = 20 * 1024 * 1024
MAX_REQUIREMENT_LINES = 10000
MAX_REQUIREMENT_LINE_LENGTH = 8192
MAX_REQUIREMENT_WARNINGS = 100

def safe_path(path):
    p = PurePosixPath(path)
    if not path or p.is_absolute() or "\\" in path or ":" in path or any(x in {"", ".", ".."} for x in path.split("/")) or any(ord(c) < 32 for c in path):
        raise ValueError("Unsafe dependency-file path")
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1,10)), *(f"LPT{i}" for i in range(1,10))}
    if any(part.endswith((".", " ")) or part.split(".")[0].upper() in reserved or any(c in part for c in '<>"|?*') for part in p.parts):
        raise ValueError("Windows-ambiguous or reserved dependency-file path")
    return p

def validate_destinations(entries):
    seen = {}
    for entry in entries:
        path = safe_path(entry["path"])
        for i in range(1, len(path.parts) + 1):
            prefix = "/".join(path.parts[:i])
            key = prefix.casefold()
            if key in seen and seen[key] != prefix:
                raise ValueError("Case-insensitive dependency destination collision; select a smaller safe scope")
            seen[key] = prefix

def pinned_requirements(content):
    """Produce scanner-only pinned projection. Preserve original downloaded bytes elsewhere."""
    text = content.decode("utf-8-sig")
    physical_lines = text.splitlines()
    if len(physical_lines) > MAX_REQUIREMENT_LINES or any(len(line) > MAX_REQUIREMENT_LINE_LENGTH for line in physical_lines):
        raise ValueError("Requirements input exceeds 10,000 lines or 8,192 characters per line; select a smaller dependency scope")
    text = re.sub(r"\\(?:\r\n|\r|\n)", " ", text)
    output, warnings, excluded = [], [], 0
    for line_no, line in enumerate(text.splitlines(), 1):
        if len(line) > MAX_REQUIREMENT_LINE_LENGTH:
            raise ValueError("Requirements continuation exceeds 8,192 characters; coverage cannot be scanned safely")
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"\s+#.*$", "", line)
        line = re.sub(r"\s+--hash=\S+", "", line).strip()
        try:
            req = Requirement(line)
            pins = list(req.specifier)
            if req.url or len(pins) != 1 or pins[0].operator != "==" or "*" in pins[0].version:
                raise InvalidRequirement("Only exact registry versions")
        except InvalidRequirement:
            excluded += 1
            if len(warnings) < MAX_REQUIREMENT_WARNINGS:
                warnings.append(f"requirements.txt entry {line_no} excluded: not an exact registry version (includes/URLs/options are not followed)")
            continue
        output.append(str(req))
    if excluded > MAX_REQUIREMENT_WARNINGS:
        warnings.append(f"{excluded - MAX_REQUIREMENT_WARNINGS} additional excluded entries; individual warnings omitted (total excluded: {excluded})")
    return ("\n".join(output) + "\n").encode(), warnings

class GitHub:
    def __init__(self, settings, client=None):
        self.settings = settings
        self.client = client

    async def get(self, client, path, cap=10 * 1024 * 1024):
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "RepoRisk/0.1", "X-GitHub-Api-Version": "2022-11-28"}
        token = self.settings.github_token.get_secret_value()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        for attempt in range(3):
            try:
                async with client.stream("GET", "https://api.github.com" + path, headers=headers) as response:
                    if response.status_code in {429, 403} and (response.status_code == 429 or response.headers.get("x-ratelimit-remaining") == "0"):
                        raise ValueError("GitHub rate limit reached; configure GITHUB_TOKEN or retry after the displayed rate-limit reset")
                    if response.status_code == 404:
                        raise ValueError("Public repository, revision or dependency file not found")
                    if response.status_code >= 500 and attempt < 2:
                        await asyncio.sleep(attempt + 1)
                        continue
                    if response.status_code != 200:
                        raise ValueError(f"GitHub request failed (HTTP {response.status_code})")
                    data = bytearray()
                    async for chunk in response.aiter_bytes():
                        data.extend(chunk)
                        if len(data) > cap:
                            raise ValueError("GitHub response exceeded its size limit")
                    return json.loads(data)
            except httpx.RequestError:
                if attempt == 2:
                    raise ValueError("GitHub connection failed; check network access and retry") from None
                await asyncio.sleep(attempt + 1)

    async def acquire(self, request, directory, stage):
        directory = Path(directory)
        original, scan_dir = directory / "original", directory / "inputs"
        original.mkdir(parents=True, exist_ok=True)
        scan_dir.mkdir(parents=True, exist_ok=True)
        async with httpx.AsyncClient(timeout=httpx.Timeout(30, connect=5), follow_redirects=False, trust_env=False) as own:
            client = self.client or own
            await stage("resolving")
            prefix = "/repos/" + request.slug
            repo = await self.get(client, prefix)
            if repo.get("private") is not False:
                raise ValueError("Only public GitHub repositories are supported")
            revision = request.revision or repo["default_branch"]
            commit = await self.get(client, prefix + "/commits/" + quote(revision, safe=""))
            sha = commit["sha"]
            if not re.fullmatch(r"[0-9a-f]{40}", sha):
                raise ValueError("GitHub returned an invalid commit identity")
            tree_sha = commit["commit"]["tree"]["sha"]
            if request.subdirectory:
                for part in request.subdirectory.split("/"):
                    tree = await self.get(client, prefix + "/git/trees/" + tree_sha)
                    if tree.get("truncated"):
                        raise ValueError("GitHub directory discovery was truncated; scan a smaller repository")
                    found = next((e for e in tree.get("tree", []) if e["path"] == part and e["type"] == "tree"), None)
                    if not found:
                        raise ValueError("Selected subdirectory does not exist at this revision")
                    tree_sha = found["sha"]
            tree = await self.get(client, prefix + "/git/trees/" + tree_sha + "?recursive=1")
            if tree.get("truncated"):
                raise ValueError("GitHub discovery was truncated; select a smaller subdirectory")
            if len(tree.get("tree", [])) > 10000:
                raise ValueError("Discovery exceeds 10,000 tree entries; select a smaller subdirectory")
            entries, warnings = [], []
            for e in tree.get("tree", []):
                path = str(e.get("path", ""))
                if e.get("type") == "commit" or e.get("mode") == "160000":
                    warnings.append(f"Excluded submodule scope (not followed or scanned): {path}")
                    continue
                if e.get("mode") == "120000":
                    warnings.append(f"Excluded symlink (not followed or scanned): {path}")
                    continue
                if PurePosixPath(path).name not in SUPPORTED:
                    continue
                safe_path(path)
                if e.get("type") != "blob" or e.get("mode") not in {"100644", "100755"}:
                    warnings.append(f"Excluded non-regular dependency file: {path}")
                    continue
                if e.get("size", MAX_FILE + 1) > MAX_FILE:
                    raise ValueError(f"Dependency file exceeds 5 MiB: {path}")
                entries.append(e)
            if not entries:
                raise ValueError("No supported dependency files found in the selected repository scope" + ("; " + "; ".join(warnings) if warnings else ""))
            if len(entries) > 20 or sum(e["size"] for e in entries) > MAX_TOTAL:
                raise ValueError("Scope exceeds 20 files or 20 MiB; select a smaller subdirectory")
            validate_destinations(entries)
            await stage("fetching")
            files = []
            total = 0
            for e in sorted(entries, key=lambda x: x["path"]):
                blob = await self.get(client, prefix + "/git/blobs/" + e["sha"])
                if blob.get("encoding") != "base64":
                    raise ValueError("Unsupported GitHub blob encoding")
                data = base64.b64decode(blob["content"].replace("\n", ""), validate=True)
                total += len(data)
                if len(data) != e["size"] or len(data) > MAX_FILE or total > MAX_TOTAL:
                    raise ValueError("Dependency content did not match the bounded file metadata")
                expected = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
                if expected != e["sha"]:
                    raise ValueError("GitHub blob identity verification failed")
                path = safe_path(e["path"])
                target = original.joinpath(*path.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                projected = data
                if path.name == "requirements.txt":
                    projected, skipped = await asyncio.to_thread(pinned_requirements, data)
                    warnings.extend(f"{e['path']}: {w}" for w in skipped)
                    if skipped:
                        warnings.append(f"{e['path']}: requirements coverage is limited to exact declared versions; no transitive/environment resolution")
                dest = scan_dir.joinpath(*path.parts)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(projected)
                repo_path = "/".join(filter(None, [request.subdirectory, e["path"]]))
                files.append({"path": e["path"], "repository_path": repo_path, "blob_sha": e["sha"], "sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "scan_sha256": hashlib.sha256(projected).hexdigest(), "url": request.repository_url + "/blob/" + sha + "/" + quote(repo_path, safe="/")})
            return {"repository": request.slug, "repository_url": request.repository_url, "commit": sha, "requested_revision": request.revision, "resolved_revision": revision, "subdirectory": request.subdirectory, "files": files, "warnings": warnings, "scope": "dependency snapshots, not installed deployment inventory"}
