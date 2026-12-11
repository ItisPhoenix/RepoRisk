# RepoRisk

**Paste a public GitHub repo URL and see which of its pinned Python and npm dependencies have known vulnerabilities.**

RepoRisk reads the repository's lockfiles at an exact commit, checks every pinned package against published [OSV](https://osv.dev) advisories, and shows each finding with its source link and severity. Optional AI briefs explain the findings, clearly labelled as AI output, using local Ollama by default or a hosted API you choose. It never runs the repository's code, and the scan itself runs on your machine.

> **Platform:** the setup and start scripts are for Windows (PowerShell). The app itself is Python 3.12 and serves a local dashboard at `http://127.0.0.1:8765`.

## Interface

Actual interface screenshots, cropped to exclude saved investigations and findings.

![RepoRisk overview](docs/images/overview.jpg)

### Start an investigation

![Repository, revision and AI provider form](docs/images/investigation-form.jpg)

### Input validation

![Unsupported repository URL rejected before scanning](docs/images/input-validation.jpg)

## Features

- Scan public GitHub Python and npm dependency files at an immutable commit.
- Inspect published OSV advisories with severity, source links and file hashes.
- Generate separately labelled AI investigation briefs using Ollama or a hosted API.
- Filter findings, revisit local history and export HTML, JSON or Markdown.
- Keep repository code unexecuted and credentials outside reports.

## Start on Windows

Prerequisites: Windows, Git and `uv`. Edge is used only for optional browser tests. The repository is public, so GitHub authentication is optional for cloning. RepoRisk uses Python 3.12 and a native, checksum-verified OSV-Scanner 2.6.0. Docker is unnecessary.

```powershell
git clone https://github.com/ItisPhoenix/RepoRisk.git
cd RepoRisk
powershell -ExecutionPolicy Bypass -File .\scripts\Setup-RepoRisk.ps1
```

Setup stores downloads, Python/cache files and the portable Ollama runtime within `.tools/`. Model weights are in `.data/ollama-models/`. Ollama also uses the current user's existing `.ollama` runtime directory. Initial downloads are several GB. Existing `.env` is never overwritten.

Edit `.env` locally. Local inference is the default; hosted inference requires `HOSTED_BASE_URL`, `HOSTED_MODEL`, and `HOSTED_API_KEY`. Supply the API root including `/v1` if your provider uses it. RepoRisk adds `/chat/completions` once and never invents a `/v1` path. Keys stay off the browser and out of reports.

`HOSTED_MAX_TOKENS` defaults to 4096 and accepts 512-8192. Reasoning models may consume their completion budget before emitting final JSON; increase this within the bound if necessary. The original configured preview reasoning model required an 8192 budget during acceptance. This setting controls maximum provider usage, not guaranteed output quality.

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\Start-RepoRisk.ps1
```

Open **http://127.0.0.1:8765**. The app binds only to localhost and uses one worker. Do not run multiple application instances against the same data directory.

## Investigate an actual repository

1. Enter the root URL of a public GitHub repository, such as `https://github.com/langflow-ai/langflow`.
2. Optionally choose a branch, tag or complete commit, and a subdirectory.
3. Choose a configured provider. Hosted generation consumes your provider's quota.
4. Run the investigation and follow the real resolving/fetching/scanning/analyzing stages.
5. Inspect findings, original advisory text, immutable source links and source hashes.
6. Review AI statements against evidence; generate additional briefs individually if needed.
7. Export HTML, JSON or Markdown. JSON includes the original scanner output when available.

History is kept in `.data/history.db`. Unchanged files, scanner projections and diagnostics are retained under `.data/scans/<id>/`. Restart never silently resumes or bills interrupted work: unfinished jobs become **Interrupted**. Retry and hosted regeneration are explicit actions.

## What the evidence means

<details>
<summary>Scope, limits and how to read findings</summary>

- Supported: `uv.lock`, `poetry.lock`, fully pinned `requirements.txt`, `package-lock.json`.
- Scope: downloaded lockfile/manifest dependency snapshots, **not installed deployment inventory**.
- Requirements includes, URLs, editable installs and unpinned declarations are excluded and disclosed. The original file remains unchanged; a pinned scanner projection is kept separately.
- Repository code, install scripts and package resolvers are never run. Source code is not sent to AI.
- Maximum 20 files, 5 MiB/file and 20 MiB total. Truncated discovery is an error.
- Discovery is capped at 10,000 tree entries; larger repositories require a smaller subdirectory. Oversized scopes fail explicitly rather than presenting partial coverage as complete.
- Requirements parsing rejects more than 10,000 physical lines or 8,192 characters per physical/continued line. Excluded entries retain the first 100 individual warnings plus an exact omitted count; parsing runs off the application event loop.
- Exit 128/no packages is a failure, not a clean result. Zero known findings does not establish that an application is secure.
- Affected dependency versions do not establish runtime exploitability. Published fixed versions are not compatibility-tested upgrade recommendations.
- AI facts are cited suggestions, not automatically verified conclusions. Schema/reference validation cannot prove factual entailment. No tool use or automatic fixes are permitted.
- Severity is published CVSS where parseable, otherwise published database severity, otherwise **Unknown**. Equivalent advisory aliases are deduplicated per package/version.
- First ten findings get automatic briefs. Later findings remain visible, with an explicit Generate brief action. Provider failures never remove scanner evidence or trigger fallback.

</details>

## Verification

<details>
<summary>Test commands</summary>

```powershell
uv run reporisk doctor
uv run pytest -m 'not browser' --basetemp .data/test-tmp
# Start the application in another terminal before browser tests.
$env:REPORISK_BROWSER_TESTS='1'
uv run pytest tests/browser -v --basetemp .data/browser-test-tmp
# This enables a real Langflow scan and real hosted calls, rather than seeded UI data.
$env:REPORISK_LIVE_TESTS='1'
uv run pytest tests/browser -v -s --basetemp .data/browser-test-tmp
# Real AI checks use published evidence from a completed saved scan.
uv run reporisk doctor --live
```

Windows browser checks reuse installed Edge. On systems without Edge, run `uv run playwright install chromium` and set `REPORISK_BROWSER_CHANNEL=chromium`. Browser tests are explicitly skipped unless enabled; unit-test passes do not establish live acceptance.

Positive ordinary-data fixtures should be unchanged captured upstream evidence with provenance. Negative transport/protocol/process responses in unit tests are simulated safeguards, not report examples. Local acceptance artifacts are recorded in `.data/acceptance/` and are intentionally not automatically committed.

</details>

## Architecture

```mermaid
flowchart LR
  UI[Local dashboard] --> API[FastAPI + CSRF session]
  API --> Q[SQLite queue: one worker]
  Q --> GH[GitHub API: immutable file blobs]
  GH --> OSV[Native OSV 2.6.0]
  OSV --> Facts[Normalized evidence]
  Facts --> AI[Ollama or selected hosted API]
  AI --> Check[Schema + evidence ID validation]
  Facts --> DB[SQLite history]
  Check --> DB
  DB --> UI
  DB --> Reports[HTML / JSON / Markdown]
```

The scanner's own JSON output, including its original source-path strings, is preserved for auditability. Inspect exports before sharing, particularly if local path names could disclose personal details.

## Publishing and limitations

The implementation is a local single-user tool. The showcase contains clean interface photos without saved findings. Videos, archives, `.env`, model files, caches, SQLite data and downloaded executables are ignored. A future hosted service needs authentication, per-user isolation and additional abuse/resource controls before exposing scanning publicly.

See `SECURITY.md` for security boundaries. Automated checks and completed scans do not imply a discovered new CVE or endorsement by an upstream project.
