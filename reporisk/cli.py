import argparse
import asyncio
import json
import sys
from .config import Settings
from .scanner import scanner_version
from .storage import Store
from .ai import AI

async def doctor(settings, live=False):
    result = {"project": str(settings.data_dir.parent), "database_directory": str(settings.data_dir), "scanner": "unavailable", "providers": await AI(settings).availability()}
    try:
        result["scanner"] = await scanner_version(settings)
    except Exception as exc:
        result["scanner_error"] = settings.redact(exc)
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    Store(settings.data_dir / "history.db")
    live_evidence = {"purpose": "Real provider generation from saved scanner evidence", "checks": []}
    if live:
        store = Store(settings.data_dir / "history.db")
        candidates = store.list_scans()
        finding = None
        for r in candidates:
            full = store.get(r["id"])
            if full["findings"]:
                finding = full["findings"][0]
                break
        if not finding:
            result["live_error"] = "Run a real scan with a finding before evidence-based live AI checks"
        else:
            for p in result["providers"]:
                if not p["configured"]:
                    continue
                try:
                    b = await AI(settings).generate(finding, p["id"])
                    p["live_result"] = "validated real advisory brief"
                    p["evidence_ids"] = b["explanation"]["evidence_ids"]
                    live_evidence["checks"].append({"finding_id": finding["id"], "package": finding["package"], "version": finding["version"], "advisories": finding["advisories"], "brief": b})
                except Exception as exc:
                    p["live_error"] = settings.redact(exc)
            destination = settings.data_dir / "acceptance"
            destination.mkdir(parents=True, exist_ok=True)
            (destination / "provider-checks.json").write_text(json.dumps(live_evidence, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    selected_ready = any(p["id"] == settings.provider and p["available"] for p in result["providers"])
    return 0 if result["scanner"] != "unavailable" and selected_ready and not result.get("live_error") and all(not p.get("live_error") for p in result["providers"]) else 1

def main():
    parser = argparse.ArgumentParser(description="RepoRisk — real dependency evidence and AI investigation briefs")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve", help="Start the localhost dashboard on port 8765")
    d = commands.add_parser("doctor", help="Check scanner, storage and configured providers")
    d.add_argument("--live", action="store_true", help="Verify AI using evidence from a saved real finding")
    args = parser.parse_args()
    try:
        settings = Settings()
    except ValueError:
        print("Invalid .env configuration. Check endpoint URLs and settings; sensitive values are not displayed.", file=sys.stderr)
        raise SystemExit(1)
    try:
        if args.command == "serve":
            import uvicorn
            from .app import create_app
            uvicorn.run(create_app(settings), host="127.0.0.1", port=8765, workers=1)
        else:
            raise SystemExit(asyncio.run(doctor(settings, args.live)))
    except (ValueError, OSError) as exc:
        print(settings.redact(exc), file=sys.stderr)
        raise SystemExit(1)
