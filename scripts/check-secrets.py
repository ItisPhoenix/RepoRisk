"""Check publishable source and actual report artifacts without printing secrets."""
from pathlib import Path
import subprocess
from reporisk.config import ROOT, Settings

s = Settings()
secrets = [v.encode() for v in [s.hosted_api_key.get_secret_value(), s.github_token.get_secret_value()] if v]
names = subprocess.check_output(["git","ls-files","--cached","--others","--exclude-standard","-z"],cwd=ROOT).decode().split("\0")
paths = [ROOT / name for name in names if name]
paths += [p for p in (s.data_dir / "acceptance").rglob("*") if p.is_file() and p.suffix in {".json",".html",".md"}]
leaks = []
for path in paths:
    if path.is_file() and any(secret in path.read_bytes() for secret in secrets):
        leaks.append(str(path))
if leaks:
    print("Credential material found in these files:", *leaks, sep="\n")
    raise SystemExit(1)
print(f"Checked {len(paths)} publishable source/report files: no configured credential values present.")
