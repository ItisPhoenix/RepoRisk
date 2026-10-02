import asyncio
import hashlib
import json
from pathlib import Path
from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError

class ScanCancelled(Exception):
    pass

def severity(advisories):
    scores, labels = [], []
    for a in advisories:
        for s in a.get("severity", []):
            try:
                v = s["score"]
                cvss = CVSS4(v) if v.startswith("CVSS:4") else CVSS3(v) if v.startswith("CVSS:3") else CVSS2(v)
                scores.append((float(cvss.scores()[0]), f"{a['id']}: {s['type']} {v}"))
            except (CVSSError, ValueError, KeyError, TypeError):
                continue
        label = str(a.get("database_specific", {}).get("severity", "")).title()
        label = {"Moderate": "Medium"}.get(label, label)
        if label in {"Critical", "High", "Medium", "Low"}:
            labels.append(({"Critical": 9, "High": 7, "Medium": 4, "Low": 1}[label], label, a["id"] + ": database_specific.severity"))
    if scores:
        score, source = max(scores)
        return ("Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low"), score, source
    if labels:
        _, label, source = max(labels)
        return label, None, source
    return "Unknown", None, "No usable published severity"

def normalize(raw, base_dir=None):
    packages = {}
    warnings = []
    for result in raw.get("results", []):
        source = result.get("source", {}).get("path", "unknown")
        if base_dir:
            try:
                source = Path(source).resolve().relative_to(Path(base_dir).resolve()).as_posix()
            except ValueError:
                raise ValueError("Scanner returned a source outside the managed input directory") from None
        for row in result.get("packages", []):
            p = row.get("package", {})
            key = (p.get("ecosystem", "Unknown"), p.get("name", "Unknown"), p.get("version", "Unknown"))
            group = packages.setdefault(key, {"sources": set(), "advisories": {}})
            group["sources"].add(source)
            for a in row.get("vulnerabilities", []):
                if a.get("withdrawn"):
                    warnings.append(f"Withdrawn advisory excluded from active findings: {a.get('id', 'unknown')}")
                    continue
                group["advisories"][a["id"]] = a
    findings = []
    for (ecosystem, name, version), p in packages.items():
        # Alias connected components, including transitive overlaps, per package/version.
        groups = []
        for a in sorted(p["advisories"].values(), key=lambda a: a["id"]):
            ids = set([a["id"], *a.get("aliases", [])])
            members = [a]
            remaining = []
            for old_ids, old_members in groups:
                if ids & old_ids:
                    ids |= old_ids
                    members += old_members
                else:
                    remaining.append((old_ids, old_members))
            # Previous groups are disjoint, but a newly enlarged set can join an earlier one.
            while any(ids & x for x, _ in remaining):
                rest = []
                for old_ids, old_members in remaining:
                    if ids & old_ids:
                        ids |= old_ids
                        members += old_members
                    else:
                        rest.append((old_ids, old_members))
                remaining = rest
            groups = remaining + [(ids, members)]
        for ids, members in groups:
            members = sorted(members, key=lambda a: a["id"])
            fixed = set()
            for a in members:
                for affected in a.get("affected", []):
                    ap = affected.get("package", {})
                    if ap.get("name") != name or ap.get("ecosystem") != ecosystem:
                        continue
                    for ran in affected.get("ranges", []):
                        fixed.update(e["fixed"] for e in ran.get("events", []) if "fixed" in e)
            label, score, severity_source = severity(members)
            identity = "|".join([ecosystem, name, version, *sorted(ids)])
            findings.append({"id": hashlib.sha256(identity.encode()).hexdigest()[:24], "package": name, "version": version, "ecosystem": ecosystem, "sources": sorted(p["sources"]), "advisory_ids": sorted(ids), "advisories": members, "severity": label, "score": score, "severity_source": severity_source, "fixed_versions": sorted(fixed), "brief_status": "pending", "brief": None, "brief_error": None, "application_impact": "Unverified — dependency match does not establish deployment exploitability"})
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Unknown": 4}
    findings.sort(key=lambda f: (order[f["severity"]], -(f["score"] or 0), f["package"], f["id"]))
    return {"package_count": len(packages), "vulnerable_package_count": len({(f["ecosystem"], f["package"], f["version"]) for f in findings}), "findings": findings, "warnings": list(dict.fromkeys(warnings))}

async def scanner_version(settings):
    process = await asyncio.create_subprocess_exec(str(settings.scanner_path), "--version", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, _ = await asyncio.wait_for(process.communicate(), 10)
    except TimeoutError:
        if process.returncode is None:
            process.kill()
        await process.communicate()
        raise ValueError("OSV version check timed out after 10 seconds; child process was terminated") from None
    version = out.decode(errors="replace").splitlines()[0] if out else ""
    if process.returncode or version != "osv-scanner version: 2.6.0":
        raise ValueError("OSV-Scanner v2.6.0 is required; run the documented setup")
    return version

async def run_scanner(settings, directory, files, cancelled):
    directory = Path(directory)
    version = await scanner_version(settings)
    args = [str(settings.scanner_path), "scan", "source", "--format=json", "--all-packages", "--no-resolve", "--no-call-analysis=go", "--no-call-analysis=rust"]
    for f in files:
        args.extend(["--lockfile", str(directory / "inputs" / f["path"])])
    process = await asyncio.create_subprocess_exec(*args, cwd=directory / "inputs", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    async def bounded_read(stream, limit):
        chunks, size = [], 0
        while chunk := await stream.read(65536):
            size += len(chunk)
            if size > limit:
                raise ValueError("Scanner output exceeded its safety limit")
            chunks.append(chunk)
        return b"".join(chunks)
    async def communicate():
        out, err = await asyncio.gather(bounded_read(process.stdout, 32 * 1024 * 1024), bounded_read(process.stderr, 1024 * 1024))
        await process.wait()
        return out, err
    read = asyncio.create_task(communicate())
    stop = asyncio.create_task(cancelled.wait())
    try:
        done, _ = await asyncio.wait([read, stop], timeout=180, return_when=asyncio.FIRST_COMPLETED)
        if stop in done:
            raise ScanCancelled()
        if read not in done:
            raise ValueError("OSV scan timed out after 180 seconds")
        out, err = await read
        (directory / "scanner-diagnostics.txt").write_text(settings.redact(err.decode(errors="replace"), limit=None), encoding="utf-8")
        if process.returncode == 128:
            raise ValueError("No packages found — this is not a clean vulnerability result")
        if process.returncode not in {0, 1}:
            raise ValueError(f"OSV scan failed (exit {process.returncode}); see redacted scanner diagnostics")
        try:
            raw = json.loads(out)
        except (ValueError, UnicodeDecodeError):
            raise ValueError("OSV returned invalid JSON") from None
        (directory / "scanner.json").write_bytes(out)
        normalized = normalize(raw, directory / "inputs")
        if normalized["package_count"] == 0:
            raise ValueError("No packages extracted — this is not a clean vulnerability result")
        normalized["scanner_version"] = version
        normalized["scanner_exit_code"] = process.returncode
        normalized["scanner_json_sha256"] = hashlib.sha256(out).hexdigest()
        return normalized
    finally:
        stop.cancel()
        if process.returncode is None:
            process.kill()
            await process.wait()
        if not read.done():
            read.cancel()
        await asyncio.gather(read, stop, return_exceptions=True)
