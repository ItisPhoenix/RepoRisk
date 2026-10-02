import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from uuid import uuid4

def now():
    return datetime.now(timezone.utc).isoformat()

TERMINAL = {"completed", "completed_with_warnings", "failed", "cancelled", "interrupted"}
AI_WARNING = "One or more AI briefs are unavailable; published scanner evidence is preserved."

class QueueFull(ValueError):
    pass

class Store:
    def __init__(self, path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            db.executescript("CREATE TABLE IF NOT EXISTS scans (id TEXT PRIMARY KEY, report TEXT NOT NULL); CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, kind TEXT NOT NULL, finding_id TEXT, state TEXT NOT NULL, created TEXT NOT NULL);")

    @contextmanager
    def connection(self):
        with sqlite3.connect(self.path, timeout=10) as db:
            db.row_factory = sqlite3.Row
            yield db

    def enqueue(self, db, scan_id, kind, finding_id=None):
        if db.execute("SELECT count(*) FROM jobs WHERE state='queued'").fetchone()[0] >= 3:
            raise QueueFull("Worker queue is full (three waiting jobs); retry when a slot is available")
        job_id = str(uuid4())
        db.execute("INSERT INTO jobs VALUES (?,?,?,?,?,?)", (job_id, scan_id, kind, finding_id, "queued", now()))
        return job_id

    def create_scan(self, request):
        scan_id = str(uuid4())
        report = {"schema_version": 1, "id": scan_id, "request": request, "repository": request["repository_url"].removeprefix("https://github.com/"), "repository_url": request["repository_url"], "status": "queued", "created_at": now(), "updated_at": now(), "findings": [], "files": [], "warnings": [], "package_count": 0, "vulnerable_package_count": 0, "error": None, "provider": request.get("provider", "ollama")}
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self.enqueue(db, scan_id, "scan")
            db.execute("INSERT INTO scans VALUES (?,?)", (scan_id, json.dumps(report)))
        return report

    def get(self, scan_id):
        with self.connection() as db:
            row = db.execute("SELECT report FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not row:
            raise KeyError(scan_id)
        return json.loads(row[0])

    def save(self, report):
        report["updated_at"] = now()
        with self.connection() as db:
            db.execute("UPDATE scans SET report=? WHERE id=?", (json.dumps(report), report["id"]))

    def list_scans(self):
        fields = ["id", "repository", "commit", "created_at", "updated_at", "status", "error", "provider", "model", "package_count", "vulnerable_package_count"]
        columns = ",".join(f'json_extract(report, \'$.{field}\') AS "{field}"' for field in fields)
        with self.connection() as db:
            rows = db.execute(f"SELECT {columns} FROM scans ORDER BY rowid DESC LIMIT 100").fetchall()
        return [{k: v for k, v in dict(row).items() if v is not None} for row in rows]

    def patch_finding(self, scan_id, finding_id, changes):
        """Atomically merge AI fields only; retain other queued/cancelled finding states."""
        if set(changes) - {"brief", "brief_status", "brief_error"}:
            raise ValueError("Only AI brief state may be updated through this operation")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT report FROM scans WHERE id=?", (scan_id,)).fetchone()
            if not row:
                raise KeyError(scan_id)
            r = json.loads(row[0])
            finding = next((f for f in r["findings"] if f["id"] == finding_id), None)
            if not finding:
                raise KeyError(finding_id)
            finding.update(changes)
            r["warnings"] = [w for w in r["warnings"] if w != AI_WARNING]
            if any(f["brief_status"] == "unavailable" for f in r["findings"]):
                r["warnings"].append(AI_WARNING)
            if r["status"] in {"completed", "completed_with_warnings"}:
                r["status"] = "completed_with_warnings" if r["warnings"] else "completed"
            r["updated_at"] = now()
            db.execute("UPDATE scans SET report=? WHERE id=?", (json.dumps(r), scan_id))
        return r

    def claim(self):
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM jobs WHERE state='queued' ORDER BY rowid LIMIT 1").fetchone()
            if row:
                db.execute("UPDATE jobs SET state='running' WHERE id=?", (row["id"],))
                return dict(row)
        return None

    def finish_job(self, job_id, state="done"):
        with self.connection() as db:
            db.execute("UPDATE jobs SET state=? WHERE id=?", (state, job_id))

    def cancel_queued(self, scan_id):
        with self.connection() as db:
            db.execute("UPDATE jobs SET state='cancelled' WHERE scan_id=? AND state='queued'", (scan_id,))
        report = self.get(scan_id)
        if report["status"] not in TERMINAL:
            report["status"] = "cancelled"
        for f in report["findings"]:
            if f["brief_status"] == "queued":
                f["brief_status"] = "unavailable"
                f["brief_error"] = "Cancelled before generation"
        self.save(report)

    def enqueue_brief(self, scan_id, finding_id):
        report = self.get(scan_id)
        if report["status"] not in {"completed", "completed_with_warnings"}:
            raise ValueError("Wait for the scan to complete before requesting additional briefs")
        finding = next((f for f in report["findings"] if f["id"] == finding_id), None)
        if not finding:
            raise KeyError(finding_id)
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM jobs WHERE scan_id=? AND finding_id=? AND state IN ('queued','running')", (scan_id, finding_id)).fetchone():
                raise ValueError("This brief is already queued or generating")
            self.enqueue(db, scan_id, "brief", finding_id)
            finding["brief_status"] = "queued"
            finding["brief_error"] = None
            db.execute("UPDATE scans SET report=? WHERE id=?", (json.dumps(report), scan_id))

    def recover(self):
        with self.connection() as db:
            jobs = db.execute("SELECT * FROM jobs WHERE state IN ('queued','running')").fetchall()
            for job in jobs:
                row = db.execute("SELECT report FROM scans WHERE id=?", (job["scan_id"],)).fetchone()
                if not row:
                    continue
                r = json.loads(row[0])
                if job["kind"] == "scan":
                    r["status"] = "interrupted"
                    r["error"] = "Application stopped before completion. Retry explicitly; no work was silently replayed."
                    for f in r["findings"]:
                        if f["brief_status"] in {"generating", "queued"}:
                            f["brief_status"] = "unavailable"
                            f["brief_error"] = "Interrupted"
                else:
                    for f in r["findings"]:
                        if f["id"] == job["finding_id"]:
                            f["brief_status"] = "unavailable"
                            f["brief_error"] = "Application stopped during brief generation"
                r["updated_at"] = now()
                db.execute("UPDATE scans SET report=? WHERE id=?", (json.dumps(r), r["id"]))
            db.execute("UPDATE jobs SET state='interrupted' WHERE state IN ('queued','running')")
