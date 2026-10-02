import asyncio
from pathlib import Path
from .ai import AI, PROMPT_VERSION
from .github import GitHub
from .models import ScanRequest
from .scanner import run_scanner, ScanCancelled
from .storage import now

async def cancellable(coro, event):
    work = asyncio.create_task(coro)
    stop = asyncio.create_task(event.wait())
    try:
        done, _ = await asyncio.wait([work, stop], return_when=asyncio.FIRST_COMPLETED)
        if stop in done:
            raise ScanCancelled()
        return await work
    finally:
        stop.cancel()
        if not work.done():
            work.cancel()
        await asyncio.gather(work, stop, return_exceptions=True)

class Worker:
    def __init__(self, settings, store):
        self.settings, self.store = settings, store
        self.github, self.ai = GitHub(settings), AI(settings)
        self.task = None
        self.active_job = None
        self.cancel_event = asyncio.Event()

    def start(self):
        self.store.recover()
        self.task = asyncio.create_task(self.loop())

    async def stop(self):
        if self.task:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)

    def cancel(self, scan_id):
        if self.active_job and self.active_job["scan_id"] == scan_id:
            self.cancel_event.set()
        self.store.cancel_queued(scan_id)

    async def loop(self):
        while True:
            job = self.store.claim()
            if job:
                await self.execute(job)
            else:
                await asyncio.sleep(.25)

    async def brief(self, report, finding):
        finding["brief_status"] = "generating"
        self.store.patch_finding(report["id"], finding["id"], {"brief_status":"generating"})
        try:
            finding["brief"] = await cancellable(self.ai.generate(finding, report["provider"]), self.cancel_event)
            finding["brief_status"] = "ready"
            finding["brief_error"] = None
        except ScanCancelled:
            finding["brief_status"] = "unavailable"
            finding["brief_error"] = "Cancelled"
            raise
        except Exception as exc:
            finding["brief_status"] = "unavailable"
            finding["brief_error"] = self.settings.redact(exc)
        finally:
            latest = self.store.patch_finding(report["id"], finding["id"], {k:finding.get(k) for k in ["brief", "brief_status", "brief_error"]})
        return latest

    async def execute(self, job):
        self.active_job = job
        self.cancel_event = asyncio.Event()
        report = self.store.get(job["scan_id"])
        completed = False
        try:
            if job["kind"] == "brief":
                finding = next(f for f in report["findings"] if f["id"] == job["finding_id"])
                await self.brief(report, finding)
            else:
                request = ScanRequest.model_validate(report["request"])
                directory = self.settings.data_dir / "scans" / report["id"]
                directory.mkdir(parents=True, exist_ok=True)
                report["started_at"] = now()
                report["model"] = self.settings.ollama_model if request.provider == "ollama" else self.settings.hosted_model
                report["prompt_version"] = PROMPT_VERSION
                async def stage(value):
                    if self.cancel_event.is_set():
                        raise ScanCancelled()
                    report["status"] = value
                    self.store.save(report)
                metadata = await cancellable(self.github.acquire(request, directory, stage), self.cancel_event)
                report.update(metadata)
                await stage("scanning")
                result = await run_scanner(self.settings, directory, metadata["files"], self.cancel_event)
                report["warnings"].extend(result.pop("warnings"))
                report.update(result)
                report["evidence_acquired_at"] = now()
                await stage("analyzing")
                for finding in report["findings"][:10]:
                    if self.cancel_event.is_set():
                        raise ScanCancelled()
                    report = await self.brief(report, finding)
                report["status"] = "completed_with_warnings" if report["warnings"] else "completed"
                report["finished_at"] = now()
            if job["kind"] == "scan":
                self.store.save(report)
            completed = True
        except ScanCancelled:
            report = self.store.get(job["scan_id"])
            if job["kind"] == "scan":
                report["status"] = "cancelled"
                report["finished_at"] = now()
            if job["kind"] == "scan":
                self.store.save(report)
            completed = True
        except asyncio.CancelledError:
            # Persisted unfinished job remains recoverable as Interrupted on restart.
            raise
        except Exception as exc:
            if job["kind"] == "scan":
                report["status"] = "failed"
                report["error"] = self.settings.redact(exc)
                report["finished_at"] = now()
            else:
                self.store.patch_finding(report["id"], job["finding_id"], {"brief_status":"unavailable", "brief_error":self.settings.redact(exc)})
            if job["kind"] == "scan":
                self.store.save(report)
            completed = True
        finally:
            if completed:
                self.store.finish_job(job["id"])
            self.active_job = None
