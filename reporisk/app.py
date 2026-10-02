import json
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from .config import Settings
from .models import ScanRequest
from .reports import template_env, render_export
from .storage import Store, QueueFull
from .worker import Worker
from .security import BodyLimit, worker_lease

ASSETS = Path(__file__).parent
ORIGINS = {"http://127.0.0.1:8765", "http://localhost:8765"}

def create_app(settings=None):
    settings = settings or Settings()
    store = Store(settings.data_dir / "history.db")
    worker = Worker(settings, store)
    env = template_env()
    @asynccontextmanager
    async def lifespan(app):
        with worker_lease(settings.data_dir):
            worker.start()
            try:
                yield
            finally:
                await worker.stop()
    app = FastAPI(title="RepoRisk", version="0.1.0", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.store, app.state.worker, app.state.settings = store, worker, settings

    @app.exception_handler(KeyError)
    async def missing(request, exc):
        return JSONResponse({"detail": "Scan or finding not found"}, status_code=404)

    @app.exception_handler(QueueFull)
    async def busy(request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=429, headers={"Retry-After": "5"})

    @app.exception_handler(ValueError)
    async def invalid(request, exc):
        return JSONResponse({"detail": settings.redact(exc)}, status_code=400)

    @app.middleware("http")
    async def security(request, call_next):
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            if request.headers.get("origin") not in ORIGINS:
                return JSONResponse({"detail": "Untrusted request origin"}, status_code=403)
            token = request.headers.get("x-csrf-token", "")
            expected = request.session.get("csrf", "")
            if not token or not token.isascii() or not expected or not secrets.compare_digest(token, expected):
                return JSONResponse({"detail": "Missing or invalid session CSRF token"}, status_code=403)
            if len(await request.body()) > 4096:
                return JSONResponse({"detail": "Request body exceeds 4 KiB"}, status_code=413)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        if "Content-Security-Policy" not in response.headers:
            response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        return response

    # Last-added middleware wraps security so session and Host validation exist first.
    app.add_middleware(SessionMiddleware, secret_key=secrets.token_hex(32), same_site="strict", https_only=False, max_age=86400)
    app.add_middleware(BodyLimit)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    app.mount("/static", StaticFiles(directory=ASSETS / "static"), name="static")

    def page(request, template, **context):
        csrf = request.session.setdefault("csrf", secrets.token_urlsafe(32))
        return HTMLResponse(env.get_template(template).render(csrf=csrf, default_provider=settings.provider, **context))

    @app.get("/", response_class=HTMLResponse)
    async def home(request: Request):
        return page(request, "dashboard.html", scans=store.list_scans(), view="home")

    @app.get("/scans/{scan_id}", response_class=HTMLResponse)
    async def scan_page(request: Request, scan_id: str):
        return page(request, "scan.html", report=store.get(scan_id), view="scan")

    @app.get("/scans/{scan_id}/findings/{finding_id}", response_class=HTMLResponse)
    async def finding_page(request: Request, scan_id: str, finding_id: str):
        report = store.get(scan_id)
        finding = next((f for f in report["findings"] if f["id"] == finding_id), None)
        if not finding:
            raise KeyError(finding_id)
        return page(request, "finding.html", report=report, finding=finding, view="finding")

    @app.get("/api/health")
    async def health():
        return {"status": "ready", "version": "0.1.0", "scanner_installed": settings.scanner_path.is_file(), "local_only": True, "queue_capacity": 3}

    @app.get("/api/providers")
    async def providers():
        return await worker.ai.availability()

    @app.post("/api/scans", status_code=202)
    async def create_scan(request: ScanRequest):
        if not settings.configured(request.provider):
            raise ValueError("Selected AI provider is not configured; edit .env and restart RepoRisk")
        return store.create_scan(request.model_dump())

    @app.get("/api/scans")
    async def scans():
        return store.list_scans()

    @app.get("/api/scans/{scan_id}")
    async def scan(scan_id: str):
        return store.get(scan_id)

    @app.post("/api/scans/{scan_id}/cancel")
    async def cancel(scan_id: str):
        store.get(scan_id)
        worker.cancel(scan_id)
        return store.get(scan_id)

    @app.post("/api/scans/{scan_id}/retry", status_code=202)
    async def retry(scan_id: str):
        report = store.get(scan_id)
        req = ScanRequest.model_validate(report["request"])
        if not settings.configured(req.provider):
            raise ValueError("Selected provider is not configured")
        return store.create_scan(req.model_dump())

    @app.post("/api/scans/{scan_id}/findings/{finding_id}/brief", status_code=202)
    async def brief(scan_id: str, finding_id: str):
        report = store.get(scan_id)
        if not settings.configured(report["provider"]):
            raise ValueError("This scan's provider is not configured")
        store.enqueue_brief(scan_id, finding_id)
        return {"status": "queued"}

    @app.get("/api/scans/{scan_id}/report")
    async def export(scan_id: str, format: Literal["html", "json", "markdown"] = "html"):
        report = store.get(scan_id)
        if format == "json":
            raw = settings.data_dir / "scans" / report["id"] / "scanner.json"
            if raw.is_file():
                report["raw_scanner_evidence"] = json.loads(raw.read_text(encoding="utf-8"))
        content = render_export(report, format)
        types = {"html": "text/html", "json": "application/json", "markdown": "text/markdown"}
        extensions = {"html": "html", "json": "json", "markdown": "md"}
        return Response(content, media_type=types[format], headers={"Content-Disposition": f'attachment; filename="reporisk-{report["id"]}.{extensions[format]}"', "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"})
    return app
