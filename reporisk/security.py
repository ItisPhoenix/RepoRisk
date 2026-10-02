import os
from contextlib import contextmanager
from starlette.responses import JSONResponse

@contextmanager
def worker_lease(directory):
    """Native OS lock: one app worker owns a persisted queue, even across processes."""
    directory.mkdir(parents=True, exist_ok=True)
    stream = (directory / ".worker.lock").open("a+b")
    if stream.tell() == 0:
        stream.write(b"0")
        stream.flush()
    stream.seek(0)
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        stream.close()
        raise ValueError("RepoRisk worker is already running against this data directory") from None
    try:
        yield
    finally:
        if os.name == "nt":
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
        stream.close()

class BodyLimit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] in {"GET", "HEAD", "OPTIONS"}:
            return await self.app(scope, receive, send)
        headers = dict(scope["headers"])
        try:
            length = int(headers.get(b"content-length", b"0"))
        except ValueError:
            return await JSONResponse({"detail":"Invalid content length"}, status_code=400)(scope, receive, send)
        if length > 4096:
            return await JSONResponse({"detail":"Request body exceeds 4 KiB"}, status_code=413)(scope, receive, send)
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            part = message.get("body", b"")
            if len(body) + len(part) > 4096:
                return await JSONResponse({"detail":"Request body exceeds 4 KiB"}, status_code=413)(scope, receive, send)
            body.extend(part)
            if not message.get("more_body", False):
                break
        delivered = False
        async def replay():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type":"http.request", "body":bytes(body), "more_body":False}
            return await receive()
        return await self.app(scope, replay, send)
