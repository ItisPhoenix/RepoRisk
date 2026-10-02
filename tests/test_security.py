import pytest

def test_only_one_worker_can_own_data_directory(tmp_path):
    from reporisk.security import worker_lease
    with worker_lease(tmp_path):
        with pytest.raises(ValueError, match="already"):
            with worker_lease(tmp_path):
                pass
    with worker_lease(tmp_path):
        pass

async def test_streaming_body_limit_stops_consumption():
    from reporisk.security import BodyLimit
    called, received, responses = [], [], []
    async def app(scope, receive, send):
        called.append(True)
    async def receive():
        received.append(True)
        return {"type":"http.request", "body":b"x"*2048, "more_body":True}
    async def send(message):
        responses.append(message)
    await BodyLimit(app)({"type":"http","method":"POST","headers":[]}, receive, send)
    assert not called
    assert len(received) == 3
    assert responses[0]["status"] == 413
