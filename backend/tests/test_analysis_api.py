from app.main import app
from fastapi.testclient import TestClient

client = TestClient(app)


def test_analyze_endpoint_detects_risky_patterns():
    response = client.post(
        "/api/v1/analyze",
        json={
            "source_code": (
                "import os\n"
                "def execute(command):\n"
                "    os.system(command)\n"
                "    eval(command)\n"
            ),
            "filename": "example.py",
        },
    )

    assert response.status_code == 200

    data = response.json()

    rule_ids = {finding["rule_id"] for finding in data["findings"]}

    assert "PY004" in rule_ids
    assert "PY002" in rule_ids
    assert data["risk"]["score"] == 35
    assert data["risk"]["level"] == "high"


def test_analyze_endpoint_rejects_empty_source_code():
    response = client.post(
        "/api/v1/analyze",
        json={
            "source_code": "",
            "filename": "example.py",
        },
    )

    assert response.status_code == 422


def test_analyze_endpoint_uses_default_filename():
    response = client.post(
        "/api/v1/analyze",
        json={"source_code": "print('Hello World')"},
    )

    assert response.status_code == 200
    assert response.json()["filename"] == "unknown.py"
    assert response.json()["findings"] == []


def test_batch_analyze_endpoint_analyzes_multiple_files():
    response = client.post(
        "/api/v1/analyze/batch",
        json={
            "files": [
                {
                    "filename": "first.py",
                    "source_code": "result = eval(user_input)",
                },
                {
                    "filename": "second.py",
                    "source_code": "import os\nos.system(command)",
                },
            ]
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["files_analyzed"] == 2
    assert len(data["files"]) == 2

    assert data["files"][0]["file_id"] == "file_0"
    assert data["files"][1]["file_id"] == "file_1"

    assert {finding["file_id"] for finding in data["findings"]} == {
        "file_0",
        "file_1",
    }

    assert data["risk"]["level"] == "high"


def test_batch_analyze_endpoint_rejects_empty_files():
    response = client.post(
        "/api/v1/analyze/batch",
        json={"files": []},
    )

    assert response.status_code == 422


def test_batch_analyze_endpoint_rejects_more_than_ten_files():
    response = client.post(
        "/api/v1/analyze/batch",
        json={
            "files": [
                {
                    "filename": f"file_{index}.py",
                    "source_code": "print('hello')",
                }
                for index in range(11)
            ]
        },
    )

    assert response.status_code == 422


def test_batch_analyze_endpoint_rejects_oversized_file():
    response = client.post(
        "/api/v1/analyze/batch",
        json={
            "files": [
                {
                    "filename": "large.py",
                    "source_code": "a" * 100001,
                }
            ]
        },
    )

    assert response.status_code == 422


def test_batch_analyze_endpoint_rejects_oversized_combined_source():
    response = client.post(
        "/api/v1/analyze/batch",
        json={
            "files": [
                {
                    "filename": f"file_{index}.py",
                    "source_code": "a" * 100000,
                }
                for index in range(6)
            ]
        },
    )

    assert response.status_code == 422


def test_individual_analyze_endpoint_remains_compatible():
    response = client.post(
        "/api/v1/analyze",
        json={
            "source_code": "result = eval(user_input)",
            "filename": "individual.py",
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["filename"] == "individual.py"
    assert data["findings"][0]["rule_id"] == "PY002"
    assert "files_analyzed" not in data
    assert "files" not in data


def test_request_size_middleware_rejects_oversized_content_length():
    response = client.post(
        "/api/v1/analyze/batch",
        content=b"x" * 1_000_001,
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 413
    assert response.json()["detail"] == "Request body too large."


def test_request_size_middleware_rejects_oversized_body_without_content_length():
    from app.middleware import RequestSizeLimitMiddleware
    from starlette.responses import Response

    async def fake_app(scope, receive, send):
        await receive()
        await Response(content="Accepted").__call__(scope, receive, send)

    middleware = RequestSizeLimitMiddleware(
        fake_app,
        max_body_size=100,
    )

    messages = [
        {
            "type": "http.request",
            "body": b"x" * 101,
            "more_body": False,
        }
    ]

    async def receive():
        return messages.pop(0)

    sent_messages = []

    async def send(message):
        sent_messages.append(message)

    import asyncio

    awaitable = middleware(
        {
            "type": "http",
            "headers": [],
            "method": "POST",
            "path": "/test",
            "query_string": b"",
            "server": ("test", 80),
            "client": ("test", 1234),
            "scheme": "http",
            "http_version": "1.1",
        },
        receive,
        send,
    )

    asyncio.run(awaitable)

    response_start = next(
        message for message in sent_messages if message["type"] == "http.response.start"
    )

    assert response_start["status"] == 413


def test_request_size_middleware_rejects_oversized_chunked_body():
    import asyncio

    from app.middleware import RequestSizeLimitMiddleware

    app_called = []

    async def fake_app(scope, receive, send):
        app_called.append(True)

    middleware = RequestSizeLimitMiddleware(
        fake_app,
        max_body_size=100,
    )

    messages = [
        {
            "type": "http.request",
            "body": b"x" * 60,
            "more_body": True,
        },
        {
            "type": "http.request",
            "body": b"y" * 41,
            "more_body": False,
        },
    ]

    async def receive():
        return messages.pop(0)

    sent_messages = []

    async def send(message):
        sent_messages.append(message)

    scope = {
        "type": "http",
        "headers": [],
        "method": "POST",
        "path": "/test",
        "query_string": b"",
        "server": ("test", 80),
        "client": ("test", 1234),
        "scheme": "http",
        "http_version": "1.1",
    }

    asyncio.run(middleware(scope, receive, send))

    response_start = next(
        message for message in sent_messages if message["type"] == "http.response.start"
    )

    assert response_start["status"] == 413
    assert app_called == []


def test_request_size_middleware_replays_valid_chunked_body():
    import asyncio

    from app.middleware import RequestSizeLimitMiddleware
    from starlette.responses import Response

    received_chunks = []

    async def fake_app(scope, receive, send):
        while True:
            message = await receive()

            if message["type"] == "http.request":
                received_chunks.append(message["body"])

                if not message.get("more_body", False):
                    break

        await Response(content="Accepted").__call__(scope, receive, send)

    middleware = RequestSizeLimitMiddleware(
        fake_app,
        max_body_size=100,
    )

    messages = [
        {
            "type": "http.request",
            "body": b"x" * 60,
            "more_body": True,
        },
        {
            "type": "http.request",
            "body": b"y" * 40,
            "more_body": False,
        },
    ]

    async def receive():
        return messages.pop(0)

    sent_messages = []

    async def send(message):
        sent_messages.append(message)

    scope = {
        "type": "http",
        "headers": [],
        "method": "POST",
        "path": "/test",
        "query_string": b"",
        "server": ("test", 80),
        "client": ("test", 1234),
        "scheme": "http",
        "http_version": "1.1",
    }

    asyncio.run(middleware(scope, receive, send))

    response_start = next(
        message for message in sent_messages if message["type"] == "http.response.start"
    )

    assert response_start["status"] == 200
    assert received_chunks == [b"x" * 60, b"y" * 40]


def test_analyze_sarif_endpoint_returns_valid_sarif():
    response = client.post(
        "/api/v1/analyze/sarif",
        json={
            "source_code": "result = eval(user_input)",
            "filename": "example.py",
        },
    )

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/sarif+json")

    report = response.json()

    assert report["version"] == "2.1.0"
    assert len(report["runs"]) == 1
    assert report["runs"][0]["results"][0]["ruleId"] == "PY002"
    assert report["runs"][0]["results"][0]["level"] == "error"


def test_batch_analyze_sarif_endpoint_returns_valid_sarif():
    response = client.post(
        "/api/v1/analyze/batch/sarif",
        json={
            "files": [
                {
                    "filename": "first.py",
                    "source_code": "result = eval(user_input)",
                },
                {
                    "filename": "second.py",
                    "source_code": "import os\nos.system(command)",
                },
            ]
        },
    )

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/sarif+json")

    report = response.json()
    results = report["runs"][0]["results"]

    assert report["version"] == "2.1.0"
    assert {result["ruleId"] for result in results} == {"PY002", "PY004"}
    assert all("locations" in result for result in results)
