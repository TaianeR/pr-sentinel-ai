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
    assert data["risk"]["level"] == "medium"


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
