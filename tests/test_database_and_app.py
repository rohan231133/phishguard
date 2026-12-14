"""Integration tests for SQLite persistence and Flask routes."""

import pytest

from app import create_app
from phishguard.database import (
    clear_history,
    get_recent_scans,
    get_scan_by_id,
    get_stats,
    init_db,
    save_scan,
)
from phishguard.scorer import scan_url


@pytest.fixture()
def client(tmp_path):
    db_file = tmp_path / "test_phishguard.db"
    flask_app = create_app({"TESTING": True, "DATABASE_PATH": db_file})
    with flask_app.test_client() as test_client:
        yield test_client


def test_database_crud_operations(tmp_path):
    db_file = tmp_path / "crud.db"
    init_db(db_file)

    assessment = scan_url("http://paypal-login-verify.xyz/update")
    scan_id = save_scan(db_file, assessment)

    fetched = get_scan_by_id(db_file, scan_id)
    assert fetched is not None
    assert fetched["id"] == scan_id
    assert fetched["risk_level"] == "High Risk"
    assert len(fetched["indicators"]) >= 3

    recent = get_recent_scans(db_file)
    assert len(recent) == 1

    stats = get_stats(db_file)
    assert stats["total_scans"] == 1
    assert stats["high_risk_count"] == 1

    deleted = clear_history(db_file)
    assert deleted == 1
    assert get_recent_scans(db_file) == []


def test_homepage_and_security_headers(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"PhishGuard" in resp.data
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"


def test_form_scan_redirect_and_results_page(client):
    resp = client.post(
        "/scan",
        data={"url": "http://192.168.1.50/login"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"Threat Assessment Report" in resp.data
    assert b"Raw IPv4 Address Used" in resp.data


def test_form_scan_rejects_invalid_url(client):
    resp = client.post("/scan", data={"url": "javascript:alert(1)"})
    assert resp.status_code == 400
    assert b"Unsupported URL scheme" in resp.data


def test_api_scan_and_history_clear_flow(client):
    api_resp = client.post(
        "/api/scan",
        json={"url": "https://www.wikipedia.org"},
    )
    assert api_resp.status_code == 200
    body = api_resp.get_json()
    assert body["ok"] is True
    assert body["result"]["risk_level"] == "Low Risk"

    history_resp = client.get("/history")
    assert history_resp.status_code == 200
    assert b"https://www.wikipedia.org" in history_resp.data

    clear_resp = client.post("/history/clear", follow_redirects=True)
    assert clear_resp.status_code == 200
    assert b"Scan history has been cleared." in clear_resp.data


def test_missing_result_returns_404(client):
    resp = client.get("/results/9999")
    assert resp.status_code == 404
    assert b"Not Found" in resp.data
