"""Integration tests for Web Dashboard, child-view switch, usage reports, and CSV export."""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.crypto import NICKNAME, FieldCipher
from app.db.base import utcnow
from app.db.models import Child, Device, Event, Parent
from tests.integration.conftest import login

EMAIL_A = "ph.a@lab.example"
EMAIL_B = "ph.b@lab.example"


def _seed_child_with_events(
    db: Session, client: TestClient, parent: Parent, nickname: str
) -> Child:
    cipher = FieldCipher.from_settings(client.app.state.settings)  # type: ignore[attr-defined]
    child = Child(
        parent_id=parent.id,
        nickname_enc=cipher.encrypt(nickname, NICKNAME),
        age_band="6-11",
    )
    db.add(child)
    db.flush()
    dev = Device(child_id=child.id, label="Laptop", fingerprint_hash="a" * 64)
    db.add(dev)
    db.flush()
    now = utcnow()
    db.add_all(
        [
            Event(
                ts=now - timedelta(minutes=30),
                device_id=dev.id,
                child_id=child.id,
                type="app_start",
                subject="scratch.exe",
                duration_sec=0,
                idempotency_key="e1",
            ),
            Event(
                ts=now - timedelta(minutes=5),
                device_id=dev.id,
                child_id=child.id,
                type="app_stop",
                subject="scratch.exe",
                duration_sec=1500,
                idempotency_key="e2",
            ),
            Event(
                ts=now - timedelta(minutes=4),
                device_id=dev.id,
                child_id=child.id,
                type="domain_query",
                subject="vio.edu.vn",
                duration_sec=0,
                idempotency_key="e3",
            ),
            Event(
                ts=now - timedelta(minutes=2),
                device_id=dev.id,
                child_id=child.id,
                type="blocked_domain",
                subject="social-demo.example",
                duration_sec=0,
                idempotency_key="e4",
            ),
            Event(
                ts=now - timedelta(minutes=1),
                device_id=dev.id,
                child_id=child.id,
                type="blocked_app",
                subject="=CMD|calc",
                duration_sec=0,
                idempotency_key="e5",
            ),
        ]
    )
    db.commit()
    return child


def test_dashboard_redirects_and_static_assets_no_cdn(client: TestClient) -> None:
    assert client.get("/", follow_redirects=False).headers["location"] == "/login"
    assert client.get("/dashboard", follow_redirects=False).headers["location"] == "/login"
    assert client.get("/child-view", follow_redirects=False).headers["location"] == "/login"

    login_html = client.get("/login").text
    assert "OpenGuard Kids" in login_html
    assert "me.lan@demo.example" not in login_html
    assert "https://" not in login_html
    assert "http://" not in login_html

    assert client.get("/static/css/app.css").status_code == 200
    assert client.get("/static/js/dashboard.js").status_code == 200
    cv_js = client.get("/static/js/child_view.js")
    assert cv_js.status_code == 200
    assert "entry.who" in cv_js.text
    assert "entry.actor" not in cv_js.text
    assert client.get("/static/img/mascot_base.png").status_code == 200


def test_parent_report_csv_and_idor_protection(
    client: TestClient, db: Session, make_parent: Callable[[str], Parent]
) -> None:
    pa = make_parent(EMAIL_A)
    pb = make_parent(EMAIL_B)
    child_a = _seed_child_with_events(db, client, pa, "Bin")
    child_b = _seed_child_with_events(db, client, pb, "Bo")

    csrf = login(client, EMAIL_A)
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert csrf in dash.text

    rep = client.get(f"/parent/children/{child_a.id}/report?days=7")
    assert rep.status_code == 200
    data = rep.json()
    assert data["today_min"] == 25
    assert data["blocked_total"] == 2
    assert data["top_apps"][0]["subject"] == "scratch.exe"
    assert data["top_domains"][0]["subject"] == "vio.edu.vn"

    csv_resp = client.get(f"/parent/children/{child_a.id}/report.csv?days=7")
    assert csv_resp.status_code == 200
    assert csv_resp.text.startswith("\ufeff")
    assert "'=CMD|calc" in csv_resp.text

    # Anti-IDOR: parent A cannot access parent B's reports or switch to B's child-view
    assert client.get(f"/parent/children/{child_b.id}/report").status_code == 404
    assert client.get(f"/parent/children/{child_b.id}/report.csv").status_code == 404
    assert (
        client.post(
            f"/parent/children/{child_b.id}/child-view-session",
            headers={"X-CSRF-Token": csrf},
        ).status_code
        == 404
    )


def test_child_view_switch_and_nt5_parity(
    client: TestClient, db: Session, make_parent: Callable[[str], Parent]
) -> None:
    pa = make_parent(EMAIL_A)
    child_a = _seed_child_with_events(db, client, pa, "Na")

    csrf = login(client, EMAIL_A)
    parent_report = client.get(f"/parent/children/{child_a.id}/report?days=7").json()

    sw = client.post(
        f"/parent/children/{child_a.id}/child-view-session",
        headers={"X-CSRF-Token": csrf},
    )
    assert sw.status_code == 200
    assert sw.json()["role"] == "child_view"

    # Now browser is in read-only child_view mode
    assert client.get("/child-view").status_code == 200
    assert client.get("/dashboard", follow_redirects=False).headers["location"] == "/child-view"
    assert client.get("/parent/children").status_code == 403

    me = client.get("/child/me").json()
    assert me["nickname"] == "Na"

    child_report = client.get("/child/report?days=7").json()
    assert child_report == parent_report

    audit = client.get("/child/audit?page_size=20").json()
    assert audit["items"]
    for item in audit["items"]:
        assert item["who"] and "undefined" not in item["who"]
        assert item["summary"] != "Có một thay đổi."
