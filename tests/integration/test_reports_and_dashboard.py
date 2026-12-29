"""Integration tests for Web Dashboard, child-view switch, usage reports, and CSV export."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.crypto import NICKNAME, FieldCipher
from app.db.base import utcnow
from app.db.models import Child, Device, Event, Parent
from app.services.reports import build_child_report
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
    """D-001/CAM3/D-3: chưa đăng nhập → về /login; mọi asset tự host, không tải gì từ bên ngoài
    (không CDN, không font/analytics online)."""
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
    for asset in ("css/app.css", "js/dashboard.js", "js/child_view.js", "js/login.js"):
        body = client.get(f"/static/{asset}").text
        assert "https://" not in body and "//cdn" not in body, asset
    templates_dir = Path(__file__).resolve().parents[2] / "dashboard" / "templates"
    for tpl in templates_dir.glob("*.html"):
        assert "https://" not in tpl.read_text(encoding="utf-8"), tpl.name


def test_parent_report_csv_and_idor_protection(
    client: TestClient, db: Session, make_parent: Callable[[str], Parent]
) -> None:
    """F3-2/F3-6/F5-6: báo cáo (phút hôm nay, số lần chặn, top app, top miền), xuất CSV UTF-8
    chống chèn công thức; PH khác nhà → 404 (IDOR) cả báo cáo, CSV lẫn chế độ trẻ xem."""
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
    """F3-3/NT5/D-009: chế độ trẻ xem chỉ đọc, thấy **cùng** báo cáo với PH và nhật ký thay đổi
    luật bằng lời dễ hiểu; không gọi được API của PH."""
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


def test_child_privacy_consent_and_parent_proposal_flow(
    client: TestClient, db: Session, make_parent: Callable[[str], Parent]
) -> None:
    """NT1/NT2/NT5: child accepts terms & hides optional Top Apps; chart stays intact;
    parent can only propose re-opening (never force)."""
    pa = make_parent(EMAIL_A)
    child = _seed_child_with_events(db, client, pa, "Bin")

    csrf_p = login(client, EMAIL_A)
    sw = client.post(
        f"/parent/children/{child.id}/child-view-session",
        headers={"X-CSRF-Token": csrf_p},
    )
    csrf_c = sw.json()["csrf_token"]

    # Initially terms_accepted is False, detailed boxes default on
    r0 = client.get("/child/privacy").json()
    assert r0["terms_accepted"] is False
    assert r0["share_top_apps"] is True

    # Child accepts terms and turns off Top Apps ranking
    r1 = client.put(
        "/child/privacy",
        json={"terms_accepted": True, "share_top_apps": False},
        headers={"X-CSRF-Token": csrf_c},
    )
    assert r1.status_code == 200
    assert r1.json()["terms_accepted"] is True
    assert r1.json()["share_top_apps"] is False

    # Guaranteed daily chart & totals stay available; Top Apps box is empty; Top Domains stays
    rep_c = client.get("/child/report?days=7").json()
    assert rep_c["today_min"] == 25
    assert rep_c["period_total_min"] == 25
    assert rep_c["share_top_apps"] is False
    assert rep_c["top_apps"] == []
    assert rep_c["top_domains"][0]["subject"] == "vio.edu.vn"

    # Parent logs back in, sees empty Top Apps box, and sends respectful proposal
    csrf_p2 = login(client, EMAIL_A)
    rep_p = client.get(f"/parent/children/{child.id}/report?days=7").json()
    assert rep_p["top_apps"] == [] and rep_p["share_top_apps"] is False

    prop = client.post(
        f"/parent/children/{child.id}/privacy-proposal",
        json={"field": "share_top_apps"},
        headers={"X-CSRF-Token": csrf_p2},
    )
    assert prop.status_code == 200
    assert prop.json()["share_top_apps"] is False  # never forced on
    assert prop.json()["pending_proposals"] == ["share_top_apps"]

    # Child accepts proposal -> Top Apps returns and pending proposal clears
    sw2 = client.post(
        f"/parent/children/{child.id}/child-view-session",
        headers={"X-CSRF-Token": csrf_p2},
    )
    csrf_c2 = sw2.json()["csrf_token"]
    r2 = client.put(
        "/child/privacy",
        json={"share_top_apps": True},
        headers={"X-CSRF-Token": csrf_c2},
    )
    assert r2.status_code == 200
    assert r2.json()["pending_proposals"] == []
    assert client.get("/child/report?days=7").json()["top_apps"][0]["subject"] == "scratch.exe"


def test_report_has_one_point_per_day_and_top_10(
    db: Session, make_parent: Callable[[str], Parent]
) -> None:
    """F3-2: biểu đồ tuần có đủ 7 điểm theo ngày giờ Việt Nam (kể cả ngày trống); top 10 app và
    top 10 miền xếp giảm dần; số lần chặn đúng theo ngày."""
    parent = make_parent(EMAIL_A)
    child = Child(parent_id=parent.id, nickname_enc=b"x", age_band="6-11")
    db.add(child)
    db.flush()
    device = Device(child_id=child.id, label="Laptop", fingerprint_hash="b" * 64)
    db.add(device)
    db.flush()
    now = datetime(2026, 12, 16, 5, 0, tzinfo=UTC)  # 12:00 in Vietnam
    # 23:30 on 14/12 in Vietnam is still 14/12, although 00:30 on 15/12 is also 14/12 in UTC.
    late, after_midnight = (
        datetime(2026, 12, 14, 16, 30, tzinfo=UTC),
        datetime(2026, 12, 14, 17, 30, tzinfo=UTC),
    )
    rows = [("app_stop", f"app{i:02}.exe", 60 * i, late) for i in range(1, 13)]
    rows += [("app_stop", "app12.exe", 600, after_midnight)]
    rows += [
        ("domain_query", f"site{i:02}.example", 0, late) for i in range(1, 13) for _ in range(i)
    ]
    rows += [("blocked_domain", "social-demo.example", 0, late)] * 2
    db.add_all(
        Event(
            ts=ts,
            device_id=device.id,
            child_id=child.id,
            type=kind,
            subject=subject,
            duration_sec=sec,
            idempotency_key=f"k{i}",
        )
        for i, (kind, subject, sec, ts) in enumerate(rows)
    )
    db.commit()

    report = build_child_report(db, child.id, days=7, now=now)
    assert [p.date for p in report.daily] == [f"2026-12-{d}" for d in range(10, 17)]
    minutes = {p.date: p.minutes for p in report.daily}
    assert minutes["2026-12-14"] == sum(range(1, 13))
    assert minutes["2026-12-15"] == 10
    assert minutes["2026-12-16"] == 0
    assert {p.date: p.blocked_count for p in report.daily}["2026-12-14"] == 2
    assert [a.subject for a in report.top_apps] == [f"app{i:02}.exe" for i in range(12, 2, -1)]
    assert [d.subject for d in report.top_domains] == [
        f"site{i:02}.example" for i in range(12, 2, -1)
    ]
