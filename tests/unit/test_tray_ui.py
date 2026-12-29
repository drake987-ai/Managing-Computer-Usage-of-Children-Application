"""Unit tests for Tray UI state models, MockServiceClient, and mascot assets."""

from __future__ import annotations

import dataclasses

import pytest

from tray_ui.ipc_client import MockServiceClient
from tray_ui.models import (
    REASON_CODES,
    AppGroupBudget,
    ChildRequestItem,
    DailyStat,
    WarningStage,
    compute_streak,
    compute_warning_stage,
    format_duration_mmss,
    format_minutes_vi,
    normalize_subject,
    summarize_period,
)
from tray_ui.theme import (
    ASSETS_DIR,
    MASCOT_BASE_PATH,
    PALETTE,
    TRAY_ICO_PATH,
    TRAY_ICON_PATH,
    build_app_stylesheet,
)


def test_mascot_and_tray_assets_exist() -> None:
    """NT1: có đủ tệp icon khay và mascot."""
    assert ASSETS_DIR.is_dir()
    assert MASCOT_BASE_PATH.is_file()
    assert TRAY_ICON_PATH.is_file()
    assert TRAY_ICO_PATH.is_file()


def test_compute_warning_stage_transitions() -> None:
    """F1-4: mốc hiển thị 10/5/1 phút → ân hạn 60 giây → khóa."""
    assert compute_warning_stage(900, 60, False) == WarningStage.NONE
    assert compute_warning_stage(600, 60, False) == WarningStage.MIN_10
    assert compute_warning_stage(300, 60, False) == WarningStage.MIN_5
    assert compute_warning_stage(60, 60, False) == WarningStage.MIN_1
    assert compute_warning_stage(0, 45, False) == WarningStage.GRACE_60S
    assert compute_warning_stage(0, 0, False) == WarningStage.LOCKED
    assert compute_warning_stage(500, 60, True) == WarningStage.LOCKED


def test_streak_and_period_summary() -> None:
    """F3-3: chuỗi ngày đúng hạn mức và tổng kết kỳ trên màn hình của trẻ."""
    history = [
        DailyStat("2026-12-10", "T5", 40, 60, 0, 90),  # over (100 > 90)
        DailyStat("2026-12-11", "T6", 30, 50, 10, 90),  # ok (90)
        DailyStat("2026-12-12", "T7", 30, 70, 20, 120),  # ok (120)
        DailyStat("2026-12-13", "CN", 45, 60, 10, 120),  # ok (115)
    ]
    assert compute_streak(history) == 3

    summary = summarize_period(history, days=3)
    assert summary["days"] == 3
    assert summary["study_min"] == 105
    assert summary["entertainment_min"] == 180
    assert summary["other_min"] == 40
    assert summary["on_target_days"] == 3


def test_formatting_helpers() -> None:
    """F3-3: thời lượng hiển thị bằng tiếng Việt dễ đọc."""
    assert format_duration_mmss(305) == "05:05"
    assert format_duration_mmss(3900) == "1g 05p"
    assert format_minutes_vi(90) == "1 giờ 30 phút"
    assert format_minutes_vi(45) == "45 phút"


def test_unused_group_has_an_empty_bar() -> None:
    """F1-1: nhóm chưa dùng phút nào thì thanh trống, kể cả nhóm không giới hạn riêng."""
    assert AppGroupBudget("study", "Học tập", 0, None, "#000").bar() == (0, 100)
    assert AppGroupBudget("study", "Học tập", 130, None, "#000").bar() == (100, 100)
    assert AppGroupBudget("games", "Trò chơi", 50, 45, "#000").bar() == (45, 45)
    assert AppGroupBudget("games", "Trò chơi", 0, 0, "#000").bar() == (0, 1)


def test_demo_mode_has_no_week_view_link() -> None:
    """NT5, D-009: --demo không có server → không mở trang; tray giải thích bằng lời."""
    assert MockServiceClient().week_view_url() is None


def test_mock_service_requests_and_demo_events() -> None:
    """NT3, NT4, NT6: bản demo có xin thêm giờ, thông báo chặn và tài nguyên khẩn cấp (111)."""
    client = MockServiceClient(initial_remaining_sec=2500)
    snap = client.get_snapshot()
    assert len(snap.today_schedule_slots) == 48
    assert len(snap.daily_history) == 30
    assert any(res.value == "111" for res in snap.emergency_resources)

    req = client.submit_more_time("homework")
    assert req.kind == "more_time"
    assert req.status == "pending"

    client.trigger_demo_event("approve_15m")
    after_approve = client.get_snapshot()
    assert after_approve.bonus_min == 15
    assert any(r.id == req.id and r.status == "approved" for r in after_approve.requests)

    client.trigger_demo_event("block_app")
    assert client.get_snapshot().latest_block is not None
    client.dismiss_block_notice()
    assert client.get_snapshot().latest_block is None

    client.trigger_demo_event("lock_schedule")
    assert client.get_snapshot().is_locked is True
    client.trigger_demo_event("reset_day")
    assert client.get_snapshot().is_locked is False


def test_legitimate_uninstall_validation() -> None:
    """F4-5: bản demo chỉ cho gỡ khi đúng mật khẩu phụ huynh và báo có ghi nhật ký."""
    demo_pw = "MeLan@Test2026!"
    client = MockServiceClient(uninstall_secret=demo_pw)
    ok_short, _ = client.request_uninstall("123")
    assert ok_short is False

    ok_wrong, _ = client.request_uninstall("wrong-password-123")
    assert ok_wrong is False

    ok_valid, msg = client.request_uninstall(demo_pw)
    assert ok_valid is True
    assert "nhật ký" in msg.lower()


def test_child_request_has_no_free_text_field() -> None:
    """D-007, NT2: yêu cầu của trẻ chỉ có reason_code định sẵn, không có ô chữ tự do."""
    fields = {f.name for f in dataclasses.fields(ChildRequestItem)}
    assert "note" not in fields
    assert fields >= {"kind", "subject", "reason_code", "status"}


def test_reason_codes_match_server_enum() -> None:
    """NT3, D-007: danh sách mã lý do của tray khớp CHECK constraint phía server."""
    from app.db.models import REASON_CODES as SERVER_REASON_CODES

    assert REASON_CODES == SERVER_REASON_CODES


def test_mock_rejects_unknown_reason_code() -> None:
    """NT3, D-007: mã lý do ngoài danh sách bị từ chối."""
    client = MockServiceClient()
    with pytest.raises(ValueError):
        client.submit_more_time("Em muốn chơi thêm")


def test_more_time_request_has_no_minutes() -> None:
    """NT3, D-016: trẻ chỉ xin thêm giờ; số phút do phụ huynh chọn khi duyệt."""
    req = MockServiceClient().submit_more_time("almost_done")
    assert req.subject is None
    assert req.reason_code == "almost_done"


@pytest.mark.parametrize(
    "bad",
    ["https://vi.wikipedia.org/wiki/Trang", "vi.wikipedia.org/wiki", "C:\\game.exe", "", "a b"],
)
def test_wrong_block_subject_is_never_a_url(bad: str) -> None:
    """F3-1, NT2: subject là tên ứng dụng / tên miền, không phải URL đầy đủ."""
    with pytest.raises(ValueError):
        normalize_subject(bad)
    with pytest.raises(ValueError):
        MockServiceClient().submit_wrong_block(bad, "homework")


def test_wrong_block_report_uses_blocked_subject() -> None:
    """NT3, NT4: báo chặn nhầm dùng đúng tên miền vừa bị chặn."""
    client = MockServiceClient()
    client.trigger_demo_event("block_domain")
    snap = client.get_snapshot()
    assert "social-demo.example" in snap.recent_blocked_subjects
    req = client.submit_wrong_block("Social-Demo.example", "homework")
    assert req.kind == "wrong_block"
    assert req.subject == "social-demo.example"


def test_daily_quota_counts_study_time() -> None:
    """D-017, F1-1: hạn mức ngày tính mọi thời gian, kể cả app học tập."""
    day = DailyStat(
        "2026-12-15", "T3", study_min=60, entertainment_min=40, other_min=0, quota_min=90
    )
    assert day.non_study_min == 40
    assert day.within_limit is False


def test_mock_today_matches_live_usage() -> None:
    """F1-1, D-017: dữ liệu demo hôm nay khớp số phút đã dùng hiển thị trên vòng quota."""
    snap = MockServiceClient().get_snapshot()
    assert snap.daily_history[-1].total_min == snap.quota_used_min
    assert sum(g.used_min for g in snap.app_groups) == snap.quota_used_min


def test_uninstall_locks_after_five_failures() -> None:
    """D-015, F4-5: sai mật khẩu phụ huynh 5 lần → khóa chức năng gỡ 15 phút."""
    now = [1000.0]
    client = MockServiceClient(uninstall_secret="MeLan@Test2026!", clock=lambda: now[0])
    for _ in range(5):
        ok, _msg = client.request_uninstall("wrong-password-123")
        assert ok is False
    ok, msg = client.request_uninstall("MeLan@Test2026!")
    assert ok is False
    assert "thử lại sau" in msg
    now[0] += 15 * 60 + 1
    ok, _msg = client.request_uninstall("MeLan@Test2026!")
    assert ok is True


def test_theme_forces_explicit_light_label_and_menu_colors() -> None:
    """F3-3: Ensure Windows Dark Mode cannot leave labels faded on light cards."""
    qss = build_app_stylesheet()
    assert f"color: {PALETTE['text_primary']};" in qss
    assert "QLabel" in qss
    assert "QComboBox QAbstractItemView" in qss
    assert "QMenu" in qss


def test_tray_settings_and_theme_font_variants(tmp_path) -> None:
    """F3-3, F3-7: cài đặt tray (giao diện, cỡ chữ, nhắc nghỉ mắt) lưu/đọc được, giá trị lạ về
    mặc định."""
    from tray_ui.settings import TraySettings, load_tray_settings, save_tray_settings
    from tray_ui.theme import DARK_PALETTE

    path = tmp_path / "tray_settings.json"
    cfg = TraySettings(
        theme="dark",
        eye_rest_min=45,
        sound_enabled=False,
        sound_kind="drop",
        font_size="large",
    )
    save_tray_settings(cfg, path)
    loaded = load_tray_settings(path)
    assert loaded == cfg

    # Invalid values normalize safely
    bad = TraySettings(theme="neon", eye_rest_min=99, sound_kind="siren", font_size="huge")
    norm = bad.normalized()
    assert norm.theme == "light"
    assert norm.eye_rest_min == 20
    assert norm.sound_kind == "chime"
    assert norm.font_size == "medium"

    dark_qss = build_app_stylesheet("dark", "large")
    assert DARK_PALETTE["bg_canvas"] in dark_qss
    assert "font-size: 15px;" in dark_qss
    assert "font-size: 12px;" in build_app_stylesheet("light", "small")
    assert "font-size: 13px;" in build_app_stylesheet("light", "medium")


def test_companion_tip_streak_badges_and_all_10_mascot_assets() -> None:
    """F3-3: huy hiệu, lời khuyên và đủ hình mascot cho mọi trạng thái."""
    from tray_ui.models import MascotMood, companion_tip, streak_badge
    from tray_ui.theme import ASSETS_DIR

    assert streak_badge(0) is None
    assert streak_badge(3) == ("Khởi đầu đẹp", "3 ngày giữ nhịp")
    assert streak_badge(7) == ("Tuần lễ cân bằng", "7 ngày giữ nhịp")
    assert streak_badge(14) == ("Nhịp sinh hoạt vàng", "14 ngày giữ nhịp")
    assert streak_badge(30) == ("Nhà thám hiểm bền bỉ", "30 ngày giữ nhịp")

    for mood in MascotMood:
        assert (ASSETS_DIR / f"mascot_{mood.value}.png").exists(), mood.value

    snap = MockServiceClient().get_snapshot()
    mood, tip = companion_tip(snap)
    assert isinstance(mood, MascotMood) and 5 < len(tip) < 120
