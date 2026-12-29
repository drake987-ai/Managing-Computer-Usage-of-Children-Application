"""Turns a recording into the rows of the M5 table."""

from __future__ import annotations

from tools.resilience.observe import Recording

SERVICE, FILTER, WEB, SERVER = "service", "bo_loc", "dns_ngoai", "may_chu"
LABEL = {
    SERVICE: "Service agent trả lời",
    FILTER: "Bộ lọc chặn đúng miền cấm",
    WEB: "Phân giải được tên miền ngoài",
    SERVER: "Kết nối được máy chủ OpenGuard",
}


def _sec(value: float | None) -> str:
    return "chưa có lại" if value is None else f"{value:.1f} giây".replace(".", ",")


def summary(rec: Recording, scenario: str) -> list[tuple[str, str]]:
    """[(what, measured)]"""
    rows: list[tuple[str, str]] = []
    for name, track in rec.tracks.items():
        for down, up in track.outages():
            rows.append((f"{LABEL[name]}: gián đoạn", _sec(None if up is None else up - down)))
    main = SERVICE if scenario == "kill" else SERVER
    outages = rec.tracks[main].outages()
    if not outages:
        return [*rows, ("Kết luận", f"không thấy sự cố nào ở “{LABEL[main]}” — thử lại")]
    down, up = outages[0]
    if scenario == "kill":
        pair = None if up is None else rec.around(down, up)
        if pair is not None:
            a, b = pair
            rows.append(("Giờ đã dùng trước → sau", f"{a.used_sec:.0f} → {b.used_sec:.0f} giây"))
            rows.append(("Phiên bản luật trước → sau", f"{a.policy_version} → {b.policy_version}"))
        return rows
    end = rec.seconds if up is None else up
    broken = [d for d, u in rec.tracks[FILTER].outages() if d < end and (u is None or u > down)]
    rows.append(("Khi mất kết nối, bộ lọc", "có lúc ngừng chặn" if broken else "vẫn chặn"))
    during = [s for s in rec.snapshots if down <= s.t <= end]
    if during:
        counted = during[-1].used_sec - during[0].used_sec
        rows.append(("Khi mất kết nối, giờ dùng tăng thêm", _sec(counted)))
    if up is not None:
        synced = rec.synced_after(up)
        rows.append(
            ("Có kết nối lại → đồng bộ xong", _sec(None if synced is None else synced - up))
        )
    return rows
