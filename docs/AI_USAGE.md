# Khai báo sử dụng công cụ AI (D-9)

Nhóm sử dụng **Claude Code** (Anthropic) làm trợ lý lập trình trong suốt đồ án. Mọi phần do AI sinh ra đều được thành viên trong nhóm đọc lại, chạy kiểm thử và có thể giải thích khi vấn đáp.

## Nguyên tắc sử dụng
- AI không được dùng để tạo dữ liệu kiểm thử chứa nội dung người lớn hay truy cập các trang như vậy (F2-9).
- Kết quả đo lường (M4), thử nghiệm đường vòng (M3) và chịu lỗi (M5) là số liệu **thực đo** trên máy/VM của nhóm, không do AI tạo.
- Quyết định thiết kế quan trọng do nhóm chốt, có ghi lý do.

## Nhật ký sử dụng
| Ngày | Task | Phần (file/module) | Công cụ | AI đã làm gì | Cách kiểm chứng | Người review |
|---|---|---|---|---|---|---|
| 2026-12-14 | Thiết lập | Cấu hình quy trình làm việc với AI | Claude Code (Claude Opus 5.5) | Trích đặc tả từ đề bài, soạn lộ trình phase và quy trình làm việc | Nhóm đối chiếu đặc tả rút gọn với PDF đề bài | (cần điền) |
| 2026-12-14 | P0-T1…T4 | `pyproject.toml`, `pytest.ini`, `server/app/core/config.py`, `server/scripts/gen_secrets.py`, `server/app/db/{base,session,models}.py`, `server/alembic/`, `server/app/main.py`, `tests/` | Claude Code (Claude Opus 5.5) | Sinh code cấu hình, mô hình dữ liệu, migration đầu tiên, app factory + `/healthz` và 23 test | `pytest -q -m "not admin"`: 23 passed; `ruff check`/`format --check` sạch; chạy `alembic upgrade head` thật trên DB trống | (cần điền) |
| 2026-12-14 | P0-T5…T6 | `server/scripts/seed.py`, `server/app/data/default_policy_6_11.json`, `docs/PRIVACY.md`, `tests/unit/test_privacy_doc.py` | Claude Code (Claude Opus 5.5) | Sinh script seed dữ liệu demo, policy mặc định 6–11, bản nháp PRIVACY.md và test phủ 100% cột | `pytest -q -m "not admin"`: 33 passed; ruff sạch | (cần điền) |
| 2026-12-14 | P1-T1…T4, P1-T10 | `server/app/core/{security,ratelimit,websession,csrf,crypto}.py`, `server/app/db/scoping.py`, `server/app/api/{deps,auth,parent}.py`, `server/app/services/{audit,devices}.py`, `tests/unit/test_{security,ratelimit,scoping,crypto}.py`, `tests/integration/test_{auth_session,roles_idor,parent_children_devices}.py` | Claude Code (Claude Opus 5.5) | Sinh code xác thực (argon2id, khóa tạm, rate-limit), phiên + CSRF, phân quyền 3 vai trò + truy vấn theo chủ sở hữu (IDOR), mã hóa AES-GCM, CRUD trẻ/thiết bị + thu hồi; 75 test mới | `pytest -q -m "not admin"`: 108 passed; ruff sạch; test IDOR giữa 2 phụ huynh, CSRF, lockout | (cần điền) |
| 2026-12-17 | Rà soát P4 (P4-T2, P4-T3) | `agent/src/tray_ui/` (models, ipc_client, pages, widgets, tray), `tests/unit/test_tray_ui.py`, `agent/requirements.txt` | Claude Code (Claude Opus 5.5) | Rà soát Tray UI PySide6 của PR #4 đối chiếu đề bài; soạn bảng phương án cho các quyết định thiết kế (nhóm chốt); sửa code: lý do định sẵn thay ô chữ tự do, quota tính mọi thời gian, giới hạn số lần nhập sai khi gỡ cài đặt, escape chuỗi hiển thị, giảm dựng lại widget; thêm 13 test | `pytest -q -m "not admin"`: 52 passed; `ruff` sạch; smoke test PySide6 6.12.1 offscreen (12 kịch bản `--demo`); icon khay cần kiểm tra trên Windows thật | (cần điền) |
