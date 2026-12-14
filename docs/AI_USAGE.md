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
