# OpenGuard Kids

> **"Công cụ đồng hành, không phải phần mềm theo dõi lén"** — Đồ án môn học Lập trình mạng / Socket (Khoa CNTT, HCMUS).

## 1. Cấu trúc dự án

- `/agent`: Mã nguồn `OGK-Agent` chạy trên Windows 10/11 (x64) gồm Windows Service (`LocalSystem`) và Tray UI (phiên người dùng).
- `/server`: Mã nguồn `OGK-Server` (FastAPI, SQLite + WAL, SQLAlchemy, Uvicorn + TLS 1.2+).
- `/dashboard`: Giao diện web cho phụ huynh và chế độ xem minh bạch cho trẻ (`child-view`).
- `/tests`: Bộ kiểm thử tự động (`unit/` và `integration/`) cùng dữ liệu kiểm thử sạch (`data/`).
- `/docs`: Tài liệu báo cáo và phụ lục kỹ thuật.
- `/demo`: Video demo và ảnh chụp kết quả kiểm thử.

## 2. Yêu cầu môi trường

- Python 3.11+ (x64)
- Windows 10/11 (x64) cho `OGK-Agent`

## 3. Khởi tạo môi trường phát triển (Dev)

Khuyến nghị tạo `venv` ngoài thư mục đồng bộ OneDrive (ví dụ `C:\venvs\`):

### Server
```powershell
python -m venv C:\venvs\ogk-server
C:\venvs\ogk-server\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r server\requirements.txt -r requirements-dev.txt
```

### Agent (Windows)
```powershell
python -m venv C:\venvs\ogk-agent
C:\venvs\ogk-agent\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r agent\requirements.txt
```

## 4. Tài khoản Demo & Hướng dẫn cài đặt 15 phút

### Tài khoản demo (dữ liệu mẫu)
Chạy ở thư mục gốc repo (dùng venv server):
```powershell
C:\venvs\ogk-server\Scripts\python.exe server\scripts\gen_secrets.py        # tạo .env + khóa ký policy (1 lần)
C:\venvs\ogk-server\Scripts\python.exe -m alembic -c server\alembic.ini upgrade head
C:\venvs\ogk-server\Scripts\python.exe server\scripts\seed.py --password "<mật khẩu ≥10 ký tự>"
```

| Mục | Giá trị |
|---|---|
| Phụ huynh demo | `me.lan@demo.example` — tên hiển thị "Mẹ Lan" |
| Mật khẩu | giá trị `--password` (hoặc `OGK_SEED_PASSWORD`); bỏ trống → sinh ngẫu nhiên và in ra **một lần** |
| Trẻ | "Bin" và "Na", nhóm tuổi 6–11, mỗi trẻ có policy mặc định v1 (đã ký Ed25519) |
| Mã ghép thiết bị | 8 ký tự, in ra khi chạy seed, hạn 10 phút, dùng 1 lần — chạy lại `seed.py` để lấy mã mới |

Seed chạy lại nhiều lần được (không tạo trùng), và từ chối chạy khi `OGK_ENV=production`.
Không có mật khẩu nào được ghi sẵn trong mã nguồn (F5-5).

*(Hướng dẫn cài agent 15 phút sẽ bổ sung khi hoàn thiện `/agent`.)*
