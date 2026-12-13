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

*(Sẽ bổ sung chi tiết khi hoàn thiện `/server` và `/agent`.)*
