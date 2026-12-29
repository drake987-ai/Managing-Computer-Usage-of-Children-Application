# OpenGuard Kids

> **"Công cụ đồng hành, không phải phần mềm theo dõi lén"** — Đồ án môn học Mạng máy tính (Khoa CNTT, HCMUS).

## 1. Cấu trúc dự án

- `/agent`: Mã nguồn `OGK-Agent` chạy trên Windows 10/11 (x64) gồm Windows Service (`LocalSystem`) và Tray UI (phiên người dùng).
- `/server`: Mã nguồn `OGK-Server` (FastAPI, SQLite + WAL, SQLAlchemy, Uvicorn + TLS 1.2+).
- `/dashboard`: Giao diện web cho phụ huynh và chế độ xem minh bạch cho trẻ (`child-view`).
- `/tests`: Bộ kiểm thử tự động (`unit/` và `integration/`) cùng dữ liệu kiểm thử sạch (`data/`).
- `/docs`: Báo cáo chính (`BaoCao.docx`), phụ lục M1–M6 (`BaoCaoKyThuatMang.pdf`, bản chữ `.md`), `PRIVACY.md`, `THREATMODEL.md`, `AI_USAGE.md`, `TEST_MATRIX.md`. Hướng dẫn cài và thử nghiệm nằm trong `docs/phu-luc/`, số liệu và ảnh trong `docs/measurements/`.
- `/tools`: Công cụ nghiệm thu và đo lường (`python -m tools.acceptance auto`, xem `docs/phu-luc/NGHIEM_THU.md`; thử chịu lỗi: `docs/phu-luc/THU_NGHIEM_MANG.md` mục M5; thử đường vòng: `docs/phu-luc/THU_NGHIEM_MANG.md` mục M3).
- `/demo`: Video demo và ảnh chụp kết quả kiểm thử.

## 2. Yêu cầu môi trường

- Python 3.13 (x64), phiên bản nhóm dùng để cài đặt và demo; mã tương thích từ 3.11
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

### Chạy server qua HTTPS (TLS ≥ 1.2, F5-3)
```powershell
# Tạo CA lab + chứng chỉ server (thêm --host <IP VM> cho mỗi địa chỉ agent sẽ gọi), ghi đường dẫn vào .env
C:\venvs\ogk-server\Scripts\python.exe server\scripts\make_lab_ca.py --host localhost --host 127.0.0.1 --update-env
powershell -ExecutionPolicy Bypass -File server\scripts\run_server.ps1     # https://127.0.0.1:8443
```
- Chứng chỉ và khóa nằm trong `.secrets/tls/` (không commit). Chạy lại `make_lab_ca.py` giữ nguyên CA → **pin CA không đổi**; `--force` tạo CA mới.
- Script in **SPKI pin** (SHA-256, base64) của CA và server — agent lưu pin khi ghép đôi và từ chối server không khớp.
- Server không chạy HTTP trần: thiếu `OGK_TLS_CERT_PATH`/`OGK_TLS_KEY_PATH` → dừng với hướng dẫn. Đổi `OGK_HOST=0.0.0.0` khi agent chạy ở VM khác.

### Ghép đôi máy của trẻ (P-1)
Chép `.secrets/tls/ca.pem` (chỉ chứng chỉ công khai, **không** chép khóa CA) sang máy của trẻ, rồi chạy trong PowerShell **Run as Administrator** ở thư mục gốc repo:
```powershell
$env:PYTHONPATH = "agent\src"
C:\venvs\ogk-agent\Scripts\python.exe -m service enroll --server https://<IP server>:8443 `
    --code <mã 8 ký tự> --ca-cert ca.pem --pin <SPKI pin CA do make_lab_ca.py in ra>
```
- Sai pin → từ chối trước khi kết nối. Server có chứng chỉ không do CA lab cấp → không gửi gì (F5-3).
- Dữ liệu agent ở `%ProgramData%\OpenGuardKids\` (chỉ SYSTEM/Administrators ghi; `credentials.json` chỉ họ đọc, token mã hóa DPAPI). Dev không cần admin: đặt `$env:OGK_AGENT_DATA_DIR = "C:\tmp\ogk-agent"` (bỏ qua bước khóa ACL).
- Ghép đôi lại máy đã ghép: thêm `--force`.

### Cài agent thành Windows Service [ADMIN]
Sau khi ghép đôi, trong PowerShell **Run as Administrator** ở thư mục gốc repo:
```powershell
.\agent\scripts\install_service.ps1 -Python C:\venvs\ogk-agent\Scripts\python.exe
```
- Cài service `OpenGuardKids` (LocalSystem, tự khởi động, hiện rõ trong `services.msc`), Recovery Options khởi động lại sau 5 s/5 s/30 s (`sc qfailure OpenGuardKids` để xem), trỏ DNS về bộ lọc cục bộ (`dns apply`) và nhập chính sách tắt DoH của trình duyệt.
- Chạy thử không cần service (dev/demo): `python -m service run` (dev: `$env:OGK_DNS_PORT = "15353"`, `$env:OGK_DNS_UPSTREAM = "<DNS router>"`).
- **Gỡ** (F4-5): `.\agent\scripts\uninstall_service.ps1 -Python …` — hỏi mật khẩu phụ huynh (server kiểm; mất mạng → mật khẩu mở khóa tại máy), sai 5 lần → khóa 15 phút; đúng → dừng service, trả DNS như cũ, xóa service + dữ liệu. Mỗi lần gỡ/thử sai đều ghi nhật ký phụ huynh và trẻ xem được.

Cài trên máy ảo từ đầu, thứ tự kiểm thử và cách xử lý lỗi: `docs/phu-luc/CAI_DAT_VM.md`. Icon khay được cài cùng service và tự chạy khi đăng nhập.
