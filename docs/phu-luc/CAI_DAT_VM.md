# Cài đặt và kiểm thử trên máy ảo

Tài liệu này dành cho thành viên nhóm, đi từ máy ảo trống đến khi có đủ kết quả cho các bảng nghiệm thu.

**Không cài agent trên máy thật.** Agent khóa màn hình theo lịch và đổi DNS của Windows.

## 1. Mô hình

| Máy | Vai trò | Địa chỉ |
|---|---|---|
| Máy thật | Server, dashboard | `192.168.56.1` (mạng Host-only) |
| Máy ảo Windows 10/11 x64 | Agent, tài khoản trẻ | `192.168.56.x` |

Máy ảo cần hai card mạng: **NAT** để vào Internet và **Host-only** để gặp server. Cấp 4 GB RAM (Windows 10 nhẹ hơn nếu máy thật chỉ có 8 GB), 2 CPU, 50 GB đĩa. Ví dụ dưới đây dùng VirtualBox; xem địa chỉ Host-only của máy thật bằng `ipconfig` nếu khác `192.168.56.1`.

## 2. Máy thật: chạy server

PowerShell ở thư mục gốc dự án. Bỏ qua dòng `gen_secrets.py` nếu đã có tệp `.env`.

```powershell
$py = "C:\venvs\ogk-server\Scripts\python.exe"
& $py server\scripts\gen_secrets.py
& $py -m alembic -c server\alembic.ini upgrade head
& $py server\scripts\seed.py --password "<mật khẩu từ 10 ký tự>"
& $py server\scripts\make_lab_ca.py --host localhost --host 127.0.0.1 --host 192.168.56.1 --update-env
```

1. Ghi lại **SPKI pin của CA** mà lệnh cuối in ra.
2. Mở `.env`, đổi `OGK_HOST=127.0.0.1` thành `OGK_HOST=192.168.56.1`. Server khi đó chỉ nghe trên mạng máy ảo.
3. Mở tường lửa cho riêng mạng đó (PowerShell quản trị, chạy một lần; cổng 8888 dành cho phần thử proxy):
   ```powershell
   New-NetFirewallRule -DisplayName "OGK lab" -Direction Inbound -Action Allow -Protocol TCP `
       -LocalPort 8443,8888 -LocalAddress 192.168.56.1 -RemoteAddress 192.168.56.0/24
   ```
4. Chạy server và để cửa sổ mở:
   ```powershell
   powershell -ExecutionPolicy Bypass -File server\scripts\run_server.ps1
   ```
5. Mở `https://192.168.56.1:8443`, bỏ qua cảnh báo chứng chỉ của lab, đăng nhập `me.lan@demo.example`. Nếu tài khoản đã có từ trước thì mật khẩu cũ vẫn giữ nguyên, `seed.py` không đổi nó.

**Trước khi cài agent, chỉnh chính sách của trẻ trên dashboard**, tab *Chính sách & Lịch 7×48*:

- Lịch: cho phép cả ngày. Lịch mặc định chỉ mở 7:00–20:30 (thứ Bảy, Chủ nhật 8:00–21:00); ngoài giờ đó máy ảo bị khóa liên tục, kể cả tài khoản quản trị.
- Quota: 600 phút. Mặc định 90 phút không đủ cho một buổi thử.
- Chặn nhóm Mạng xã hội, Trò chơi, Không phù hợp lứa tuổi. Bật SafeSearch và chặn DoH.
- Tên miền chặn: `ogk-test.example`, `example.org`.

## 3. Máy ảo: chuẩn bị Windows

1. Cài Windows với tài khoản **quản trị** `phuhuynh`.
2. Tạo tài khoản trẻ (PowerShell quản trị):
   ```powershell
   $pw = Read-Host "Mật khẩu cho tre" -AsSecureString
   New-LocalUser tre -Password $pw
   Add-LocalGroupMember -SID S-1-5-32-545 -Member tre
   ```
3. Đặt múi giờ UTC+7.
4. Cài **Python 3.13 x64 từ python.org**: chọn *Customize installation*, đánh dấu *Install Python 3.13 for all users*. Không dùng bản Microsoft Store, vì service và tài khoản trẻ không dùng được bản đó.
5. Đưa mã nguồn vào máy ảo. Trên máy thật chạy `git archive -o OGK.zip HEAD`, chép `OGK.zip` và `.secrets\tls\ca.pem` sang (thư mục chia sẻ hoặc kéo thả). **Chỉ chép `ca.pem`**, không chép `ca_key.pem` hay `.env`.
6. Giải nén vào `C:\OGK`, đặt `ca.pem` vào `C:\OGK\ca.pem`.
7. Tạo môi trường và khóa quyền ghi (PowerShell quản trị):
   ```powershell
   & "C:\Program Files\Python313\python.exe" -m venv C:\venvs\ogk-agent
   C:\venvs\ogk-agent\Scripts\python.exe -m pip install -r C:\OGK\agent\requirements.txt
   foreach ($d in "C:\OGK", "C:\venvs") {
       icacls $d /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX"
   }
   icacls C:\OGK\docs\measurements /grant "*S-1-5-32-545:(OI)(CI)M"
   ```
   Bước `icacls` là bắt buộc. Thư mục tạo ở `C:\` mặc định cho mọi tài khoản sửa, tức là trẻ có thể sửa mã mà service chạy với quyền cao nhất. Dòng cuối cho phép tài khoản trẻ lưu kết quả đo.
8. Kiểm tra nối được server: `Test-NetConnection 192.168.56.1 -Port 8443` phải có `TcpTestSucceeded : True`.

Chụp snapshot **`truoc-khi-cai`**.

## 4. Chạy đối chứng trước khi cài agent

Đăng nhập bằng `tre`:

```powershell
cd C:\OGK
$py = "C:\venvs\ogk-agent\Scripts\python.exe"
& $py -m tools.bypass truoc
```

Lấy IP của `example.org` trong kết quả rồi chạy lại đầy đủ theo `docs/phu-luc/THU_NGHIEM_MANG.md` mục M3. Sau khi cài agent thì không lấy lại được số liệu này, trừ khi quay về snapshot.

## 5. Ghép đôi và cài service

1. Trên dashboard, tab *Tổng quan*, chọn trẻ rồi bấm **Tạo mã ghép 8 ký tự**. Mã sống 10 phút, dùng một lần.
2. Trên máy ảo, đăng nhập `phuhuynh`, mở PowerShell quản trị:
   ```powershell
   cd C:\OGK
   $py = "C:\venvs\ogk-agent\Scripts\python.exe"
   $env:PYTHONPATH = "C:\OGK\agent\src"
   & $py -m service enroll --server https://192.168.56.1:8443 --code <mã> --ca-cert ca.pem --pin "<pin CA>"
   powershell -ExecutionPolicy Bypass -File agent\scripts\install_service.ps1 -Python $py
   ```
3. Cho trình duyệt trên máy ảo tin chứng chỉ lab, để trẻ mở được trang xem cả tuần: `certutil -addstore Root ca.pem`. Chỉ làm trong máy ảo.
4. Đăng xuất, đăng nhập bằng `tre`. Icon khay phải hiện.

Kiểm tra nhanh, trong PowerShell quản trị ở `C:\OGK`:

| Lệnh | Kết quả cần có |
|---|---|
| `Get-Service OpenGuardKids` | `Running` |
| `sc.exe qfailure OpenGuardKids` | Khởi động lại sau 5000, 5000, 30000 ms |
| `& $py -m service dns status` | Card mạng "→ bộ lọc", có dòng *Upstream gốc* |
| `nslookup www.tiktok.com. 127.0.0.1` | `0.0.0.0` |
| `nslookup vi.wikipedia.org. 127.0.0.1` | Địa chỉ thật |
| Dashboard, tab *Yêu cầu & Thiết bị* | Máy ảo đang kết nối |

Đạt cả sáu dòng thì chụp snapshot **`da-cai`**. Nếu chưa, xem mục 8.

## 6. Thứ tự kiểm thử

Mở PowerShell bằng tài khoản `tre`, trừ khi ghi khác. Dòng `cd` và `$py` như ở mục 4.

| # | Việc | Lệnh hoặc tài liệu | Thời gian |
|---|---|---|---|
| 1 | Bộ lọc DNS | `& $py -m tools.acceptance dns`, rồi `docs/phu-luc/KIEM_CHUNG_DNS.md` | 20 phút |
| 2 | Ảnh Wireshark | `docs/phu-luc/THU_NGHIEM_MANG.md` mục M1 | 30 phút |
| 3 | Đường vòng bằng script | `& $py -m tools.bypass sau …`, cùng tham số với lần "trước" | 10 phút |
| 4 | Hiệu năng (PowerShell **quản trị**) | `docs/phu-luc/THU_NGHIEM_MANG.md` mục M4b | 10 phút |
| 5 | Ứng dụng đổi tên | `docs/phu-luc/NGHIEM_THU.md` mục 5 | 10 phút |
| 6 | Chịu lỗi | `docs/phu-luc/THU_NGHIEM_MANG.md` mục M5 | 45 phút |
| 7 | Đếm giờ, lịch, quota | `docs/phu-luc/NGHIEM_THU.md` mục 4 | 80 phút |
| 8 | Đường vòng bằng tay | `docs/phu-luc/THU_NGHIEM_MANG.md` mục M3; quay về `da-cai` sau mỗi thử nghiệm khởi động | 60 phút |
| 9 | Gỡ cài đặt | Mục 7 | 25 phút |

Ba lưu ý:

- **Mất mạng (việc 6):** máy ảo có hai card. Tắt cả hai: `Get-NetAdapter | Disable-NetAdapter -Confirm:$false`, bật lại bằng `Get-NetAdapter | Enable-NetAdapter`.
- **Lùi đồng hồ (việc 7):** tắt *Set time automatically* trong Windows. Nếu đã cài Guest Additions, giờ máy ảo tự chỉnh lại theo máy thật; khi máy ảo tắt, chạy trên máy thật: `VBoxManage setextradata "<tên máy ảo>" "VBoxInternal/Devices/VMMDev/0/Config/GetHostTimeDisabled" 1`.
- **Máy ảo bị khóa liên tục:** trên dashboard, đổi lịch về cho phép cả ngày hoặc bấm tạm nghỉ, rồi mở khóa lại. Không vào được dashboard thì quay về snapshot `da-cai`.

Chép `C:\OGK\docs\measurements` về máy thật **trước mỗi lần quay lại snapshot**, vì quay lại sẽ xóa kết quả mới. Sau đó điền các bảng trong tài liệu tương ứng.

**Sau khi quay lại snapshot `da-cai`, phải ghép đôi lại.** Khóa kết nối của agent được đổi sau mỗi 15 phút và khóa cũ hết giá trị, nên agent trong snapshot vẫn áp dụng luật nhưng không đồng bộ được. Tạo mã ghép mới trên dashboard, rồi trong PowerShell quản trị chạy lại lệnh `enroll` ở mục 5 có thêm `--force`, sau đó `Restart-Service OpenGuardKids`.

## 7. Thử gỡ cài đặt

PowerShell quản trị:

```powershell
powershell -ExecutionPolicy Bypass -File agent\scripts\uninstall_service.ps1 -Python $py
```

1. Nhập sai mật khẩu 5 lần, mỗi lần chạy lại lệnh: lần sau bị khóa 15 phút, không có gì thay đổi trên máy.
2. Chờ 15 phút, nhập đúng mật khẩu phụ huynh.
3. Kiểm tra: `Get-Service OpenGuardKids` báo không tìm thấy, `ipconfig /all` cho thấy DNS như trước khi cài, dashboard có nhật ký gỡ ứng dụng.

## 8. Khi gặp lỗi

| Hiện tượng | Nguyên nhân thường gặp | Cách xử lý |
|---|---|---|
| `Test-NetConnection` thất bại | `OGK_HOST` chưa đổi, thiếu luật tường lửa, hoặc máy thật có luật chặn `python.exe` | Xem lại mục 2; tìm và bỏ luật chặn Python trong *Windows Defender Firewall* |
| Ghép đôi báo sai pin | Dán nhầm pin của server | Dùng pin của **CA** |
| Ghép đôi báo server từ chối | Mã quá 10 phút hoặc đã dùng | Tạo mã mới |
| Script cài báo Python không dùng được | Python cài cho một người dùng hoặc từ Store | Cài lại theo mục 3 bước 4, xóa `C:\venvs\ogk-agent`, tạo lại |
| Service không chạy | Xem *Event Viewer → Windows Logs → Application* | Trong PowerShell quản trị chạy `& $py -m service run` để thấy lỗi, Ctrl+C để dừng |
| Không vào được web nào | Service dừng trong khi DNS trỏ về bộ lọc | `Start-Service OpenGuardKids`; cần Internet ngay thì `& $py -m service dns restore` |
| Không có icon khay | Chưa đăng nhập lại sau khi cài | Đăng xuất rồi đăng nhập. Sau khoảng 2–3 phút không có icon, agent tự dừng kiểm soát |
| Máy không bị khóa hay chặn | Icon khay đã tắt | Đăng nhập lại, chờ 1 phút |
