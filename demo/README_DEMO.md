# Hướng dẫn chạy Demo 1-Click & Kịch bản thuyết trình 15 phút

## 1. Cách khởi chạy 1-Click (An toàn, không cần quyền Admin)

Nhấp đúp vào **`demo\start_demo.bat`** hoặc chạy từ PowerShell tại thư mục gốc dự án:

```powershell
powershell -ExecutionPolicy Bypass -File demo\start_demo.ps1
```

Script sẽ tự động thực hiện trọn bộ 6 bước:
1. Sinh `.env`, khóa ký chính sách Ed25519 và chứng chỉ TLS lab (`.secrets/tls/`) nếu chưa có.
2. Chạy migration (`alembic upgrade head`) và seed dữ liệu mẫu (`me.lan@demo.example`, 2 bé Bin & Na).
3. Mở cửa sổ **OGK-Server** (`https://127.0.0.1:8443`) và chờ `/healthz` sẵn sàng.
4. Tự động ghép đôi Agent vào thư mục riêng `demo\.runtime\agent_data` (không đụng `C:\ProgramData`, không đổi DNS card mạng Windows).
5. Mở cửa sổ **OGK-Agent Service** (bộ lọc web ở cổng thử nghiệm `15353`, tự lấy DNS của máy làm DNS gốc) và **OGK-Tray UI** (giao diện máy trẻ có mascot **4chi**).
6. Mở trình duyệt tới `https://127.0.0.1:8443/login` và in sẵn email + mật khẩu phiên demo.

> **Lưu ý khi trình duyệt hiện cảnh báo chứng chỉ tự ký (self-signed):** Đây là chứng chỉ CA lab (F5-3, không tốn phí mua domain thật). Chọn **Advanced → Proceed to 127.0.0.1** để vào Dashboard.

> **Thử bộ lọc web:** chạy `C:\venvs\ogk-agent\Scripts\python.exe -m dnslib.client --server 127.0.0.1:15353 www.tiktok.com`, kết quả phải có `A 0.0.0.0` và khay hiện lý do chặn. Bản demo không đổi DNS của Windows nên trình duyệt trên máy này không bị lọc; muốn lọc cả trình duyệt thì cài bản đầy đủ trên máy ảo theo `docs/phu-luc/CAI_DAT_VM.md`.

> **Agent demo khóa màn hình thật** khi hết hạn mức hoặc ngoài khung giờ của trẻ (mặc định 7:00–20:30, cuối tuần 8:00–21:00). Nên chạy trên máy ảo, hoặc chỉ chạy trong khung giờ đó.

> **Cách dừng sau khi demo:** Nhấn `Ctrl + C` hoặc đóng 3 cửa sổ PowerShell (`OGK-Server`, `OGK-Agent Service`, `OGK-Tray UI`).

---

## 2. Kịch bản Demo 15 phút gợi ý

| Thời gian | Phần trình bày | Thao tác minh họa trực tiếp |
|---|---|---|
| **0:00 – 2:00** | Khởi chạy & Tổng quan kiến trúc | Chạy `demo\start_demo.bat`. Giải thích mô hình 3 thành phần: HTTPS Server (FastAPI + SQLite WAL + TLS 1.2+), Agent Service (Python + local IPC), và Tray UI (PySide6 + mascot **4chi**). |
| **2:00 – 5:00** | Dashboard Phụ huynh | Đăng nhập `me.lan@demo.example`. Giới thiệu tab **Tổng quan**, **Chính sách & Lịch 7×48** (kéo rê chuột chọn khung giờ, giờ học vẫn tính vào quota ngày, chặn tên miền & từ khóa hostname, ký Ed25519). |
| **5:00 – 8:00** | Tray UI trên máy trẻ (NT1–NT6) | Mở cửa sổ **4chi** ở khay hệ thống: màn hình **Đồng ý Điều khoản & Quyền riêng tư** (phải cuộn hết), tab **Ứng dụng ghi nhận gì (NT1/NT2)**, **Thống kê tuần**, **An toàn & Khẩn cấp (NT6)**, và **Cài đặt** (Sáng/Tối, 3 cỡ chữ, nhắc nghỉ mắt). |
| **8:00 – 11:00** | Điều khiển thời gian thực (WebSocket) & Xin thêm giờ (NT3) | Từ Tray UI bấm **Xin thêm giờ** → trên Dashboard duyệt **+15 phút** (đồng hồ máy trẻ cập nhật ngay dưới 5s). Thử nút **Khóa ngay** / **Mở khóa** từ Dashboard để minh họa WebSocket + giải thích lý do (NT4). |
| **11:00 – 13:00** | Chế độ Trẻ xem (NT5) & Quyền riêng tư | Chuyển sang `/child-view`: trẻ xem cùng báo cáo với ba mẹ, nhật ký thay đổi luật, tự bật/tắt bảng xếp hạng app/web chi tiết; phụ huynh có nút **Đề nghị trẻ mở lại** (tôn trọng quyền riêng tư). |
| **13:00 – 15:00** | Bảo mật (F5) & Hỏi đáp | Nêu nhanh các lớp bảo vệ: Argon2id + lockout 5 lần, TOTP 2FA tùy chọn, đổi mật khẩu thu hồi mọi phiên cũ, CSRF + Security Headers + CSP không `unsafe-inline`, rate-limit, dữ liệu nhạy cảm mã hóa AES-256-GCM, và chính sách xóa dữ liệu 90 ngày / xóa ngay. |
