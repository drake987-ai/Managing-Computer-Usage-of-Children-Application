# M5: Thử nghiệm chịu lỗi

Tài liệu này hướng dẫn nhóm thử ba sự cố trên **máy ảo của nhóm**: mất mạng, máy chủ dừng, agent bị tắt. Script chỉ quan sát và bấm giờ; người thử tự gây ra sự cố.

## 1. Hành vi mong đợi

| Kịch bản | Trong lúc có sự cố | Khi hết sự cố |
|---|---|---|
| Mất mạng | Luật gần nhất vẫn áp dụng, vẫn đếm giờ, sự kiện được giữ lại trong máy. Không vào được web vì không còn mạng | Agent tự kết nối lại, gửi bù sự kiện, không trùng |
| Máy chủ dừng | Như trên, nhưng web vẫn vào được và bộ lọc vẫn chặn | Như trên |
| Agent bị kill | Không đếm giờ, không khóa. Tên miền không phân giải được, vì DNS của Windows vẫn trỏ về bộ lọc đang tắt | Windows tự chạy lại service sau 5 giây; giờ đã dùng và luật được đọc lại từ đĩa |

**Thời gian đồng bộ lại.** Agent gọi máy chủ mỗi 60 giây. Khi lỗi, nó thử lại sau khoảng 5, 10, 20, 40, 80, 160 rồi 300 giây (mỗi lần xê dịch tối đa 20%). Sự cố càng dài thì lần thử kế tiếp càng xa, nhiều nhất khoảng 6 phút. Kênh nhận lệnh khẩn (WebSocket) thử lại dày hơn, cách nhau tối đa khoảng 30 giây.

**Thời gian chạy lại sau khi bị kill.** Service được đặt chạy lại sau 5 giây ở hai lần đầu và 30 giây từ lần thứ ba, tính trong một ngày. Vì vậy cần ghi rõ đó là lần kill thứ mấy.

## 2. Chuẩn bị

1. Cài service và ghép đôi theo `README.md`; icon khay đang hiện.
2. Chính sách đang chặn nhóm Mạng xã hội, để `www.tiktok.com` bị chặn. Đặt quota đủ dài để máy không bị khóa giữa chừng.
3. Chụp snapshot máy ảo.
4. Mở PowerShell bằng tài khoản trẻ ở thư mục gốc dự án để chạy script. Mở thêm một cửa sổ quản trị để gây sự cố.

## 3. Các bước

Trong mỗi kịch bản, chờ 1 phút cho ổn định rồi mới gây sự cố. Bấm Ctrl+C khi mọi thứ đã trở lại; script in tóm tắt và ghi vào `docs/measurements/m5/`.

### Kịch bản 1: mất mạng

```powershell
python -m tools.resilience mang --server <IP server>:8443
```

1. Trong cửa sổ quản trị: `Get-NetAdapter | Disable-NetAdapter -Confirm:$false` (tắt mọi card của máy ảo)
2. Chờ 5 phút. Mở vài ứng dụng để tạo sự kiện.
3. `Get-NetAdapter | Enable-NetAdapter`
4. Chờ script có dòng kết nối lại, thêm tối đa 6 phút để đồng bộ, rồi bấm Ctrl+C.
5. Trên dashboard, kiểm tra các ứng dụng vừa mở có trong báo cáo và không bị lặp.

### Kịch bản 2: máy chủ dừng

```powershell
python -m tools.resilience may-chu --server <IP server>:8443
```

1. Trên máy chủ, dừng `run_server.ps1` bằng Ctrl+C.
2. Trên máy trẻ, mở một trang bình thường (phải vào được) và một trang bị chặn (phải bị chặn, có lời giải thích).
3. Sau 5 phút, chạy lại máy chủ, chờ đồng bộ, bấm Ctrl+C.

### Kịch bản 3: agent bị kill

```powershell
python -m tools.resilience kill --server <IP server>:8443 --minutes 5
```

1. Bằng tài khoản **trẻ**, thử `taskkill /F /IM pythonservice.exe`. Windows phải từ chối.
2. Trong cửa sổ **quản trị**, chạy cùng lệnh đó.
3. Chờ service chạy lại, bấm Ctrl+C. Làm 3 lần, ghi riêng từng lần.

## 4. Bảng kết quả

| Kịch bản | Lần | Thời gian gián đoạn | Bộ lọc trong lúc sự cố | Giờ dùng có được giữ? | Thời gian phục hồi | Đúng như mong đợi? | Ảnh / tệp |
|---|---|---|---|---|---|---|---|
| Mất mạng | 1 | | | | | | |
| Máy chủ dừng | 1 | | | | | | |
| Agent bị kill | 1 | | | | | | |
| Agent bị kill | 2 | | | | | | |
| Agent bị kill | 3 | | | | | | |

"Thời gian phục hồi" lấy từ dòng *Có kết nối lại → đồng bộ xong* (hai kịch bản đầu) hoặc *Service agent trả lời: gián đoạn* (kịch bản kill).

**Kiểm tra bù sự kiện:** số sự kiện bị lặp sau khi có mạng lại: ____ (cần là 0).

## 5. Test tự động liên quan

Các test này kiểm logic bằng mạng và đồng hồ giả lập, không thay cho bảng trên:

- `test_agent_sync_loop.py::test_outage_then_resync_without_duplicates`
- `test_agent_sync_loop.py::test_run_uses_backoff_when_offline_then_interval`
- `test_agent_service_host.py::test_install_script_sets_recovery_and_visible_service`
- `test_agent_runtime.py::test_failing_enforcer_does_not_stop_the_loop`
