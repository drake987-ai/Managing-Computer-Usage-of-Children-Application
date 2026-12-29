# Hướng dẫn nghiệm thu F1 và F2

Tài liệu này hướng dẫn nhóm kiểm chứng các tiêu chí quản lý thời gian (F1) và lọc ứng dụng, website (F2). Phần 1 chạy trên máy nào cũng được. Phần 2 đến 5 **chỉ chạy trên máy ảo của nhóm**, vì agent thật sẽ khóa màn hình và đổi DNS.

Mỗi lần chạy, kết quả được ghi nối tiếp vào `docs/measurements/nghiem_thu.csv`. Tệp này không chứa tên máy hay tên người dùng.

## 1. Kiểm tra tự động

Chạy ở thư mục gốc của dự án, mất khoảng 10 giây:

```powershell
C:\venvs\ogk-server\Scripts\python.exe -m tools.acceptance auto
```

Lệnh này không cần quyền quản trị, không khóa máy, không đổi DNS và không gửi truy vấn ra ngoài. Nó dùng code thật của agent, nhưng thay màn hình khóa và máy chủ DNS bên ngoài bằng bản giả lập.

| Mã | Điều được kiểm tra |
|---|---|
| F1-1 | Quota 3 phút, thêm 60 giây ân hạn, rồi khóa |
| F1-2 | Đổi lịch thành giờ nghỉ → ra lệnh khóa trong 5 giây |
| F1-3 | Sai số bộ đếm trong 1 giờ giả lập |
| F1-5 | Lùi đồng hồ 3 giờ |
| F2-1 | Chương trình đổi tên thành `game.exe` vẫn bị đóng |
| F2-3, F2-5, F2-6, NT6 | 50 miền cần chặn, 20 miền giáo dục, SafeSearch, canary DoH, số 111 |

## 2. Chuẩn bị máy ảo

1. Cài service và ghép đôi máy theo `README.md`. Icon khay phải hiện, nếu không agent sẽ tự dừng kiểm soát.
2. Cài thư viện để chạy script: `pip install -r agent\requirements.txt`.
3. Trên dashboard, đặt chính sách: chặn nhóm Mạng xã hội, Trò chơi và Không phù hợp lứa tuổi; thêm `ogk-test.example` vào danh sách tên miền chặn; bật SafeSearch và chặn DoH.

Chạy các lệnh dưới đây bằng tài khoản Windows của trẻ, không cần quyền quản trị.

## 3. Bộ lọc DNS thật (F2-3, F2-5, F2-6)

```powershell
python -m tools.acceptance dns
```

Script hỏi thẳng bộ lọc ở `127.0.0.1` cổng 53. Nếu có miền giáo dục "không phân giải được", hãy kiểm tra mạng của máy ảo rồi chạy lại: đó không phải là chặn nhầm. Tên mô phỏng (`.example`) không có trên Internet, nên script ghi riêng và không tính là lỗi. Phần kiểm tra bằng `nslookup` và trình duyệt nằm trong `docs/KIEM_CHUNG_DNS.md`.

## 4. Thời gian và khóa máy (F1)

Mở script, rồi làm các bước trong bảng khi nó đang chạy:

```powershell
python -m tools.acceptance watch --minutes 60
```

Script so số giờ service đếm được với một đồng hồ độc lập, và đo thời gian từ lúc service quyết định khóa đến lúc Windows khóa thật.

| Bước | Mã | Cách làm | Kết quả cần có |
|---|---|---|---|
| 1 | F1-3 | Dùng máy bình thường 60 phút, có lúc bấm Win+L và có lúc bỏ máy hơn 5 phút | Lệch ≤ 30 giây/giờ |
| 2 | F1-2 | Trên dashboard, đổi khung giờ hiện tại thành giờ nghỉ, bấm lưu | Khóa trong 5 giây kể từ khi agent nhận luật |
| 3 | F1-2 | Mở khóa Windows trong giờ nghỉ, làm 3 lần | Khóa lại trong 5 giây |

Làm bước 2 và 3 ở cuối buổi đo. Hai tiêu chí còn lại cần quan sát bằng mắt:

- **F1-1 và F1-4:** đặt quota bằng số phút máy đã dùng hôm nay (xem trên tray) cộng 3. Thông báo "5 phút" hiện ngay, "1 phút" hiện ở phút thứ 2, ân hạn 60 giây ở phút thứ 3, máy khóa ở phút thứ 4.
- **F1-5:** dùng tài khoản quản trị của máy ảo lùi đồng hồ Windows 3 giờ. Thời gian còn lại trên tray không được tăng, và nhật ký trên dashboard có ghi việc đổi giờ. Chỉnh lại giờ sau khi thử.

## 5. Đổi tên ứng dụng (F2-1, F2-2)

1. Lấy mã SHA-256 của Notepad:
   ```powershell
   (Get-FileHash C:\Windows\System32\notepad.exe -Algorithm SHA256).Hash
   ```
2. Trên dashboard, thêm luật chặn: tên file `notepad.exe`, dán mã vào ô **Mã SHA-256**, ghi lý do, rồi lưu chính sách.
3. Tạo bản sao đổi tên và mở nó:
   ```powershell
   Copy-Item C:\Windows\System32\notepad.exe $env:TEMP\game.exe
   & $env:TEMP\game.exe
   ```
4. Chương trình phải bị đóng trong vài giây và tray hiện lý do cùng tên người đặt luật.

Nếu bản sao Notepad không mở được trên máy ảo, làm lại với `C:\Windows\System32\PING.EXE` và mở bằng `& $env:TEMP\game.exe -n 60 127.0.0.1`.

## 6. Bảng ghi kết quả trên máy ảo

| Mã | Ngày | Người thử | Kết quả đo được | Đạt? | Ảnh |
|---|---|---|---|---|---|
| F1-1 quota 3 phút | | | | | |
| F1-2 ngoài khung giờ | | | | | |
| F1-2 khóa lại | | | | | |
| F1-3 sai số mỗi giờ | | | | | |
| F1-4 cảnh báo và ân hạn | | | | | |
| F1-5 lùi đồng hồ | | | | | |
| F2-1 đổi tên ứng dụng | | | | | |
| F2-2 cửa sổ giải thích | | | | | |
| F2-3 bộ 50 và bộ 20 | | | | | |
| F2-5 SafeSearch | | | | | |
| F2-6 DoH | | | | | |
