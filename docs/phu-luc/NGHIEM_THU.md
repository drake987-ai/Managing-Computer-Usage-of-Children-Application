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

Script hỏi thẳng bộ lọc ở `127.0.0.1` cổng 53. Nếu có miền giáo dục "không phân giải được", hãy kiểm tra mạng của máy ảo rồi chạy lại: đó không phải là chặn nhầm. Tên mô phỏng (`.example`) không có trên Internet, nên script ghi riêng và không tính là lỗi. Phần kiểm tra bằng `nslookup` và trình duyệt nằm trong `docs/phu-luc/KIEM_CHUNG_DNS.md`.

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

Kết quả ngày 29/12/2026. Máy A là Windows 11 (Bảng 16 của `docs/BaoCao.docx`), máy B là Windows 10 (`docs/measurements/`).

| Mã | Máy | Kết quả đo được | Đạt? |
|---|---|---|---|
| F1-1 quota 3 phút | A | Khóa sau 61,5 giây ân hạn | Đạt |
| F1-2 ngoài khung giờ | A | Khóa 0,4 giây sau khi agent quyết định, 14–20 giây sau khi phụ huynh lưu luật | Đạt |
| F1-2 khóa lại | A | 2,5–3,2 giây (4 lần) | Đạt |
| F1-3 sai số mỗi giờ | A | 149,7 trong 150,8 giây lúc rảnh; 150,0 trong 150,1 giây lúc bận | Chưa đủ: cần đo 60 phút |
| F1-4 cảnh báo và ân hạn | A | Ân hạn 60 giây đúng; không thấy thông báo nổi ở mốc 5 và 1 phút; chưa thử mốc 10 phút | Chưa đủ |
| F1-5 lùi đồng hồ | A | Còn 567,5 phút trước và ngay sau khi lùi; server ghi −10.801 giây | Đạt |
| F2-1 đổi tên ứng dụng | A, B | A: `notepad.exe` đổi tên bị đóng sau 7,3 giây. B: thử với `PING.EXE`, bị đóng ở mọi lần mở | Đạt |
| F2-2 cửa sổ giải thích | A, B | Hiện lý do và người đặt luật | Đạt |
| F2-3 bộ 50 và bộ 20 | A, B | 50/50 bị chặn; 0 chặn nhầm; 2 miền giáo dục là tên mô phỏng nên không có địa chỉ | Đạt |
| F2-5 SafeSearch | A, B | 4/4 dịch vụ đổi sang máy chủ nghiêm ngặt | Chưa đủ: chưa mở trình duyệt |
| F2-6 DoH | A, B | Canary trả NXDOMAIN; Edge không bật được DoH | Chưa đủ: chưa thử Chrome |
