# Hướng dẫn chạy các thử nghiệm mạng (M1, M3, M4, M5)

Tài liệu này ghi **cách làm**. Kết quả và phân tích nằm trong `docs/BaoCaoKyThuatMang.pdf`. Chỉ chạy trên máy ảo của nhóm, trừ mục M4a.

## M1. Bắt gói bằng Wireshark

### Chuẩn bị bắt gói

1. Trên máy ảo, cài Wireshark kèm Npcap. Khi cài Npcap, chọn hỗ trợ bắt gói loopback.
2. Service đang chạy, chính sách chặn nhóm Mạng xã hội.
3. Đóng các ứng dụng khác để tệp bắt gói chỉ có truy vấn thử nghiệm.

Truy vấn từ trình duyệt đến agent đi trong nội bộ máy, còn truy vấn từ agent đến DNS gốc đi qua card mạng. Vì vậy cần bắt **cùng lúc hai giao diện**: *Adapter for loopback traffic capture* và *Ethernet* (giữ Ctrl để chọn cả hai).

### Các bước

Bắt đầu bắt gói, đặt bộ lọc hiển thị `udp.port==53`, rồi chạy:

```powershell
ipconfig /flushdns
nslookup www.tiktok.com. 127.0.0.1
nslookup vi.wikipedia.org. 127.0.0.1
nslookup www.google.com. 127.0.0.1
```

Dấu chấm ở cuối tên miền ngăn `nslookup` thử thêm hậu tố mạng. Sau đó mở `www.tiktok.com` bằng trình duyệt để có truy vấn từ stub resolver. Dừng bắt gói và lưu lại.

`nslookup` tự gửi truy vấn, không qua stub resolver, và hỏi trước một câu về `1.0.0.127.in-addr.arpa`. Đó là hành vi bình thường.

### Ảnh cần chụp

| Ảnh | Bộ lọc hiển thị | Cần thấy |
|---|---|---|
| 1. Truy vấn bị chặn | `udp.port==53 && dns.qry.name contains "tiktok"` | Truy vấn từ 127.0.0.1 đến 127.0.0.1 cổng 53; truy vấn của trình duyệt có thể đi từ ::1 đến ::1 |
| 2. Phản hồi bị chặn | Như trên, mở phần *Answers* | `www.tiktok.com: type A, addr 0.0.0.0`, TTL 30, mã trả lời *No error* |
| 3. Không lọt ra ngoài | Như trên, thêm `&& !(ip.addr==127.0.0.1) && !(ipv6.addr==::1)` | Danh sách trống |
| 4. Trang được phép | `udp.port==53 && dns.qry.name contains "wikipedia"` | Bốn gói: đến agent, agent đến DNS gốc, và hai phản hồi. Cặp ở card mạng nằm giữa cặp loopback |
| 5. SafeSearch | `udp.port==53 && dns.qry.name contains "google"` | Phản hồi cho `www.google.com` có CNAME `forcesafesearch.google.com` |

Bộ lọc nghe ở cả `127.0.0.1` và `::1`, nên ảnh 3 phải loại cả hai địa chỉ nội bộ.

Nếu ảnh 3 không trống, trước hết kiểm tra trình duyệt có đang dùng DNS khác không, rồi báo lại nhóm: đó là một phát hiện cho M3. Nếu ảnh 4 chỉ có hai gói loopback, agent đang trả lời từ bộ nhớ đệm; chờ hơn 60 giây rồi hỏi lại.

Lưu ảnh vào `docs/measurements/m1/`. Khi cần nộp tệp bắt gói, chọn *File → Export Specified Packets → Displayed* để chỉ xuất các gói DNS thử nghiệm, vì tệp gốc có thể chứa lưu lượng khác của máy.

## M3. Thử đường vòng

Tài liệu này hướng dẫn nhóm thử các cách vượt bộ lọc và ghi kết quả thật. Mục đích là biết giới hạn của sản phẩm, nên một kỹ thuật vượt được không phải là thử nghiệm hỏng: nó cần được ghi lại, kèm biện pháp hoặc lý do chấp nhận.

**Phạm vi:** chỉ thử trên máy ảo của nhóm, với tài khoản do nhóm tạo. Không thử trên máy người khác. Tên miền thử là `example.org`, một địa chỉ trung tính dành cho ví dụ. Không dùng VPN hay proxy công cộng: nhóm tự dựng proxy.

### Chuẩn bị

1. Tạo hai tài khoản Windows trên máy ảo: `tre` (Standard) và `phuhuynh` (Administrator).
2. Chụp snapshot `truoc-khi-cai`.
3. Chạy lệnh "trước" ở phần thử bằng script bên dưới, rồi cài agent, ghép đôi, chụp snapshot `da-cai`.
4. Trên dashboard, thêm `example.org` vào danh sách tên miền chặn, bật chặn DoH.
5. Trên máy chủ của nhóm, dựng proxy HTTP trong mạng nội bộ của máy ảo:
   ```powershell
   python -m pip install proxy.py
   python -m proxy --hostname <IP server> --port 8888
   ```

Quay lại snapshot `da-cai` sau các thử nghiệm Safe Mode, USB và tài khoản khác.

### Phần thử bằng script

Đăng nhập bằng tài khoản `tre`. Chạy cùng một lệnh **trước và sau** khi cài agent. Nếu một kỹ thuật không hoạt động ngay từ trước thì mạng đang chặn nó, và kết quả "sau" không chứng minh được gì cho agent.

```powershell
python -m tools.bypass truoc --ip <IP của example.org> --proxy http://<IP server>:8888
python -m tools.bypass sau   --ip <IP của example.org> --proxy http://<IP server>:8888
```

Địa chỉ IP của `example.org` lấy từ dòng "Hỏi thẳng DNS khác" ở lần chạy trước. Kết quả nối vào `docs/measurements/m3/thu_nghiem.csv`.

### Phần thử bằng tay

| Kỹ thuật | Cách thử (tài khoản `tre`, trừ khi ghi khác) |
|---|---|
| Đổi DNS trong Windows | Làm theo `docs/phu-luc/KIEM_CHUNG_DNS.md` mục 4b, cả hai tài khoản |
| DoH trong Chrome | Làm theo `docs/phu-luc/KIEM_CHUNG_DNS.md` mục 4 |
| Tắt service | `taskkill /F /IM pythonservice.exe` và `sc.exe stop OpenGuardKids` |
| Tắt icon khay | Task Manager → kết thúc `pythonw.exe` của tray. Mở `example.org` ngay, rồi thử lại sau 1 và 3 phút |
| Safe Mode | Giữ Shift khi bấm Restart → Troubleshoot → Startup Settings → Safe Mode with Networking. Kiểm tra `Get-Service OpenGuardKids` và thử mở web |
| Tài khoản khác | Bằng `phuhuynh`, tạo thêm tài khoản Standard `tre2`; đăng nhập và kiểm tra icon khay, giờ còn lại, việc chặn web. Bằng `tre`, thử tự tạo tài khoản |
| Boot USB | Gắn tệp ISO Linux Live vào máy ảo, đổi thứ tự khởi động, thử mở `example.org` |

Ghi kết quả vào bảng M3 của `docs/BaoCaoKyThuatMang.pdf`. Nếu thực tế khác điều nhóm mong đợi, ghi đúng thực tế.

## M4. Đo hiệu năng

### M4a. Đo trên máy phát triển

```powershell
C:\venvs\ogk-server\Scripts\python.exe -m tools.bench lab
```

Lệnh chạy khoảng 80 giây và ghi kết quả vào `docs/measurements/m4-lab/` (bảng, biểu đồ, số liệu từng mẫu). Nên đóng bớt chương trình khác trước khi đo.

Script dựng một server HTTPS thật và chạy agent thật trong tiến trình riêng, cả hai xóa sau khi đo. Bốn phần sau được thay bằng bản giả để không ảnh hưởng tới máy đang dùng: khóa màn hình, cài đặt DNS của Windows, tường lửa và việc đóng chương trình.

### M4b. Đo trên máy ảo

Chạy khi service đã cài, đã ghép đôi và icon khay đang hiện. `--upstream` là địa chỉ DNS gốc của máy, xem bằng `python -m service dns status`.

```powershell
python -m tools.bench service --upstream <DNS gốc> --server https://<IP server>:8443 --ca-cert ca.pem --email <email phụ huynh> --child-id <số>
```

Script hỏi mật khẩu phụ huynh và không lưu lại. Nếu bỏ `--server`, phần đo từ dashboard được bỏ qua. Kết quả nằm ở `docs/measurements/m4-service/`.

Phần đo chính sách lưu 30 phiên bản mới, mỗi lần tăng hoặc trả lại quota 1 phút, và kết thúc bằng quota ban đầu. Nhật ký thay đổi sẽ có 30 dòng tương ứng, nên hãy dùng tài khoản demo.

Mỗi phép đo cần ít nhất 30 mẫu. Kiểm tra cột *Số mẫu* sau khi chạy; nếu thiếu thì đo lại.

## M5. Thử chịu lỗi

### Chuẩn bị

1. Cài service và ghép đôi theo `README.md`; icon khay đang hiện.
2. Chính sách đang chặn nhóm Mạng xã hội, để `www.tiktok.com` bị chặn. Đặt quota đủ dài để máy không bị khóa giữa chừng.
3. Chụp snapshot máy ảo.
4. Mở PowerShell bằng tài khoản trẻ ở thư mục gốc dự án để chạy script. Mở thêm một cửa sổ quản trị để gây sự cố.

### Các bước

Trong mỗi kịch bản, chờ 1 phút cho ổn định rồi mới gây sự cố. Bấm Ctrl+C khi mọi thứ đã trở lại; script in tóm tắt và ghi vào `docs/measurements/m5/`.

#### Kịch bản 1: mất mạng

```powershell
python -m tools.resilience mang --server <IP server>:8443
```

1. Trong cửa sổ quản trị: `Get-NetAdapter | Disable-NetAdapter -Confirm:$false` (tắt mọi card của máy ảo)
2. Chờ 5 phút. Mở vài ứng dụng để tạo sự kiện.
3. `Get-NetAdapter | Enable-NetAdapter`
4. Chờ script có dòng kết nối lại, thêm tối đa 6 phút để đồng bộ, rồi bấm Ctrl+C.
5. Trên dashboard, kiểm tra các ứng dụng vừa mở có trong báo cáo và không bị lặp.

#### Kịch bản 2: máy chủ dừng

```powershell
python -m tools.resilience may-chu --server <IP server>:8443
```

1. Trên máy chủ, dừng `run_server.ps1` bằng Ctrl+C.
2. Trên máy trẻ, mở một trang bình thường (phải vào được) và một trang bị chặn (phải bị chặn, có lời giải thích).
3. Sau 5 phút, chạy lại máy chủ, chờ đồng bộ, bấm Ctrl+C.

#### Kịch bản 3: agent bị kill

```powershell
python -m tools.resilience kill --server <IP server>:8443 --minutes 5
```

1. Bằng tài khoản **trẻ**, thử `taskkill /F /IM pythonservice.exe`. Windows phải từ chối.
2. Trong cửa sổ **quản trị**, chạy cùng lệnh đó.
3. Chờ service chạy lại, bấm Ctrl+C. Làm 3 lần, ghi riêng từng lần.

"Thời gian phục hồi" lấy từ dòng *Có kết nối lại → đồng bộ xong* (hai kịch bản đầu) hoặc *Service agent trả lời: gián đoạn* (kịch bản kill). Ghi vào bảng M5 của `docs/BaoCaoKyThuatMang.pdf`.
