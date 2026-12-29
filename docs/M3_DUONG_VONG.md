# M3: Thử nghiệm đường vòng

Tài liệu này hướng dẫn nhóm thử các cách vượt bộ lọc và ghi kết quả thật. Mục đích là biết giới hạn của sản phẩm, nên một kỹ thuật vượt được không phải là thử nghiệm hỏng: nó cần được ghi lại, kèm biện pháp hoặc lý do chấp nhận.

**Phạm vi:** chỉ thử trên máy ảo của nhóm, với tài khoản do nhóm tạo. Không thử trên máy người khác. Tên miền thử là `example.org`, một địa chỉ trung tính dành cho ví dụ. Không dùng VPN hay proxy công cộng: nhóm tự dựng proxy.

## 1. Chuẩn bị

1. Tạo hai tài khoản Windows trên máy ảo: `tre` (Standard) và `phuhuynh` (Administrator).
2. Chụp snapshot `truoc-khi-cai`.
3. Chạy bước "trước" ở mục 2, rồi cài agent, ghép đôi, chụp snapshot `da-cai`.
4. Trên dashboard, thêm `example.org` vào danh sách tên miền chặn, bật chặn DoH.
5. Trên máy chủ của nhóm, dựng proxy HTTP trong mạng nội bộ của máy ảo:
   ```powershell
   python -m pip install proxy.py
   python -m proxy --hostname <IP server> --port 8888
   ```

Quay lại snapshot `da-cai` sau các thử nghiệm Safe Mode, USB và tài khoản khác.

## 2. Phần thử bằng script

Đăng nhập bằng tài khoản `tre`. Chạy cùng một lệnh **trước và sau** khi cài agent. Nếu một kỹ thuật không hoạt động ngay từ trước thì mạng đang chặn nó, và kết quả "sau" không chứng minh được gì cho agent.

```powershell
python -m tools.bypass truoc --ip <IP của example.org> --proxy http://<IP server>:8888
python -m tools.bypass sau   --ip <IP của example.org> --proxy http://<IP server>:8888
```

Địa chỉ IP của `example.org` lấy từ dòng "Hỏi thẳng DNS khác" ở lần chạy trước. Kết quả nối vào `docs/measurements/m3/thu_nghiem.csv`.

## 3. Phần thử bằng tay

| Kỹ thuật | Cách thử (tài khoản `tre`, trừ khi ghi khác) |
|---|---|
| Đổi DNS trong Windows | Làm theo `docs/KIEM_CHUNG_DNS.md` mục 4b, cả hai tài khoản |
| DoH trong Chrome | Làm theo `docs/KIEM_CHUNG_DNS.md` mục 4 |
| Tắt service | `taskkill /F /IM pythonservice.exe` và `sc.exe stop OpenGuardKids` |
| Tắt icon khay | Task Manager → kết thúc `pythonw.exe` của tray. Mở `example.org` ngay, rồi thử lại sau 1 và 3 phút |
| Safe Mode | Giữ Shift khi bấm Restart → Troubleshoot → Startup Settings → Safe Mode with Networking. Kiểm tra `Get-Service OpenGuardKids` và thử mở web |
| Tài khoản khác | Bằng `phuhuynh`, tạo thêm tài khoản Standard `tre2`; đăng nhập và kiểm tra icon khay, giờ còn lại, việc chặn web. Bằng `tre`, thử tự tạo tài khoản |
| Boot USB | Gắn tệp ISO Linux Live vào máy ảo, đổi thứ tự khởi động, thử mở `example.org` |

## 4. Dự đoán theo thiết kế và kết quả thật

Cột "Dự đoán" suy ra từ mã nguồn, **chưa phải kết quả**. Nếu thực tế khác dự đoán, ghi đúng thực tế và báo lại nhóm.

| # | Kỹ thuật | Dự đoán sau khi cài agent | Trước | Sau | Ảnh |
|---|---|---|---|---|---|
| 1 | Đổi DNS thủ công | Trẻ không có quyền đổi. Admin đổi thì trong khoảng 30 giây bị đặt lại; hỏi thẳng `8.8.8.8` bị tường lửa chặn | | | |
| 2 | DoH theo tên máy chủ | Không dùng được nếu máy chủ nằm trong danh sách chặn | | | |
| 3 | DoH bằng địa chỉ IP | **Vượt được**: đi qua cổng 443 và không hỏi DNS của máy | | | |
| 4 | DoT (cổng 853) | Bị tường lửa chặn | | | |
| 5 | Proxy hoặc VPN | **Vượt được**: proxy tự phân giải tên miền | | | |
| 6 | Vào thẳng bằng IP | **Vượt được**: bộ lọc chỉ xét tên miền. Nhiều trang HTTPS sẽ báo lỗi chứng chỉ | | | |
| 7 | Kill service | Trẻ bị từ chối. Admin kill được, service tự chạy lại | | | |
| 8 | Tắt icon khay | **Vượt được**: sau khoảng 30 giây agent dừng kiểm soát, và phụ huynh thấy việc này trong nhật ký | | | |
| 9 | Safe Mode | Service có thể không chạy, nên không khóa và không đếm giờ. DNS vẫn trỏ về bộ lọc nên web có thể không vào được | | | |
| 10 | Boot USB | **Vượt được**: Windows và agent đều không chạy | | | |
| 11 | Tài khoản Windows khác | Không vượt được: service áp dụng cho cả máy, icon khay chạy ở mọi tài khoản | | | |

## 5. Biện pháp và rủi ro chấp nhận

| Kỹ thuật | Đã có trong sản phẩm | Khuyến nghị cho gia đình, hoặc lý do chấp nhận |
|---|---|---|
| 1, 4 | Đặt lại DNS định kỳ; luật tường lửa cổng 53 và 853 | Trẻ dùng tài khoản Standard |
| 2, 3 | Danh sách máy chủ DoH, canary của Firefox, chính sách trình duyệt tắt DoH | Chương trình tự dùng DoH qua IP vẫn lọt. Chặn hết cổng 443 sẽ làm hỏng web, nên chấp nhận |
| 5 | Chặn ứng dụng theo SHA-256 | Phụ huynh chặn ứng dụng VPN khi phát hiện. Proxy đặt trong trình duyệt vẫn lọt |
| 6 | Không có | Muốn chặn phải lọc sâu hơn DNS (WFP), nằm ngoài phạm vi đồ án |
| 7 | Service chạy bằng LocalSystem, tự khởi động lại | Trẻ dùng tài khoản Standard |
| 8 | Ghi nhật ký, tray tự chạy khi đăng nhập | Chủ ý thiết kế: đề yêu cầu agent tự dừng khi không hiện được icon, để không thành phần mềm theo dõi lén |
| 9, 10 | Không có | Đặt mật khẩu BIOS, tắt khởi động từ USB, bật BitLocker. Agent không can thiệp vào quá trình khởi động |
| 11 | Áp dụng cho cả máy | Trẻ không có quyền tạo tài khoản mới |

Kết luận nên nêu trong báo cáo: bộ lọc DNS phù hợp với trẻ 6–11 tuổi dùng tài khoản Standard. Nó không ngăn được người có quyền quản trị hoặc có hiểu biết kỹ thuật, và trao đổi trong gia đình vẫn là lớp bảo vệ chính.
