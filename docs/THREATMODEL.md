# OpenGuard Kids: Mô hình mối đe dọa

Tài liệu này nêu những cách hệ thống có thể bị tấn công hoặc lạm dụng, biện pháp đã có trong mã nguồn, và rủi ro còn lại. Tên test trong bảng nằm ở `tests/unit/` và `tests/integration/`.

## 1. Phạm vi sử dụng hợp pháp

OpenGuard Kids chỉ dành cho **cha mẹ hoặc người giám hộ hỗ trợ con mình**, trên máy tính của gia đình, và trẻ biết ứng dụng đang chạy.

| Được phép | Không được phép |
|---|---|
| Cài trên máy của gia đình cho con dùng | Cài trên máy của người lớn khác: vợ, chồng, người yêu, nhân viên |
| Nói với con về ứng dụng trước khi cài | Cài lén, hoặc giấu việc có ứng dụng |
| Thử nghiệm trên máy ảo của nhóm | Thử nghiệm trên trẻ em thật hoặc máy người khác khi chưa được đồng ý |

Việc tạo mã ghép đôi được ghi vào nhật ký như sự đồng ý của cha mẹ, theo yêu cầu của đề dựa trên Nghị định 13/2023/NĐ-CP. Từ ngày 01/01/2026, nghị định này được thay bằng Nghị định 356/2025/NĐ-CP.

## 2. Tài sản cần bảo vệ và người có thể tấn công

**Tài sản:** nhật ký sử dụng của trẻ, luật do phụ huynh đặt, tài khoản phụ huynh, token của thiết bị, khóa ký luật, và khả năng áp dụng luật của agent.

| Người tấn công | Khả năng giả định |
|---|---|
| Trẻ | Ngồi trước máy, dùng tài khoản Windows Standard, biết tìm cách vượt trên mạng |
| Phụ huynh của gia đình khác | Có tài khoản hợp lệ trên cùng server |
| Người trong cùng mạng LAN | Nghe lén, giả làm server |
| Người muốn theo dõi người lớn | Có quyền quản trị trên máy của nạn nhân |
| Trang web độc hại | Chạy mã trong trình duyệt của phụ huynh hoặc của trẻ |

**Ranh giới tin cậy:**

```mermaid
flowchart LR
    subgraph PC["Máy của trẻ"]
        T["Khay<br/>(quyền của trẻ)"] -- "HTTP 127.0.0.1 + token" --> S["Service<br/>(LocalSystem)"]
        S --> D[("agent.db, credentials.json<br/>chỉ SYSTEM và Administrators")]
    end
    S -- "HTTPS, ghim CA" --> V["OGK-Server"]
    B["Trình duyệt của phụ huynh"] -- "HTTPS, cookie, CSRF" --> V
    V --> DB[("SQLite<br/>một số trường mã hóa AES-GCM")]
```

## 3. Bảng STRIDE

S: giả mạo danh tính. T: sửa đổi. R: chối bỏ. I: lộ thông tin. D: từ chối dịch vụ. E: leo thang đặc quyền.

| # | Loại | Mối đe dọa | Biện pháp đã có | Bằng chứng | Rủi ro còn lại |
|---|---|---|---|---|---|
| 1 | T, E | **Chính trẻ là người tấn công:** lùi đồng hồ để có thêm giờ | Tính giờ bằng đồng hồ đơn điệu, neo theo giờ server; ghi nhật ký khi đồng hồ nhảy | `test_turning_clock_back_3h_is_detected_and_does_not_add_quota` | Tăng đồng hồ khi agent tắt và mất mạng chỉ được sửa ở lần kết nối sau |
| 2 | T, D | **Chính trẻ là người tấn công:** tắt service hoặc sửa dữ liệu của agent | Service chạy LocalSystem và tự chạy lại; thư mục dữ liệu khóa bằng ACL; dữ liệu luật có chữ ký | Trên hai máy ảo, trẻ bị từ chối khi `taskkill`; `test_private_folder_acl_has_no_users` | Không chống được nếu trẻ có quyền quản trị |
| 3 | D | **Chính trẻ là người tấn công:** tắt icon khay để agent ngừng kiểm soát | Khay tự chạy khi đăng nhập; việc mất khay được ghi vào nhật ký của phụ huynh | Trên máy ảo, bộ lọc thôi chặn sau 30,2 giây; `test_no_tray_state_is_audited_once_per_window` | **Chấp nhận:** agent phải tự dừng để không thành phần mềm chạy ẩn |
| 4 | T | **Chính trẻ là người tấn công:** đi vòng qua bộ lọc DNS | Đặt lại DNS mỗi 30 giây, tường lửa chặn cổng 53 và 853, chặn máy chủ DoH đã biết | Kết quả M3 trong `docs/BaoCaoKyThuatMang.pdf` | DoH theo IP, proxy và vào thẳng bằng IP vẫn vượt được |
| 5 | I | **Sản phẩm bị lạm dụng để theo dõi người lớn (stalkerware)** | Không có chế độ ẩn: icon luôn hiện, mất icon thì agent tự dừng; service hiện trong `services.msc`; không thu nội dung, ảnh màn hình hay phím gõ; người dùng máy xem được mọi dữ liệu | `test_tray_missing_stops_control_and_counting`, `test_event_table_has_only_f3_1_fields` | Người cài có quyền quản trị vẫn có thể ép nạn nhân dùng. Mã nguồn mở có thể bị sửa. Xem mục 4 |
| 6 | S | Đoán mật khẩu phụ huynh | Argon2id, tối thiểu 10 ký tự, khóa 15 phút sau 5 lần sai, giới hạn theo IP, TOTP tùy chọn | `test_lockout_after_5_failures_for_15_minutes`, `test_login_rate_limited_per_ip` | Kẻ xấu có thể cố ý nhập sai để khóa tài khoản 15 phút |
| 7 | S | Đánh cắp phiên hoặc lừa trình duyệt gửi lệnh (CSRF) | Cookie HttpOnly, Secure, SameSite=Lax; hạn 12 giờ; token CSRF; kiểm tra Origin; CSP không cho script ngoài | `test_write_without_csrf_is_forbidden`, `test_logout_revokes_server_side` | Máy của phụ huynh nhiễm mã độc |
| 8 | S, I | Nghe lén hoặc giả làm server trong mạng LAN | TLS 1.2 trở lên; agent chỉ tin CA đã ghim | `test_server_with_other_ca_refused`, `test_old_tls_versions_are_refused` | CA lab bị lộ khóa thì phải ghép đôi lại |
| 9 | S | Dùng lại mã ghép đôi hoặc token thiết bị | Mã hạn 10 phút, dùng một lần; token hạn 15 phút, refresh token xoay vòng; danh sách thu hồi; lưu dạng băm | `test_refresh_rotates_and_old_refresh_dies`, `test_revoked_device_cannot_use_or_refresh_tokens` | Người có quyền quản trị trên máy trẻ lấy được token của máy đó |
| 10 | T | Sửa luật trên đường truyền, trong bộ đệm, hoặc gửi lại luật cũ | Chữ ký Ed25519; agent chỉ giữ khóa công khai; từ chối phiên bản cũ hơn | `test_tampered_policy_refused_last_good_kept`, `test_keeper_accepts_newer_rejects_older` | Server bị chiếm thì khóa ký cũng mất |
| 11 | I, E | Phụ huynh đọc dữ liệu của gia đình khác (IDOR) | Lọc theo chủ sở hữu ngay trong câu truy vấn; trả 404; admin không có ngoại lệ | `test_parent_cannot_read_other_familys_child`, `test_owned_by_lookups_refuse_foreign_ids` | Không có rủi ro đã biết |
| 12 | R | Chối đã đổi luật hoặc đã mở khóa | Nhật ký ghi ai, lúc nào, IP, giá trị cũ và mới; trẻ xem được | `test_parent_reads_who_when_ip_old_new` | Người có quyền ghi trực tiếp vào tệp SQLite sửa được nhật ký |
| 13 | I | Lộ cơ sở dữ liệu của server | Biệt danh và khóa TOTP mã hóa AES-256-GCM; mật khẩu, phiên và token chỉ lưu băm; tự xóa sau 90 ngày | `test_create_child_encrypts_nickname_and_audits`, `test_only_session_hash_is_stored` | Email, tên ứng dụng và tên miền không mã hóa |
| 14 | S, E | Trang web hoặc chương trình khác gọi vào kênh khay ↔ service | Chỉ nghe ở 127.0.0.1; token ngẫu nhiên; kiểm tra Host; từ chối yêu cầu có Origin; khay không đổi được luật | `test_ipc_requires_token_loopback_host_and_no_browser_origin` | Chương trình chạy bằng tài khoản trẻ đọc được token, nên có thể giả heartbeat của khay |
| 15 | D | Gửi dồn dập làm nghẽn server | Giới hạn tần suất theo IP ở đăng nhập và ghép đôi; tối đa 500 sự kiện mỗi lô; phân trang | `test_enroll_rate_limited`, `test_batch_size_limit_and_auth` | Không chống tấn công từ chối dịch vụ quy mô lớn |
| 16 | T | Người lạ gỡ ứng dụng bằng quy trình gỡ | Phải nhập mật khẩu phụ huynh, sai 5 lần khóa 15 phút, có nhật ký | `test_five_wrong_passwords_lock_for_15_minutes` | Quản trị viên có thể gỡ service bằng công cụ của Windows. Nhóm **chủ ý không chống gỡ** |
| 17 | E | **Chính trẻ là người tấn công:** sửa mã nguồn của agent, vì service chạy mã đó bằng quyền cao nhất | Hướng dẫn cài yêu cầu khóa quyền ghi thư mục mã bằng `icacls` | `docs/phu-luc/CAI_DAT_VM.md` mục 3 | **Chưa xử lý xong:** script cài đặt không tự khóa quyền. Quên bước này thì trẻ có thể chiếm quyền SYSTEM |

## 4. Vì sao sản phẩm khó dùng để theo dõi lén

1. **Không có công tắc ẩn.** Nếu khay không gửi tín hiệu trong 30 giây (có 120 giây chờ khi mới đăng nhập), agent ngừng chặn, khóa và đếm giờ.
2. **Ít dữ liệu.** Chỉ có tên ứng dụng, tên miền cấp hai, thời lượng và thời điểm. Danh sách đầy đủ ở `docs/PRIVACY.md`.
3. **Người dùng máy xem được cùng dữ liệu**, và xem được cả nhật ký đổi luật.
4. **Có thông báo** khi agent khởi động và mỗi lần chặn hoặc khóa.

Các biện pháp này làm việc theo dõi lén khó hơn, không loại bỏ hoàn toàn. Người có quyền quản trị và biết lập trình có thể sửa mã nguồn.

## 5. Checklist OWASP ASVS 4.0.3

Nhóm tự đánh giá các yêu cầu mức L1 liên quan. Đây không phải kiểm định độc lập.

✅ đạt, 🟡 đạt một phần, ❌ chưa đạt.

| Mã | Yêu cầu (tóm tắt) | Kết quả | Ghi chú |
|---|---|---|---|
| 2.1.1 | Mật khẩu ít nhất 12 ký tự | ❌ | Đang là 10, đúng mức tối thiểu của đề nhưng thấp hơn ASVS |
| 2.1.2 | Cho mật khẩu dài 64 ký tự, từ chối trên 128 | 🟡 | Cho tới 256 ký tự |
| 2.1.5, 2.1.6 | Đổi được mật khẩu, phải nhập mật khẩu cũ | ✅ | Đổi xong thì mọi phiên cũ bị hủy |
| 2.1.7 | So với danh sách mật khẩu đã lộ | ❌ | Chưa làm |
| 2.2.1 | Chống dò mật khẩu | ✅ | Khóa 15 phút và giới hạn theo IP |
| 3.2.1 | Tạo phiên mới khi đăng nhập | ✅ | `test_new_session_id_on_each_login` |
| 3.3.1 | Đăng xuất làm phiên hết hiệu lực | ✅ | Hủy ở phía server |
| 3.4.1–3.4.3 | Cookie Secure, HttpOnly, SameSite | ✅ | `test_login_sets_hardened_cookie` |
| 3.4.4 | Cookie dùng tiền tố `__Host-` | ❌ | Tên cookie là `ogk_session` |
| 3.1.1 | Không để token phiên trong URL | 🟡 | Link xem cho trẻ có token dùng một lần, hạn 5 phút |
| 4.1.1, 4.1.3 | Kiểm quyền ở server, quyền tối thiểu | ✅ | Ba vai trò |
| 4.2.1 | Chống IDOR | ✅ | `test_roles_idor.py` |
| 4.2.2 | Chống CSRF | ✅ | Áp dụng cho mọi thao tác ghi |
| 4.3.1 | Trang quản trị dùng xác thực nhiều lớp | ❌ | TOTP có nhưng không bắt buộc với admin |
| 5.1.3 | Kiểm tra đầu vào theo danh sách cho phép | ✅ | Pydantic, từ chối trường lạ |
| 5.3.3 | Chống XSS | ✅ | Jinja2 tự escape, JavaScript không dùng `innerHTML`, có CSP |
| 5.3.4 | Chống SQL injection | ✅ | SQLAlchemy, truy vấn có tham số |
| 6.2.1 | Lỗi mã hóa được xử lý an toàn | ✅ | `test_tampered_blob_rejected` |
| 7.1.1 | Không ghi mật khẩu, token vào log | 🟡 | Mã của nhóm không ghi; log truy cập của Uvicorn có thể chứa đường dẫn của link dùng một lần |
| 8.2.1 | Không lưu đệm dữ liệu nhạy cảm | ✅ | `Cache-Control: no-store` |
| 8.3.2, 8.3.3 | Xóa, xuất được dữ liệu; giải thích rõ ràng | ✅ | Nút xóa toàn bộ, xuất CSV, `docs/PRIVACY.md` |
| 9.1.1, 9.1.3 | Luôn dùng TLS 1.2 trở lên | ✅ | Server không chạy HTTP trần |
| 13.2.2 | Kiểm tra lược đồ JSON | ✅ | Pydantic |
| 14.2.1 | Thư viện được cập nhật | 🟡 | Mới khai báo phiên bản tối thiểu, chưa quét lỗ hổng định kỳ |
| 14.4.3–14.4.7 | CSP, nosniff, HSTS, Referrer-Policy, chống nhúng khung | ✅ | `test_security_headers_on_html_api_and_static` |

## 6. Việc nên làm tiếp

1. Cho script cài đặt tự khóa quyền ghi thư mục mã của agent (mối đe dọa 17). Đây là việc quan trọng nhất.
2. Bắt buộc TOTP cho tài khoản admin.
3. Nâng mật khẩu tối thiểu lên 12 ký tự và chặn các mật khẩu phổ biến.
4. Đổi tên cookie sang `__Host-ogk_session`.
5. Tắt log truy cập, hoặc che token ở đường dẫn `/cv/`.
6. Khóa phiên bản thư viện và quét lỗ hổng trước mỗi lần phát hành.
