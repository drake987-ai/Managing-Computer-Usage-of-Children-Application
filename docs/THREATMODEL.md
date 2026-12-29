# OpenGuard Kids: Mô hình mối đe dọa

Tài liệu này đáp ứng yêu cầu F5-8 và F5-9 của đề. Nội dung gồm những cách hệ thống có thể bị tấn công hoặc lạm dụng, biện pháp đã có trong mã nguồn, rủi ro còn lại, và checklist theo OWASP ASVS (Application Security Verification Standard, bộ tiêu chí kiểm tra bảo mật ứng dụng web). Tên test trong các bảng nằm ở `tests/unit/` và `tests/integration/`.

## 1. Phạm vi sử dụng hợp pháp

OpenGuard Kids chỉ dành cho **cha mẹ hoặc người giám hộ hỗ trợ con mình**, trên máy tính của gia đình, và trẻ biết ứng dụng đang chạy.

| Được phép | Không được phép |
|---|---|
| Cài trên máy của gia đình cho con dùng | Cài trên máy của người lớn khác: vợ, chồng, người yêu, nhân viên |
| Nói với con về ứng dụng trước khi cài | Cài lén, hoặc giấu việc có ứng dụng |
| Thử nghiệm trên máy ảo của nhóm | Thử nghiệm trên trẻ em thật hoặc máy người khác khi chưa được đồng ý |

Việc tạo mã ghép đôi được ghi vào nhật ký như sự đồng ý của cha mẹ, theo yêu cầu của đề dựa trên Nghị định 13/2023/NĐ-CP. Từ ngày 01/01/2026, nghị định này được thay bằng Nghị định 356/2025/NĐ-CP.

## 2. Tài sản, người tấn công và ranh giới tin cậy

### 2.1. Tài sản cần bảo vệ

| Tài sản | Nằm ở đâu | Vì sao quan trọng |
|---|---|---|
| Dữ liệu sử dụng của trẻ | Cơ sở dữ liệu của server, `agent.db` trên máy trẻ | Thông tin riêng của trẻ em |
| Luật do phụ huynh đặt (hạn mức, lịch, danh sách chặn) | Server, bản lưu trên máy trẻ | Sửa được luật là vô hiệu hóa sản phẩm |
| Khóa ký Ed25519, khóa AES, khóa CA | Server, ngoài git | Lộ khóa thì giả được luật hoặc server, hoặc đọc được trường đã mã hóa |
| Mật khẩu phụ huynh | Server, chỉ lưu dạng băm | Vào được dashboard là đổi được mọi luật |
| Token của thiết bị | Máy trẻ, mã hóa bằng DPAPI; server chỉ lưu dạng băm | Giả làm máy của trẻ |
| Mã nguồn của agent | Thư mục cài đặt trên máy trẻ | Service chạy mã này bằng quyền cao nhất |

### 2.2. Người có thể tấn công

| Người tấn công | Khả năng giả định |
|---|---|
| Trẻ 6–11 tuổi | Ngồi trước máy, dùng tài khoản Windows Standard, thử tắt ứng dụng, đổi giờ, đổi DNS, tìm mẹo trên mạng |
| Phụ huynh của gia đình khác | Có tài khoản hợp lệ trên cùng server |
| Người trong cùng mạng LAN | Nghe lén, sửa gói tin, giả làm server |
| Người muốn theo dõi người lớn | Có quyền quản trị trên máy của nạn nhân |
| Trang web độc hại | Chạy mã trong trình duyệt của phụ huynh hoặc của trẻ |

### 2.3. Ranh giới tin cậy

```mermaid
flowchart LR
    subgraph PC["Máy của trẻ"]
        T["Khay<br/>(quyền của trẻ)"] -- "HTTP 127.0.0.1 + token" --> S["Service<br/>(LocalSystem)"]
        W["Trình duyệt của trẻ"] -- "DNS cổng 53" --> S
        S --> D[("agent.db, credentials.json<br/>chỉ SYSTEM và Administrators")]
    end
    S -- "HTTPS, ghim CA, token thiết bị" --> V["OGK-Server"]
    S -- "DNS" --> R["DNS gốc"]
    B["Trình duyệt của phụ huynh"] -- "HTTPS, cookie, CSRF" --> V
    V --> DB[("SQLite<br/>một số trường mã hóa AES-GCM")]
```

Có ba ranh giới chính: từ quyền của trẻ sang quyền hệ thống, từ máy trẻ ra mạng, và từ trình duyệt vào server.

## 3. Bảng STRIDE

Chữ cái đầu của mã cho biết loại mối đe dọa. S (Spoofing): giả mạo danh tính. T (Tampering): sửa đổi. R (Repudiation): chối bỏ. I (Information disclosure): lộ thông tin. D (Denial of service): từ chối dịch vụ. E (Elevation of privilege): leo thang đặc quyền. Mã L1 là trường hợp lạm dụng sản phẩm, hậu quả chính là lộ thông tin (I).

Hai kịch bản bắt buộc của đề:

- **Chính trẻ là người tấn công:** T1, T2, T3, D1, D2, E2.
- **Sản phẩm bị lạm dụng để theo dõi người lớn:** L1.

| Mã | Mối đe dọa | Biện pháp đã có | Bằng chứng | Rủi ro còn lại |
|---|---|---|---|---|
| S1 | Người trong mạng LAN nghe lén, hoặc giả làm server để gửi luật sai và lấy token | TLS 1.2 trở lên; agent chỉ tin CA đã ghim lúc ghép đôi | `test_server_with_other_ca_refused`, `test_wrong_pin_refused_before_network`, `test_old_tls_versions_are_refused` | CA lab bị lộ khóa thì phải ghép đôi lại |
| S2 | Đoán mật khẩu phụ huynh | Argon2id, tối thiểu 10 ký tự, khóa 15 phút sau 5 lần sai, giới hạn theo IP, TOTP tùy chọn | `test_lockout_after_5_failures_for_15_minutes`, `test_login_rate_limited_per_ip`, `test_optional_totp_2fa_full_lifecycle` | Trẻ nhìn thấy phụ huynh gõ mật khẩu. Kẻ xấu có thể cố ý nhập sai để khóa tài khoản 15 phút |
| S3 | Đánh cắp phiên, hoặc lừa trình duyệt của phụ huynh gửi lệnh (CSRF) | Cookie HttpOnly, Secure, SameSite=Lax; hạn 12 giờ; token CSRF; kiểm tra Origin; CSP không cho script ngoài | `test_write_without_csrf_is_forbidden`, `test_login_sets_hardened_cookie`, `test_logout_revokes_server_side` | Máy của phụ huynh nhiễm mã độc |
| S4 | Dùng lại mã ghép đôi, hoặc token của thiết bị đã gỡ | Mã hạn 10 phút, dùng một lần; token truy cập hạn 15 phút, token làm mới đổi sau mỗi lần dùng; danh sách thu hồi; lưu dạng băm | `test_enroll_code_is_hashed_one_per_child_and_audited_as_consent`, `test_refresh_rotates_and_old_refresh_dies`, `test_revoked_device_cannot_use_or_refresh_tokens` | Người có quyền quản trị trên máy trẻ lấy được token của máy đó |
| T1 | **Trẻ** sửa luật hoặc số phút đã dùng lưu trên máy | Thư mục dữ liệu chỉ SYSTEM và Administrators ghi được; luật có chữ ký | `test_production_dir_gets_acl`, `test_private_folder_acl_has_no_users` | Không chống được nếu trẻ có quyền quản trị |
| T2 | **Trẻ** lùi đồng hồ Windows để có thêm giờ | Tính giờ bằng đồng hồ đơn điệu, neo theo giờ server; ghi nhật ký khi đồng hồ nhảy | `test_turning_clock_back_3h_is_detected_and_does_not_add_quota`, `test_clock_turned_back_while_stopped_is_caught` | Tăng đồng hồ khi agent tắt và mất mạng chỉ được sửa ở lần kết nối sau |
| T3 | **Trẻ** đi vòng qua bộ lọc DNS | Đặt lại DNS mỗi 30 giây, tường lửa chặn cổng 53 và 853, chặn máy chủ DoH đã biết | Kết quả M3 trong `docs/BaoCaoKyThuatMang.pdf` và `docs/measurements/m3/` | DoH theo IP, proxy và vào thẳng bằng IP vẫn vượt được |
| T4 | Sửa luật trên đường truyền, trong bộ đệm, hoặc gửi lại luật cũ | Chữ ký Ed25519; agent chỉ giữ khóa công khai; từ chối phiên bản cũ hơn | `test_tampered_policy_refused_last_good_kept`, `test_keeper_accepts_newer_rejects_older` | Server bị chiếm thì khóa ký cũng mất |
| T5 | Người lạ gỡ ứng dụng bằng quy trình gỡ | Phải nhập mật khẩu phụ huynh, sai 5 lần khóa 15 phút, có nhật ký | `test_five_wrong_passwords_lock_for_15_minutes` | Quản trị viên có thể gỡ service bằng công cụ của Windows. Nhóm **chủ ý không chống gỡ** |
| R1 | Phụ huynh chối đã đổi luật hoặc mở khóa, hoặc trẻ nghi luật bị đổi lén | Nhật ký ghi ai, lúc nào, IP, giá trị cũ và mới; trẻ xem được | `test_parent_reads_who_when_ip_old_new` | Người có quyền ghi trực tiếp vào tệp SQLite sửa được nhật ký |
| I1 | Phụ huynh đọc dữ liệu của gia đình khác bằng cách đổi mã số trên URL (IDOR) | Lọc theo chủ sở hữu ngay trong câu truy vấn; trả 404; admin không có ngoại lệ | `test_parent_cannot_read_other_familys_child`, `test_owned_by_lookups_refuse_foreign_ids` | Truy vấn viết sau này có thể quên lọc |
| I2 | Lộ tệp cơ sở dữ liệu của server | Biệt danh và khóa TOTP mã hóa AES-256-GCM; mật khẩu, phiên, token và mã ghép đôi chỉ lưu băm; tự xóa sau 90 ngày | `test_create_child_encrypts_nickname_and_audits`, `test_only_session_hash_is_stored`, `test_tampered_blob_rejected` | Email, tên ứng dụng và tên miền không mã hóa |
| D1 | **Trẻ** tắt service để không bị quản lý | Service chạy bằng LocalSystem; Windows tự chạy lại sau 5, 5 và 30 giây | Trên hai máy ảo, trẻ bị từ chối khi `taskkill` (`docs/measurements/m5/`); `test_install_script_sets_recovery_and_visible_service` | Tài khoản quản trị, Safe Mode, khởi động từ USB |
| D2 | **Trẻ** tắt icon khay để agent ngừng kiểm soát | Khay tự chạy khi đăng nhập; việc mất khay được ghi vào nhật ký của phụ huynh | Trên máy ảo, bộ lọc thôi chặn sau 30,2 giây; `test_no_tray_state_is_audited_once_per_window` | **Chấp nhận:** agent phải tự dừng để không thành phần mềm chạy ẩn. Trẻ dùng máy tự do cho tới khi phụ huynh xem nhật ký |
| D3 | Gửi dồn dập làm nghẽn server | Giới hạn tần suất theo IP ở các điểm nhạy cảm; tối đa 500 sự kiện mỗi lô; phân trang | `test_enroll_rate_limited`, `test_batch_size_limit_and_auth` | Không chống được tấn công quy mô lớn từ nhiều địa chỉ |
| E1 | Trang web hoặc chương trình khác gọi vào kênh khay ↔ service | Chỉ nghe ở 127.0.0.1; token ngẫu nhiên; kiểm tra Host; từ chối yêu cầu có Origin; khay không đổi được luật | `test_ipc_requires_token_loopback_host_and_no_browser_origin` | Chương trình chạy bằng tài khoản trẻ đọc được token, nên có thể giả tín hiệu của khay |
| E2 | **Trẻ** sửa mã nguồn của agent, vì service chạy mã đó bằng quyền cao nhất | Hướng dẫn cài yêu cầu khóa quyền ghi thư mục mã bằng `icacls` | `docs/phu-luc/CAI_DAT_VM.md` mục 3 | **Chưa xử lý xong:** `install_service.ps1` không tự khóa quyền. Quên bước này thì trẻ có thể chiếm quyền SYSTEM |
| L1 | **Cài lén lên máy người lớn để theo dõi (stalkerware)** | Không có chế độ ẩn: icon luôn hiện, mất icon thì agent tự dừng; service hiện trong `services.msc`; có màn hình đồng ý; không thu nội dung, ảnh màn hình, phím gõ hay URL đầy đủ; người dùng máy xem được mọi dữ liệu | `test_tray_missing_stops_control_and_counting`, `test_event_table_has_only_f3_1_fields` | Nạn nhân có thể không để ý icon hoặc bị ép dùng. Mã nguồn mở có thể bị sửa. Xem mục 4 |

## 4. Vì sao sản phẩm khó dùng để theo dõi lén

1. **Không có công tắc ẩn.** Nếu khay không gửi tín hiệu trong 30 giây (có 120 giây chờ khi mới đăng nhập), agent ngừng chặn, khóa và đếm giờ.
2. **Ít dữ liệu.** Chỉ có tên ứng dụng, tên miền cấp hai, thời lượng và thời điểm. Danh sách đầy đủ ở `docs/PRIVACY.md`.
3. **Người dùng máy xem được cùng dữ liệu**, và xem được cả nhật ký đổi luật.
4. **Có thông báo** khi agent khởi động và mỗi lần chặn hoặc khóa.

Các biện pháp này làm việc theo dõi lén khó hơn, không loại bỏ hoàn toàn. Người có quyền quản trị và biết lập trình có thể sửa mã nguồn.

## 5. Rủi ro được chấp nhận

- **Người có quyền quản trị trên máy trẻ** gỡ được mọi biện pháp. Điều kiện sử dụng là trẻ dùng tài khoản Standard.
- **Đường vòng qua mạng:** DoH theo IP, proxy và VPN có thể qua được bộ lọc DNS. Kết quả thử ở phần M3 của `docs/BaoCaoKyThuatMang.pdf`.
- **Tắt icon khay thì agent ngừng kiểm soát.** Nhóm ưu tiên sự minh bạch hơn khả năng kiểm soát.
- **CA tự ký** chỉ phù hợp phòng lab. Triển khai thật cần chứng chỉ công khai và nơi giữ khóa riêng.

Mối đe dọa E2 **không** nằm trong nhóm này: đây là lỗi cần sửa.

## 6. Checklist OWASP ASVS 4.0.3

Nhóm tự đánh giá các yêu cầu liên quan tới đồ án, chủ yếu ở mức L1. Đây không phải kiểm định độc lập.

✅ đạt, 🟡 đạt một phần, ❌ chưa đạt.

| Mã | Yêu cầu (tóm tắt) | Kết quả | Bằng chứng, ghi chú |
|---|---|---|---|
| **Xác thực** | | | |
| 2.1.1 | Mật khẩu ít nhất 12 ký tự | ❌ | Đang là 10, đúng mức tối thiểu của đề nhưng thấp hơn ASVS. `test_password_shorter_than_10_rejected` |
| 2.1.2 | Cho mật khẩu dài 64 ký tự, từ chối trên 128 | 🟡 | Cho tới 256 ký tự |
| 2.1.5, 2.1.6 | Đổi được mật khẩu, phải nhập mật khẩu cũ | ✅ | `server/app/api/auth.py` |
| 2.1.7 | So với danh sách mật khẩu đã lộ | ❌ | Chưa làm |
| 2.2.1 | Chống dò mật khẩu | ✅ | Khóa 15 phút và giới hạn theo IP |
| 2.4.1 | Mật khẩu băm bằng thuật toán chậm, có muối | ✅ | Argon2id. `test_hash_is_argon2id_and_verifies` |
| **Phiên đăng nhập** | | | |
| 3.1.1 | Không để token phiên trong URL | 🟡 | Link xem cho trẻ có token dùng một lần, hạn 5 phút |
| 3.2.1 | Tạo phiên mới khi đăng nhập | ✅ | `test_new_session_id_on_each_login` |
| 3.2.2 | Mã phiên đủ ngẫu nhiên (từ 64 bit) | ✅ | 256 bit, `server/app/core/websession.py` |
| 3.3.1 | Đăng xuất hoặc hết hạn làm phiên mất hiệu lực | ✅ | `test_logout_revokes_server_side`, `test_expired_session_rejected` |
| 3.3.3 | Đổi mật khẩu thì hủy các phiên khác | ✅ | `test_change_password_revokes_other_sessions_and_rotates_current` |
| 3.4.1–3.4.3 | Cookie Secure, HttpOnly, SameSite | ✅ | `test_login_sets_hardened_cookie` |
| 3.4.4 | Cookie dùng tiền tố `__Host-` | ❌ | Tên cookie là `ogk_session` |
| **Phân quyền** | | | |
| 4.1.1, 4.1.3 | Kiểm quyền ở server, quyền tối thiểu | ✅ | Ba vai trò. `test_child_view_session_limited_to_child_routes`, `test_admin_role` |
| 4.2.1 | Chống IDOR | ✅ | `test_roles_idor.py`, `test_scoping.py` |
| 4.2.2 | Chống CSRF | ✅ | Áp dụng cho mọi thao tác ghi. `test_write_without_csrf_is_forbidden` |
| 4.3.1 | Trang quản trị dùng xác thực nhiều lớp | ❌ | TOTP có nhưng không bắt buộc với admin |
| **Dữ liệu vào và ra** | | | |
| 5.1.3 | Kiểm tra đầu vào theo danh sách cho phép | ✅ | Pydantic, từ chối trường lạ. `test_policy_schema.py` |
| 5.3.3 | Chống XSS | ✅ | Jinja2 tự escape, JavaScript không dùng `innerHTML`, có CSP |
| 5.3.4 | Chống SQL injection | ✅ | SQLAlchemy, truy vấn có tham số |
| 13.2.2 | Kiểm tra lược đồ JSON | ✅ | Pydantic |
| **Mật mã và khóa** | | | |
| 6.2.1 | Lỗi mã hóa được xử lý an toàn | ✅ | `test_tampered_blob_rejected` |
| 6.4.1 | Quản lý khóa bí mật an toàn | 🟡 | Khóa không nằm trong git, đọc từ biến môi trường (`test_non_development_requires_all_secrets`); chưa dùng kho khóa riêng |
| **Nhật ký và dữ liệu** | | | |
| 7.1.1 | Không ghi mật khẩu, token vào log | 🟡 | Mã của nhóm không ghi; log truy cập của Uvicorn có thể chứa đường dẫn của link dùng một lần |
| 8.2.1 | Không lưu đệm dữ liệu nhạy cảm | ✅ | `Cache-Control: no-store` |
| 8.3.2, 8.3.3 | Xóa, xuất được dữ liệu; giải thích rõ ràng | ✅ | Nút xóa toàn bộ, xuất CSV, `docs/PRIVACY.md`, `test_privacy_doc.py` |
| **Kênh truyền** | | | |
| 9.1.1, 9.1.3 | Luôn dùng TLS 1.2 trở lên | ✅ | Server không chạy HTTP trần. `test_old_tls_versions_are_refused` |
| 9.2.1 | Kết nối dùng chứng chỉ tin cậy | 🟡 | Agent ghim CA; trình duyệt của phụ huynh vẫn cảnh báo vì CA tự ký |
| **Cấu hình** | | | |
| 14.2.1 | Thư viện được cập nhật | 🟡 | Mới khai báo phiên bản tối thiểu, chưa quét lỗ hổng định kỳ |
| 14.3.2 | Tắt tính năng dành cho lập trình viên khi chạy thật | ✅ | Trang tài liệu API luôn tắt; `openapi.json` chỉ có ở môi trường phát triển (`server/app/main.py`) |
| 14.4.3–14.4.7 | CSP, nosniff, HSTS, Referrer-Policy, chống nhúng khung | ✅ | `test_security_headers_on_html_api_and_static` |

## 7. Việc nên làm tiếp

1. Cho `install_service.ps1` tự khóa quyền ghi thư mục mã của agent (E2). Đây là việc quan trọng nhất.
2. Bắt buộc TOTP cho tài khoản admin.
3. Nâng mật khẩu tối thiểu lên 12 ký tự và chặn các mật khẩu phổ biến.
4. Đổi tên cookie sang `__Host-ogk_session`.
5. Tắt log truy cập, hoặc che token ở đường dẫn `/cv/`.
6. Khóa phiên bản thư viện và quét lỗ hổng (ví dụ bằng `pip-audit`) trước mỗi lần phát hành.
