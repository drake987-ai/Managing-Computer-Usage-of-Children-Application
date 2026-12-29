# OpenGuard Kids — Dữ liệu được lưu và lý do

> Áp dụng F3-5 và NT2 (tối thiểu dữ liệu). Bảng dưới liệt kê **mọi cột** trong cơ sở dữ liệu server
> (`server/app/db/models.py`). Trường nào không giải thích được mục đích thì phải bỏ khỏi lược đồ.
> Thêm hay đổi cột ⇒ sửa file này trong **cùng commit** (test `tests/unit/test_privacy_doc.py` sẽ báo lỗi nếu thiếu).

## 1. Những gì OpenGuard Kids **không bao giờ** thu thập
- Nội dung tin nhắn, email, tài liệu; nội dung gõ phím; ảnh chụp màn hình (CAM1).
- URL đầy đủ, đường dẫn trang, tham số tìm kiếm; tiêu đề cửa sổ (NT2).
- Họ tên thật, ngày sinh, ảnh, vị trí của trẻ — chỉ có **biệt danh** (mã hóa) và **nhóm tuổi**.
- Không gửi dữ liệu cho bên thứ ba (CAM3). Ngoại lệ kỹ thuật duy nhất: truy vấn DNS được chuyển tiếp tới máy chủ DNS gốc để phân giải tên miền.
- Bộ lọc DNS trên máy trẻ **không ghi log** tên truy vấn. Sự kiện `domain_query` chỉ ghi tên miền cấp hai, tối đa 1 lần/tên miền/5 phút; `blocked_domain` tối đa 1 lần/tên miền/phút.

## 2. Quy ước
- **Thời hạn**: "90 ngày" = tác vụ dọn dữ liệu tự động xóa bản ghi cũ hơn 90 ngày (F3-4, `OGK_RETENTION_DAYS`).
  "Theo tài khoản" = còn khi tài khoản/trẻ/thiết bị còn; bị xóa theo (xóa dây chuyền) khi phụ huynh xóa.
  Nút **"Xóa toàn bộ dữ liệu của con tôi"** xóa ngay mọi dòng gắn với trẻ đó trên server và bộ đệm trên máy trẻ.
- **Ai xem**: *PH* = phụ huynh sở hữu (qua dashboard), *Trẻ* = trẻ (màn hình "child-view"/tray, NT5),
  *Hệ thống* = chỉ mã server dùng nội bộ, không hiển thị.
- Mọi thời gian lưu ở **UTC**.

## 3. Bảng dữ liệu server

### 3.1 `parent` — tài khoản phụ huynh
| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| `parent.id` | Khóa nội bộ | Theo tài khoản | Hệ thống |
| `parent.email` | Tên đăng nhập | Theo tài khoản | PH |
| `parent.password_hash` | Xác thực; chỉ lưu băm argon2id, không lưu mật khẩu (F5-1) | Theo tài khoản | Hệ thống |
| `parent.display_name` | Tên hiển thị cho trẻ biết **ai đặt luật** (NT4), vd "Mẹ Lan" | Theo tài khoản | PH, Trẻ |
| `parent.totp_secret_enc` | Xác thực 2 lớp TOTP (tùy chọn, F5-1); mã hóa AES-GCM (F5-5) | Theo tài khoản | Hệ thống |
| `parent.failed_logins` | Đếm số lần sai mật khẩu để khóa tạm (F5-1) | Đặt lại khi đăng nhập đúng | Hệ thống |
| `parent.locked_until` | Thời điểm hết khóa tạm 15 phút (F5-1) | Đến khi hết khóa | Hệ thống |
| `parent.created_at` | Ngày tạo tài khoản | Theo tài khoản | PH |

### 3.2 `child` — hồ sơ trẻ
| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| `child.id` | Khóa nội bộ | Theo tài khoản | Hệ thống |
| `child.parent_id` | Gắn trẻ với phụ huynh sở hữu (phân quyền, F5-6) | Theo tài khoản | Hệ thống |
| `child.nickname_enc` | Biệt danh để phụ huynh phân biệt các con; mã hóa AES-GCM (F5-5), không dùng họ tên thật | Theo tài khoản | PH, Trẻ |
| `child.age_band` | Nhóm tuổi (`6-11`, `12-15`, `16-17`) để chọn chính sách mặc định (F2-4); không lưu ngày sinh | Theo tài khoản | PH, Trẻ |
| `child.created_at` | Ngày tạo hồ sơ | Theo tài khoản | PH |

### 3.3 `device` — máy tính của trẻ đã ghép đôi
| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| `device.id` | Mã thiết bị ngẫu nhiên (UUID) | Theo thiết bị | PH |
| `device.child_id` | Máy này thuộc trẻ nào | Theo thiết bị | Hệ thống |
| `device.label` | Tên do phụ huynh đặt, vd "Máy học của Bin" | Theo thiết bị | PH, Trẻ |
| `device.fingerprint_hash` | Agent gửi băm SHA-256 của định danh máy + muối; server chỉ lưu băm HMAC của giá trị đó để nhận ra khi cài lại agent trên cùng máy (P-1). Không đọc được định danh gốc | Theo thiết bị | Hệ thống |
| `device.refresh_hash` | Băm của refresh token hiện hành; không lưu token gốc (F5-4, F5-5) | Đến khi xoay vòng/thu hồi | Hệ thống |
| `device.revoked_at` | Thời điểm phụ huynh gỡ thiết bị → mọi token mất hiệu lực (F5-4) | Theo thiết bị | PH |
| `device.last_seen_at` | Lần cuối máy liên lạc server — cho phụ huynh biết agent còn chạy | Theo thiết bị | PH, Trẻ |
| `device.last_policy_version` | Phiên bản luật máy đang áp dụng — phát hiện máy chưa nhận luật mới | Theo thiết bị | PH, Trẻ |
| `device.created_at` | Ngày ghép đôi | Theo thiết bị | PH, Trẻ |

### 3.4 `enroll_code` — mã ghép đôi (điểm ghi nhận đồng ý, P-1)
| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| `enroll_code.code_hash` | Băm HMAC-SHA256 của mã 8 ký tự; không lưu mã gốc | Hết hạn sau 10 phút, dọn theo chu kỳ 90 ngày | Hệ thống |
| `enroll_code.parent_id` | Phụ huynh tạo mã (người đồng ý) | Như trên | Hệ thống |
| `enroll_code.child_id` | Mã dùng cho hồ sơ trẻ nào | Như trên | Hệ thống |
| `enroll_code.expires_at` | Hạn dùng 10 phút | Như trên | PH |
| `enroll_code.used_at` | Đảm bảo mã chỉ dùng 1 lần | Như trên | Hệ thống |
| `enroll_code.created_at` | Thời điểm tạo mã | Như trên | Hệ thống |

### 3.5 `token_revocation` — token thiết bị đã bị thu hồi
| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| `token_revocation.jti` | Mã định danh token bị thu hồi — từ chối nếu dùng lại (F5-4) | Đến khi token đó hết hạn | Hệ thống |
| `token_revocation.device_id` | Token của thiết bị nào | Như trên | Hệ thống |
| `token_revocation.revoked_at` | Thời điểm thu hồi | Như trên | Hệ thống |

### 3.6 `policy` — luật do phụ huynh đặt (bất biến, F4-3)
| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| `policy.id` | Khóa nội bộ, cũng là `policy_id` trong sự kiện | Theo trẻ | Hệ thống |
| `policy.child_id` | Luật áp cho trẻ nào | Theo trẻ | Hệ thống |
| `policy.version` | Số phiên bản tăng dần; agent từ chối bản cũ hơn (F4-3) | Theo trẻ | PH, Trẻ |
| `policy.body_json` | Tài liệu chính sách đã ký, bất biến: nội dung luật (giờ dùng, lịch, app/tên miền bị chặn, lý do chặn) + số phiên bản, thời điểm ban hành và **tên hiển thị của người đặt luật tại thời điểm đó** (để trẻ biết ai đặt luật — NT4). Chỉ nhận tên miền, không nhận URL; không có trường tự do ngoài lý do chặn. Có thể chứa `local_unlock_hash` = **băm argon2id** của mật khẩu mở khóa tại máy do PH đặt (khác mật khẩu đăng nhập; dùng khi máy mất kết nối quá `offline.max_days`, D-002) — API của PH chỉ trả "đã đặt / chưa đặt", audit không ghi giá trị băm, trẻ không xem được | Theo trẻ | PH, Trẻ (trừ `local_unlock_hash`) |
| `policy.signature` | Chữ ký Ed25519 để agent phát hiện luật bị sửa trái phép (D-003) | Theo trẻ | Hệ thống |
| `policy.created_by` | Ai đặt luật — hiện cho trẻ cùng lý do chặn (NT4) | Theo trẻ | PH, Trẻ |
| `policy.created_at` | Thời điểm đặt luật | Theo trẻ | PH, Trẻ |

### 3.7 `event` — sự kiện sử dụng (đúng lược đồ F3-1)
| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| `event.id` | Khóa nội bộ | 90 ngày | Hệ thống |
| `event.ts` | Thời điểm xảy ra — vẽ biểu đồ ngày/tuần (F3-2) | 90 ngày | PH, Trẻ |
| `event.device_id` | Máy phát sinh sự kiện | 90 ngày | PH, Trẻ |
| `event.child_id` | Sự kiện của trẻ nào | 90 ngày | PH, Trẻ |
| `event.type` | Một trong 9 loại cố định của F3-1 (mở/đóng app, truy vấn tên miền, bị chặn, cảnh báo, khóa…) | 90 ngày | PH, Trẻ |
| `event.subject` | **Tên ứng dụng** hoặc **tên miền cấp hai** (vd `example.com`), **không bao giờ** là URL | 90 ngày | PH, Trẻ |
| `event.duration_sec` | Thời lượng sử dụng (giây) | 90 ngày | PH, Trẻ |
| `event.policy_id` | Luật nào đang áp dụng khi xảy ra — giải thích vì sao bị chặn (NT4) | 90 ngày | PH, Trẻ |
| `event.idempotency_key` | **Cột kỹ thuật**: UUID ngẫu nhiên do agent sinh, giúp gửi lại sau khi mất mạng mà không bị trùng (P-4). Không mang thông tin về trẻ | 90 ngày | Hệ thống |

### 3.8 `child_request` — yêu cầu của trẻ (NT3)
| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| `child_request.id` | Khóa nội bộ | 90 ngày | Hệ thống |
| `child_request.child_id` | Yêu cầu của trẻ nào | 90 ngày | PH, Trẻ |
| `child_request.device_id` | Gửi từ máy nào (để cộng giờ đúng máy) | 90 ngày | PH |
| `child_request.kind` | Loại: xin thêm giờ / báo chặn nhầm | 90 ngày | PH, Trẻ |
| `child_request.subject` | App hoặc tên miền cấp hai bị chặn nhầm (không phải URL) | 90 ngày | PH, Trẻ |
| `child_request.reason_code` | Lý do chọn sẵn (`homework`, `almost_done`, `wrong_block`, `other`) — **không có ô chữ tự do** (D-007) | 90 ngày | PH, Trẻ |
| `child_request.status` | Đang chờ / đồng ý / từ chối — mọi yêu cầu đều có phản hồi (NT3) | 90 ngày | PH, Trẻ |
| `child_request.response` | Lời nhắn phụ huynh trả lời trẻ (≤280 ký tự) | 90 ngày | PH, Trẻ |
| `child_request.created_at` | Thời điểm gửi | 90 ngày | PH, Trẻ |
| `child_request.responded_at` | Thời điểm phụ huynh trả lời | 90 ngày | PH, Trẻ |

### 3.9 `command` — lệnh gửi xuống máy trẻ
| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| `command.id` | Khóa nội bộ, dùng để xác nhận đã nhận (ack) | 90 ngày | Hệ thống |
| `command.device_id` | Lệnh cho máy nào | 90 ngày | Hệ thống |
| `command.type` | Khóa ngay / mở khóa / cộng giờ / xóa dữ liệu / có luật mới / đã trả lời yêu cầu | 90 ngày | PH |
| `command.args_json` | Tham số lệnh: số phút cộng thêm, số phiên bản luật mới, tên hiển thị PH đã ra lệnh (`set_by`) và lý do khóa ngắn do PH viết (≤80 ký tự) — để trẻ biết ai khóa và vì sao (NT4); lệnh `request_answered` mang mã yêu cầu, kết quả duyệt/từ chối, số phút và lời nhắn của PH (bản sao `child_request.response`) để khay hiện phản hồi (NT3). Không chứa dữ liệu hoạt động của trẻ | 90 ngày | PH, Trẻ (trên khay) |
| `command.created_at` | Thời điểm tạo lệnh | 90 ngày | PH |
| `command.delivered_at` | Đã gửi xuống máy | 90 ngày | PH |
| `command.acked_at` | Máy xác nhận đã thực hiện | 90 ngày | PH |

### 3.10 `audit_log` — nhật ký thay đổi (F4-4, NT5)
| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| `audit_log.id` | Khóa nội bộ | 90 ngày | Hệ thống |
| `audit_log.ts` | Lúc nào | 90 ngày | PH, Trẻ |
| `audit_log.actor_type` | Ai thực hiện: phụ huynh / thiết bị / hệ thống | 90 ngày | PH, Trẻ |
| `audit_log.actor_id` | Mã của người/thiết bị thực hiện (trẻ chỉ thấy tên hiển thị của PH / "Máy tính của em" / "Ứng dụng", không thấy mã) | 90 ngày | PH |
| `audit_log.ip` | Thực hiện từ IP nào — F4-4 yêu cầu; chỉ IP của phiên phụ huynh/thiết bị | 90 ngày | PH |
| `audit_log.action` | Hành động, vd `policy.create`, `enroll_code.create` (= bằng chứng đồng ý), `device.clock_tamper` (D-005), `device.uninstall` / `device.uninstall_failed` (gỡ cài đặt bằng mật khẩu phụ huynh — không lưu mật khẩu, F4-5), `device.tray_missing`, `request.answer` (PH trả lời yêu cầu: loại, kết quả, số phút — không chép lời nhắn) (biểu tượng khay bị tắt nên agent tạm dừng, F5-9; tối đa 1 dòng/30 phút) | 90 ngày | PH, Trẻ |
| `audit_log.target_type` | Loại đối tượng bị thay đổi | 90 ngày | PH, Trẻ |
| `audit_log.target_id` | Đối tượng bị thay đổi | 90 ngày | PH, Trẻ |
| `audit_log.old_json` | Giá trị cũ — **không bao giờ** chứa mật khẩu, băm, token hay khóa. Đổi luật: chỉ các luật thay đổi (vd `quota.weekday_min: 90`). Trẻ xem dưới dạng câu ngắn | 90 ngày | PH, Trẻ |
| `audit_log.new_json` | Giá trị mới — cùng ràng buộc như trên | 90 ngày | PH, Trẻ |
| `audit_log.child_id` | Thay đổi liên quan trẻ nào (để trẻ xem được). Không phải khóa ngoại: dòng "đã xóa dữ liệu của trẻ" phải còn lại làm bằng chứng sau khi xóa | 90 ngày | PH, Trẻ |

### 3.11 `web_session` — phiên đăng nhập dashboard (F5-2)
| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| `web_session.id_hash` | Băm của cookie phiên; không lưu giá trị cookie | 12 giờ hoặc đến khi đăng xuất | Hệ thống |
| `web_session.role` | `parent` hoặc `child_view` — quyết định được xem gì | Như trên | Hệ thống |
| `web_session.parent_id` | Phiên của phụ huynh nào | Như trên | Hệ thống |
| `web_session.child_id` | Phiên xem của trẻ nào | Như trên | Hệ thống |
| `web_session.csrf_token` | Chống giả mạo yêu cầu (CSRF) | Như trên | Hệ thống |
| `web_session.created_at` | Lúc đăng nhập | Như trên | Hệ thống |
| `web_session.expires_at` | Hết hạn 12 giờ | Như trên | Hệ thống |
| `web_session.revoked_at` | Đăng xuất / bị hủy | Như trên | Hệ thống |

### 3.11b `child_view_link` — link "Xem cả tuần" trên khay (D-009, NT5)
Không chứa dữ liệu cá nhân mới: chỉ là vé vào trang child-view, dùng một lần.

| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| `child_view_link.token_hash` | Băm SHA-256 của link; không lưu link gốc | Hết hạn sau 5 phút; job dọn dẹp hằng ngày xóa link đã hết hạn | Hệ thống |
| `child_view_link.device_id` | Máy của trẻ đã xin link (link mới thay link cũ) | Như trên | Hệ thống |
| `child_view_link.child_id` | Link mở trang xem của trẻ nào | Như trên | Hệ thống |
| `child_view_link.expires_at` | Hạn dùng 5 phút | Như trên | Hệ thống |
| `child_view_link.used_at` | Đảm bảo link chỉ dùng 1 lần | Như trên | Hệ thống |
| `child_view_link.created_at` | Lúc tạo link | Như trên | Hệ thống |

Vai trò **admin** (F5-6) không lưu trong cơ sở dữ liệu: là danh sách email phụ huynh trong biến
môi trường `OGK_ADMIN_EMAILS` trên server. Admin chỉ làm được việc hệ thống (vd bảng phân loại
tên miền); admin **không** xem được dữ liệu của gia đình khác.

### 3.12 `category` — bảng phân loại tên miền (F2-4)
Không chứa dữ liệu cá nhân.

| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| `category.domain` | Tên miền cấp hai | Lâu dài | PH |
| `category.category` | Một trong 6 nhóm (giáo dục, giải trí, mạng xã hội, trò chơi, không phù hợp lứa tuổi, chưa phân loại) | Lâu dài | PH, Trẻ |
| `category.source` | Nguồn phân loại: `manual` (nhóm tự gán) hoặc `simulated` (miền mô phỏng `.test`/`.example`/`.invalid`, F2-9) | Lâu dài | PH |

## 4. Dữ liệu trên máy trẻ (agent, `agent.db`)
`%ProgramData%\OpenGuardKids\agent.db` — thư mục bị khóa chỉ SYSTEM và Administrators ghi được,
tài khoản của trẻ chỉ đọc (F5-7). Dữ liệu không rời máy trừ hàng đợi sự kiện (gửi lên bảng `event`
ở §3.7). Mỗi dòng dưới đây là một cột thật trong SQLite (có test đối chiếu).

| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| agent · `policy_cache.version` | Số phiên bản luật đã nhận; agent từ chối bản cũ hơn (F4-3) | Bản hiện tại + 1 bản trước | Hệ thống |
| agent · `policy_cache.body_json` | Nguyên văn luật đã ký (giống `policy.body_json`) để vẫn áp luật khi mất mạng (P-4) | Bản hiện tại + 1 bản trước | Hệ thống (Trẻ xem qua tray) |
| agent · `policy_cache.signature` | Chữ ký Ed25519 — kiểm lại mỗi lần đọc, phát hiện file bị sửa | Như trên | Hệ thống |
| agent · `policy_cache.received_at` | Lúc nhận luật — tính số ngày ngoại tuyến (D-002, P-5) | Như trên | Hệ thống |
| agent · `event_queue.seq` | **Cột kỹ thuật**: số thứ tự để gửi theo đúng thứ tự | Tới khi server nhận | Hệ thống |
| agent · `event_queue.idempotency_key` | **Cột kỹ thuật**: UUID ngẫu nhiên chống gửi trùng (giống `event.idempotency_key`) | Tới khi server nhận | Hệ thống |
| agent · `event_queue.payload_json` | Sự kiện chờ gửi — **chỉ** các trường F3-1 `ts, type, subject, duration_sec, policy_id` (agent kiểm tra, không có URL/tiêu đề cửa sổ) | Tới khi server nhận; tối đa 50.000 sự kiện (bỏ cái cũ nhất) | Hệ thống |
| agent · `counters.day_key` | Ngày (theo giờ đã hiệu chỉnh từ server, M6) của bộ đếm | Chỉ ngày hôm nay (ngày cũ bị xóa) | Hệ thống |
| agent · `counters.bucket` | `daily` hoặc mã nhóm ứng dụng (vd `games`) | Như trên | Hệ thống |
| agent · `counters.used_sec` | Số giây đã dùng — để tính hạn mức và cảnh báo 10/5/1 phút (F1-1) | Như trên | Trẻ, PH (qua tray/heartbeat, không lưu ở server) |
| agent · `time_anchor.id` | **Cột kỹ thuật**: luôn = 1 (chỉ một mốc) | Ghi đè mỗi heartbeat / mỗi phút | Hệ thống |
| agent · `time_anchor.server_time` | Giờ tin cậy: giờ server ở heartbeat gần nhất, hoặc suy ra từ nó bằng đồng hồ đơn điệu khi mất mạng — chống lùi đồng hồ máy (M6, F1-5) | Ghi đè mỗi heartbeat / mỗi phút | Hệ thống |
| agent · `time_anchor.mono_at` | Đồng hồ đơn điệu của máy lúc ghi mốc | Ghi đè mỗi heartbeat / mỗi phút | Hệ thống |
| agent · `time_anchor.wall_at` | Giờ hệ thống lúc đó — nối giờ sau khi khởi động lại máy | Ghi đè mỗi heartbeat / mỗi phút | Hệ thống |
| agent · `agent_state.id` | **Cột kỹ thuật**: luôn = 1 (một dòng trạng thái) | Tới khi gỡ agent | Hệ thống |
| agent · `agent_state.last_contact` | Giờ tin cậy của lần heartbeat thành công gần nhất — tính số ngày mất kết nối (P-5, D-002) | Ghi đè mỗi heartbeat | Hệ thống (trẻ thấy thông báo "nhờ bố mẹ kết nối lại") |
| agent · `agent_state.unlock_failures` | Số lần nhập sai mật khẩu mở khóa tại máy liên tiếp (5 lần → khóa 15', D-002) | Về 0 khi đúng hoặc khi bị khóa | Hệ thống |
| agent · `agent_state.unlock_locked_until` | Hết hạn khóa nhập mật khẩu mở khóa tại máy | Tới khi hết hạn | Hệ thống |
| agent · `agent_state.local_unlock_until` | PH đã mở khóa tại máy (bỏ luật) tới lúc nào; xóa khi có kết nối lại. Mỗi lần mở khóa còn ghi một sự kiện `override_granted` (subject `local_unlock`) gửi lên server | ≤ 2 giờ | Trẻ (tray), PH (sự kiện) |
| agent · `agent_state.bonus_day` | Ngày áp dụng số phút cho thêm bên dưới | Ghi đè mỗi lần PH cho thêm | Hệ thống |
| agent · `agent_state.bonus_sec` | Số phút phụ huynh cho thêm **hôm nay** (lệnh `add_minutes`, D-016) — giữ khi máy/dịch vụ khởi động lại; sang ngày mới không còn tác dụng | Ghi đè mỗi lần PH cho thêm | Trẻ (tray: thời gian còn lại), PH |
| agent · `agent_state.parent_lock_by` | Phụ huynh đang bấm "khóa máy ngay" (F4-2): tên người khóa để hiện cho trẻ (NT4) — giữ khi dịch vụ khởi động lại | Tới khi PH mở khóa | Trẻ (cửa sổ giải thích), PH |
| agent · `agent_state.parent_lock_reason` | Lý do ngắn (≤ 80 ký tự) PH ghi khi khóa máy ngay, hiện cho trẻ (NT4) — giữ khi dịch vụ khởi động lại | Tới khi PH mở khóa | Trẻ (cửa sổ giải thích), PH |
| agent · `agent_state.uninstall_failures` | Số lần nhập sai mật khẩu phụ huynh khi gỡ cài đặt liên tiếp (5 lần → khóa 15', F4-5, D-015) | Về 0 khi đúng hoặc khi bị khóa | Hệ thống |
| agent · `agent_state.uninstall_locked_until` | Hết hạn khóa nhập mật khẩu gỡ cài đặt | Tới khi hết hạn | Hệ thống |

Tệp `credentials.json` (cùng thư mục, **chỉ** SYSTEM/Administrators đọc được — trẻ không đọc được):

| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| tệp · `server_url` | Địa chỉ server của gia đình | Tới khi gỡ agent | Hệ thống |
| tệp · `device_id` | Mã thiết bị server cấp khi ghép đôi (giống `device.id`) | Tới khi gỡ agent | Hệ thống |
| tệp · `child_id` | Mã hồ sơ trẻ gắn với máy (không có tên) | Tới khi gỡ agent | Hệ thống |
| tệp · `ca_pem`, `ca_pin` | Chứng chỉ công khai + mã pin của CA lab — chỉ nói chuyện với đúng server (F5-3) | Tới khi gỡ agent | Hệ thống |
| tệp · `policy_verify_key` | Khóa công khai kiểm chữ ký luật (F4-3) | Tới khi gỡ agent | Hệ thống |
| tệp · `access_token`, `refresh_token` | Xác thực máy với server; **mã hóa DPAPI** (bản sao chép sang máy khác không dùng được) | Xoay vòng mỗi 15' | Hệ thống |

Khi ghép đôi, agent chỉ gửi **băm SHA-256 có muối** của MachineGuid (không gửi định danh máy gốc).

Tệp `dns_backup.json` (cùng thư mục, F2-7) — **không rời máy**:

| Trường | Mục đích | Thời hạn | Ai xem |
|---|---|---|---|
| tệp · `adapters[].index`, `adapters[].alias` | Card mạng nào đã được trỏ DNS về bộ lọc (vd "Wi-Fi") | Tới khi gỡ agent (gỡ → xóa tệp) | Hệ thống, PH (lệnh `dns status`) |
| tệp · `adapters[].ipv4`, `adapters[].ipv6`, `adapters[].static` | Máy chủ DNS gốc và kiểu cấu hình (tĩnh/DHCP) — để **khôi phục đúng như cũ** khi gỡ, và dùng làm DNS gốc cho bộ lọc | Như trên | Hệ thống |

**Kiểm soát ứng dụng (F2-1, F2-2)** — agent đọc danh sách tiến trình trong phiên của trẻ, chỉ lấy
**tên tệp**, đường dẫn tệp thực thi và **băm SHA-256 của tệp** để so với luật chặn/cho phép của phụ
huynh (đổi tên app vẫn nhận ra). Đường dẫn và băm chỉ nằm **trong bộ nhớ** (bộ đệm theo đường dẫn +
kích thước + thời điểm sửa), không ghi xuống đĩa, không gửi server. Không đọc dòng lệnh, tiêu đề cửa
sổ hay nội dung app. Sự kiện gửi đi chỉ là `app_start`/`app_stop`/`blocked_app` với `subject` = tên
tệp (vd `game.exe`), đúng lược đồ F3-1.

**Biểu tượng khay ↔ dịch vụ (IPC cục bộ, D-004)** — tệp `ipc.json` (cùng thư mục, chỉ SYSTEM ghi,
người dùng đọc được) chỉ chứa **cổng** 127.0.0.1 và một **mã ngẫu nhiên** tạo lại mỗi lần dịch vụ
khởi động; xóa khi dịch vụ dừng. Khoảng 5 giây/lần, khay báo cho dịch vụ: số giây **không chạm
bàn phím/chuột** (để không tính giờ khi em rời máy, F1-3) và **tên tệp** của ứng dụng đang mở phía
trước (vd `game.exe`, để tính đúng nhóm giờ chơi, F1-6). Hai giá trị này chỉ nằm **trong bộ nhớ**
của dịch vụ (giá trị mới ghi đè giá trị cũ), không ghi xuống đĩa, không gửi server. Không có tiêu đề
cửa sổ, đường dẫn hay nội dung. Danh sách vài ứng dụng/trang vừa bị chặn và yêu cầu em vừa gửi cũng
chỉ giữ trong bộ nhớ (tối đa 10) để em bấm "chặn nhầm" mà không phải gõ chữ (D-007).

Lệnh **"Xóa toàn bộ dữ liệu của con tôi"** (`purge_data`, F3-4) xóa toàn bộ `event_queue` và mọi
bộ đếm của các ngày trước. Bộ đếm **hôm nay** được giữ lại (nếu xóa, trẻ được tính lại hạn mức từ 0);
luật đã ký và mốc giờ được giữ như trên server (D-021, D-022).

## 5. Phiên bản cho em đọc

> ### Ứng dụng này ghi nhận gì về em?
>
> Chào em! OpenGuard Kids giúp em và bố mẹ cùng giữ giờ dùng máy hợp lý. Khi ứng dụng chạy, em luôn thấy biểu tượng nhỏ ở góc màn hình.
>
> **Ứng dụng có ghi:**
> - Em mở **ứng dụng nào** và dùng **bao lâu**.
> - Em vào **trang web nào**. Chỉ ghi tên trang, ví dụ `example.com`, không ghi em xem gì trong đó.
> - Khi nào máy bị khóa hoặc một trang bị chặn, và **vì sao**.
> - Những lần em xin thêm giờ và câu trả lời của bố mẹ.
>
> **Ứng dụng KHÔNG bao giờ:**
> - đọc tin nhắn của em,
> - ghi lại những gì em gõ,
> - chụp màn hình của em.
>
> **Ai xem được?** Em và bố mẹ xem cùng một báo cáo. Em còn xem được bố mẹ đổi luật lúc nào.
>
> **Giữ bao lâu?** Tối đa 90 ngày, rồi tự xóa. Bố mẹ có thể xóa sớm hơn.
>
> **Em thấy chưa đúng?** Bấm **Em nghĩ bị chặn nhầm** hoặc **Xin thêm giờ**. Bố mẹ sẽ trả lời em.
>
> **Em cần giúp đỡ?** Em gọi **111**, Tổng đài quốc gia bảo vệ trẻ em. Ứng dụng không bao giờ chặn trang của tổng đài này.
