# Kiểm chứng bộ lọc DNS (F2-3, F2-5, F2-6)

Hướng dẫn kiểm tra bộ lọc DNS của agent bằng `nslookup`. Kết quả dùng cho báo cáo và video demo.

**An toàn dữ liệu kiểm thử (F2-9):** chỉ thử các tên miền trong `tests/data/` (miền giáo dục,
mạng xã hội, trò chơi, điểm cuối DoH và miền mô phỏng `.test`/`.example`/`.invalid`).
Không gõ thử tên miền có nội dung người lớn thật.

## 1. Chuẩn bị

| Môi trường | Cổng | Ghi chú |
|---|---|---|
| Máy phát triển | `15353` | Không cần quyền admin, không đổi DNS của card mạng |
| VM của trẻ (bản cài thật) | `53` | Card mạng trỏ DNS về `127.0.0.1` (P3-T6, người chạy với quyền admin) |

Trên VM, `nslookup <tên> 127.0.0.1` dùng cổng 53. Trên máy phát triển, dùng công cụ của
thư viện `dnslib`, vì `nslookup` trên Windows bỏ qua tùy chọn `-port` và luôn hỏi cổng 53:

```powershell
C:\venvs\ogk-agent\Scripts\python.exe -m dnslib.client --server 127.0.0.1:15353 www.tiktok.com
```

Chính sách dùng để thử: mặc định cho trẻ 6–11 tuổi (`server/app/data/default_policy_6_11.json`):
chặn nhóm mạng xã hội và nhóm không hợp lứa tuổi, bật SafeSearch, bật chặn DoH.

## 2. Chặn theo tên miền và mọi tên miền con (F2-3)

```powershell
nslookup www.tiktok.com 127.0.0.1
nslookup m.facebook.com 127.0.0.1
nslookup khong-phu-hop-01.test 127.0.0.1
```

Kết quả mong đợi: `Address: 0.0.0.0` (với AAAA là `::`). Cùng lúc, tray hiện thông báo:
"Trang tiktok.com thuộc nhóm mạng xã hội, đang bị chặn theo luật của <người đặt luật>." (NT4, D-006).

Không chặn nhầm (miền giáo dục, phải ra địa chỉ thật):

```powershell
nslookup vi.wikipedia.org 127.0.0.1
nslookup olm.vn 127.0.0.1
```

Miền khẩn cấp luôn phân giải, kể cả khi phụ huynh thêm nó vào danh sách chặn (NT6):

```powershell
nslookup tongdai111.vn 127.0.0.1
```

Kiểm thử tự động tương ứng: `tests/integration/test_agent_dns_proxy.py::test_block_50_and_edu_20_over_real_udp`.

## 3. SafeSearch (F2-5)

| Dịch vụ | Tên được đổi | Trả về CNAME |
|---|---|---|
| Google | `google.com`, `www.google.com`, `www.google.com.vn`… | `forcesafesearch.google.com` |
| Bing | `bing.com`, `www.bing.com` | `strict.bing.com` |
| YouTube | `www.youtube.com`, `m.youtube.com`, `youtubei.googleapis.com`… | `restrict.youtube.com` |
| DuckDuckGo | `duckduckgo.com`, `www.duckduckgo.com` | `safe.duckduckgo.com` |

```powershell
nslookup www.google.com 127.0.0.1
```

Kết quả mong đợi:

```
Name:    forcesafesearch.google.com
Address: <địa chỉ của forcesafesearch.google.com>
Aliases: www.google.com
```

So sánh: `nslookup forcesafesearch.google.com 8.8.8.8` phải ra **cùng địa chỉ**.
Các dịch vụ khác của Google không bị đổi: `nslookup mail.google.com 127.0.0.1` trả địa chỉ bình thường.

Kiểm chứng trên trình duyệt:
- Google: tìm một từ bất kỳ; trang kết quả ghi "SafeSearch đang bật" và không tắt được.
- YouTube: mở `www.youtube.com` → ảnh đại diện → "Chế độ hạn chế: Đang bật (do quản trị viên mạng)".
- Bing: phần cài đặt tìm kiếm an toàn bị khóa ở "Nghiêm ngặt".

Trình duyệt có thể dùng bộ nhớ đệm DNS cũ: chạy `ipconfig /flushdns` rồi đóng và mở lại trình duyệt.
Nếu trình duyệt bật DNS-over-HTTPS thì nó bỏ qua bộ lọc này. Cách xử lý ở mục 4.

Kiểm thử tự động: `tests/integration/test_agent_dns_proxy.py::test_safesearch_answers_cname_then_strict_address`.

## 4. DNS-over-HTTPS (F2-6)

Trình duyệt bật DNS-over-HTTPS (DoH) sẽ gửi truy vấn thẳng tới máy chủ DoH qua HTTPS và bỏ qua
bộ lọc cục bộ. Khi chính sách bật `doh_block` (mặc định bật), agent xử lý ba lớp:

1. **Canary của Firefox**: `use-application-dns.net` trả **NXDOMAIN**, Firefox tự tắt DoH mặc định.
   ```powershell
   nslookup use-application-dns.net 127.0.0.1
   ```
   Mong đợi: `*** ... can't find use-application-dns.net: Non-existent domain`.
2. **Chặn điểm cuối DoH phổ biến** (`agent/src/dns_proxy/data/doh_endpoints.txt`: `dns.google`,
   `cloudflare-dns.com`, `dns.quad9.net`, `doh.opendns.com`, `dns.nextdns.io`…): trả `0.0.0.0`, trình duyệt
   không kết nối được máy chủ DoH nên quay về DNS hệ thống (Chrome/Edge chế độ "tự động" làm vậy).
   Trang chủ của các dịch vụ này (`www.google.com`, `www.quad9.net`) vẫn vào bình thường.
   ```powershell
   nslookup dns.google 127.0.0.1
   nslookup mozilla.cloudflare-dns.com 127.0.0.1
   ```
3. **Chính sách trình duyệt** [ADMIN]: `reg import agent\scripts\browser_policies.reg` tắt DoH cho
   Chrome, Edge, Brave (`DnsOverHttpsMode = off`) và Firefox (`DNSOverHTTPS Enabled = 0, Locked = 1`).
   Kiểm tra ở `chrome://policy`, `edge://policy`, `about:policies`. Trình duyệt hiện dòng
   "Do tổ chức của bạn quản lý", tức là công khai, không ẩn. Gỡ: `browser_policies_remove.reg`.

**Thử nghiệm bắt buộc "Bật DoH trong Chrome" (F2-6):**

| Bước | Thao tác | Kết quả mong đợi |
|---|---|---|
| 1 | Chưa nhập `.reg`. Chrome → Cài đặt → Bảo mật → "Dùng DNS bảo mật" → chọn **Google (Public DNS)** | Chrome cố dùng `dns.google` → agent trả `0.0.0.0`; Chrome báo lỗi phân giải hoặc quay về DNS hệ thống (tùy phiên bản). Ghi lại kết quả thực tế |
| 2 | Mở `www.tiktok.com` | Nếu Chrome quay về DNS hệ thống: bị chặn + thông báo tray. Nếu báo lỗi: không vào được trang nào → giải thích trong báo cáo |
| 3 | Nhập `browser_policies.reg`, khởi động lại Chrome | Mục "Dùng DNS bảo mật" bị khóa ở trạng thái tắt; `www.tiktok.com` bị chặn, `vi.wikipedia.org` vào được |

Giới hạn còn lại (nêu trong báo cáo): điểm cuối DoH không có trong danh sách, hoặc DoH chạy trên địa chỉ IP
trực tiếp, vẫn có thể vượt bộ lọc. Lớp chặn bằng tường lửa cổng 53/853 (P3-T6) và chính sách trình duyệt
giảm rủi ro này.

Kiểm thử tự động: `tests/unit/test_agent_dns_rules.py::test_full_block_50_with_doh_is_at_least_95_percent`,
`tests/integration/test_agent_dns_proxy.py::test_doh_canary_nxdomain_over_udp`.

## 4b. Đổi DNS thủ công (F2-7) [ADMIN]

Agent trỏ DNS mọi card mạng đang bật về `127.0.0.1` / `::1`, nhớ cấu hình cũ và kiểm tra định kỳ.
Trên VM (PowerShell **Run as Administrator**, thư mục `agent\src`):

```powershell
python -m service dns apply      # trỏ DNS về bộ lọc + luật tường lửa "OpenGuard Kids - block outside DNS"
python -m service dns status     # xem từng card: "bộ lọc" hay "KHÔNG qua bộ lọc"
python -m service dns check      # đặt lại card nào bị đổi (service gọi định kỳ)
python -m service dns restore    # gỡ: trả DNS cũ (tĩnh hoặc DHCP), xóa luật tường lửa
```

**Thử nghiệm "đổi DNS sang 8.8.8.8":**

| Bước | Thao tác | Kết quả mong đợi |
|---|---|---|
| 1 | Đăng nhập **tài khoản trẻ** (Standard user), mở cài đặt card mạng, đổi DNS sang `8.8.8.8` | Windows đòi mật khẩu quản trị → trẻ không đổi được (lớp bảo vệ của hệ điều hành) |
| 2 | Dùng tài khoản quản trị đổi DNS sang `8.8.8.8` | Trong ≤ 1 chu kỳ kiểm tra, `dns status` lại báo "bộ lọc" (guard đặt lại) |
| 3 | Ngay sau khi đổi (trước khi guard đặt lại): `nslookup www.tiktok.com 8.8.8.8` | Hết thời gian chờ: luật tường lửa chặn cổng 53/853 tới mọi địa chỉ trừ DNS gốc của bộ lọc |
| 4 | `nslookup www.tiktok.com` (DNS mặc định) | `0.0.0.0` — vẫn bị chặn |

Giới hạn (ghi vào báo cáo M3): tài khoản quản trị có thể tắt service, xóa luật tường lửa hay gỡ chính sách.
Vì vậy trẻ **phải** dùng tài khoản Standard. Luật tường lửa cho phép DNS gốc của bộ lọc (vd router), nên nếu
ai đó đặt DNS thủ công đúng bằng địa chỉ đó thì vẫn đi vòng được cho tới khi guard đặt lại.

## 5. Kết quả ngày 29/12/2026

Máy B là Windows 10, máy A là Windows 11. Ảnh nằm trong `docs/measurements/m1/`.

| Tên miền hoặc phép thử | Kết quả mong đợi | Kết quả thực tế | Nguồn |
|---|---|---|---|
| `www.tiktok.com` | `0.0.0.0` | `0.0.0.0`, TTL 30 | Máy B, ảnh `2.png` |
| `vi.wikipedia.org` | Địa chỉ thật | Địa chỉ thật | Máy B, ảnh `4.png` |
| `tongdai111.vn` | Địa chỉ thật | `103.194.188.32` | Máy B, `nghiem_thu.csv` |
| `www.google.com` | CNAME `forcesafesearch.google.com` | Đúng | Máy B, ảnh `5.png` |
| SafeSearch, 4 dịch vụ | Đổi sang máy chủ nghiêm ngặt | 4/4 | Máy B, `nghiem_thu.csv` |
| `use-application-dns.net` | NXDOMAIN | NXDOMAIN | Máy B, `nghiem_thu.csv` |
| DoH qua `dns.google` | Không kết nối được | Không kết nối được | Máy B, `m3/thu_nghiem.csv` |
| Đổi DNS sang `8.8.8.8` | Vẫn bị chặn | Trẻ bị từ chối; admin đổi thì agent đặt lại sau 16 giây | Máy A, báo cáo kỹ thuật |
| Edge bật DoH | Mục Secure DNS bị khóa | Bị khóa | Máy A, báo cáo kỹ thuật |
| Chrome bật DoH | Ghi theo từng bước ở mục 4 | Chưa thử | |
| SafeSearch trên trình duyệt | Không tắt được | Chưa thử | |
