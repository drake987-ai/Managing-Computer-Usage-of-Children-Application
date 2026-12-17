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

Trên VM, `nslookup <tên> 127.0.0.1` dùng cổng 53. Trên máy phát triển, thêm `-port=15353`:

```powershell
nslookup -port=15353 www.tiktok.com 127.0.0.1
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

Phần này hoàn thiện ở P3-T5 (chặn danh sách điểm cuối DoH, NXDOMAIN cho `use-application-dns.net`,
chính sách trình duyệt).

## 5. Bảng ghi kết quả (điền khi chạy trên VM)

| Ngày | Lệnh | Kết quả mong đợi | Kết quả thực tế | Ảnh |
|---|---|---|---|---|
| | `nslookup www.tiktok.com 127.0.0.1` | `0.0.0.0` + thông báo tray | | |
| | `nslookup vi.wikipedia.org 127.0.0.1` | địa chỉ thật | | |
| | `nslookup tongdai111.vn 127.0.0.1` | địa chỉ thật | | |
| | `nslookup www.google.com 127.0.0.1` | CNAME `forcesafesearch.google.com` | | |
| | `nslookup www.youtube.com 127.0.0.1` | CNAME `restrict.youtube.com` | | |
