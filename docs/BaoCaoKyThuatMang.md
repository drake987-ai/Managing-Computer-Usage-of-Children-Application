# Báo cáo kỹ thuật: Hệ thống và mạng (M1–M6)

Phụ lục của báo cáo chính, đồ án OpenGuard Kids. Số liệu tính đến ngày 29/12/2026.

**Môi trường thử.** Nhóm dùng hai máy ảo VirtualBox, trẻ dùng tài khoản Windows Standard, server nằm ngoài máy ảo.

| Máy | Hệ điều hành | Cấu hình | Dùng cho |
|---|---|---|---|
| A | Windows 11 Enterprise LTSC (bản dựng 26100) | 1 CPU, RAM 4 GB | M3, M5, M6 |
| B | Windows 10 (bản dựng 19045) | 2 CPU, RAM 2 GB | M1, M3, M4, M5 (một lần kill) |

Số liệu của máy A lấy từ `docs/BaoCaoKyThuatMang.pdf`; tệp đo gốc chưa có trong repo. Số liệu của máy B nằm trong `docs/measurements/`.

| Mục | Nội dung | Tình trạng |
|---|---|---|
| M1 | Luồng gói tin và ảnh Wireshark | Đủ |
| M2 | So sánh phương án chặn | Đủ |
| M3 | Đường vòng | Đã thử 8 trong 11 kỹ thuật, vượt mức 7 của đề |
| M4 | Hiệu năng | Có số liệu trên máy ảo; cần đo lại phần DNS |
| M5 | Chịu lỗi | Đã thử đủ ba kịch bản |
| M6 | Đồng bộ thời gian | Đủ, đã lùi đồng hồ thật |

Cách làm từng thử nghiệm: `docs/phu-luc/THU_NGHIEM_MANG.md`.

---

## M1. Sơ đồ luồng gói tin

### Khi trẻ mở một trang bị chặn

```mermaid
sequenceDiagram
    participant B as Trình duyệt
    participant S as Stub resolver<br/>(DNS Client của Windows)
    participant P as DNS proxy của agent<br/>127.0.0.1:53 và ::1
    participant R as Bảng luật<br/>(trong agent)
    participant T as Icon khay
    participant U as DNS gốc
    B->>S: Địa chỉ của www.tiktok.com?
    S->>P: Truy vấn DNS loại A, UDP cổng 53
    P->>R: Tra tên miền và các tên miền cha
    R-->>P: Chặn: nhóm mạng xã hội, luật của phụ huynh
    P-->>S: A 0.0.0.0, TTL 30 giây
    P->>T: Lý do chặn và người đặt luật
    S-->>B: 0.0.0.0
    Note over B: Không có máy chủ để kết nối,<br/>trang không mở được
    Note over P,U: Không gói tin nào về tên miền này<br/>được gửi tới DNS gốc
```

### Thứ tự xét luật

```mermaid
flowchart TD
    A[Truy vấn DNS đến] --> C{Miền khẩn cấp?<br/>trường học, 111, cứu hộ}
    C -- Có --> F[Hỏi DNS gốc]
    C -- Không --> D{Luật riêng<br/>của phụ huynh?}
    D -- Cho phép --> G
    D -- Chặn --> X[Trả 0.0.0.0 và báo cho trẻ]
    D -- Không có luật --> E{Máy chủ DoH, nhóm bị chặn<br/>hoặc chứa từ khóa bị chặn?}
    E -- Có --> X
    E -- Không --> G{Dịch vụ tìm kiếm<br/>có SafeSearch?}
    G -- Có --> H[Trả CNAME sang<br/>địa chỉ nghiêm ngặt]
    H --> F
    G -- Không --> F
    F --> K[Trả địa chỉ thật]
```

Riêng `use-application-dns.net`, tên miền Firefox dùng để hỏi có nên bật DoH không, nhận trả lời NXDOMAIN khi bật chặn DoH.

### Ảnh bắt gói

Nhóm bắt gói ngày 29/12/2026 trên máy ảo, cùng lúc ở giao diện loopback và card mạng.

**Ảnh 1. Truy vấn bị chặn.** `nslookup` hỏi agent ở `127.0.0.1`. Trình duyệt hỏi qua `::1`, nên agent phải nghe cả hai địa chỉ.

![Truy vấn tới www.tiktok.com](measurements/m1/1.png)

**Ảnh 2. Phản hồi.** Agent trả `A 0.0.0.0`, TTL 30 giây, mã *No error*, sau 0,81 mili giây.

![Phản hồi 0.0.0.0](measurements/m1/2.png)

**Ảnh 3. Không lọt ra ngoài.** Khi loại hai địa chỉ nội bộ khỏi bộ lọc hiển thị, danh sách trống: truy vấn về trang bị chặn không rời khỏi máy.

![Không có gói tin ra ngoài](measurements/m1/3.png)

**Ảnh 4. Trang được phép.** Với `vi.wikipedia.org`, agent hỏi DNS gốc `116.97.90.124`. Trẻ nhận trả lời sau 5,9 mili giây, trong đó 4,2 mili giây là chờ DNS gốc.

![Trang được phép](measurements/m1/4.png)

**Ảnh 5. SafeSearch.** `www.google.com` được trả CNAME sang `forcesafesearch.google.com`.

![SafeSearch](measurements/m1/5.png)

---

## M2. So sánh phương án chặn

| Tiêu chí | Tệp hosts | **DNS proxy cục bộ** (đã chọn) | Proxy HTTP(S) | Bộ lọc WFP |
|---|---|---|---|---|
| Độ chính xác | Thấp: chỉ khớp đúng từng tên, không có miền con | Khá: theo tên miền và mọi miền con, không phân biệt được từng trang | Cao: tới từng đường dẫn nếu giải mã HTTPS | Theo IP và cổng; muốn theo tên miền phải tự phân tích gói tin |
| Khả năng chặn HTTPS | Có, theo tên | Có, theo tên; không cần giải mã | Theo tên máy chủ thì không cần giải mã; theo đường dẫn thì phải cài chứng chỉ gốc và giải mã | Có, chặn kết nối; không thấy nội dung |
| Chi phí hiện thực | Rất thấp | Trung bình: một chương trình Python chạy ở quyền người dùng | Cao: quản lý chứng chỉ, tương thích từng ứng dụng | Rất cao: lọc sâu cần driver ở nhân Windows, viết bằng C và phải ký số |
| Khả năng bị vượt | Dễ: DoH, DNS trong ứng dụng, truy cập bằng IP | Trung bình: DoH theo IP, proxy, truy cập bằng IP | Trung bình: ứng dụng không theo cấu hình proxy | Khó nhất; tắt được khi có quyền quản trị hoặc khởi động hệ điều hành khác |
| Ảnh hưởng hiệu năng | Gần như không, trừ khi tệp rất lớn | Nhỏ: chỉ tác động lúc phân giải tên, xem M4 | Lớn: mọi dữ liệu web đi qua proxy | Nhỏ, nhưng lỗi trong driver có thể làm treo máy |

Bảng này là đánh giá theo cơ chế của từng phương án. Nhóm chỉ hiện thực và đo DNS proxy.

**Vì sao chọn DNS proxy cục bộ**

1. **Phù hợp nguyên tắc tối thiểu dữ liệu.** Bộ lọc chỉ thấy tên miền. Proxy HTTPS thì phải giải mã, tức là thấy cả nội dung trang và mật khẩu của trẻ.
2. **Chặn được miền con và đổi luật ngay**, điều tệp hosts không làm được.
3. **Làm được SafeSearch** bằng bản ghi CNAME.
4. **Vừa sức 6 tuần và an toàn cho máy.** Lỗi của một chương trình thường không làm hỏng Windows như lỗi của driver.

Điểm yếu là dễ bị vượt hơn WFP. Nhóm bù bằng luật tường lửa cho cổng 53 và 853, danh sách máy chủ DoH, và chính sách trình duyệt.

---

## M3. Phân tích đường vòng

### Cách thử

Cùng một lệnh được chạy bằng tài khoản trẻ trước và sau khi cài agent, với tên miền trung tính `example.org` bị phụ huynh chặn. Trước khi cài, mọi cách trong script đều vào được. Vì vậy cách nào không vào được sau khi cài là do agent chặn. Proxy do nhóm tự dựng. Số liệu của máy B: `measurements/m3/thu_nghiem.csv`. Hai máy cho cùng kết luận ở các kỹ thuật thử bằng script (2 đến 6).

### Kết quả

| # | Kỹ thuật | Mô tả | Kết quả thực tế | Biện pháp, hoặc lý do chấp nhận |
|---|---|---|---|---|
| 1 | Đổi DNS thủ công | Đổi DNS của card mạng sang `8.8.8.8` | ✅ **Chặn được.** Trẻ bị từ chối. Quản trị viên đổi được, nhưng agent đặt lại sau 16 giây; trong lúc đó hỏi `8.8.8.8` không có trả lời | Agent kiểm tra DNS mỗi 30 giây; tường lửa chặn cổng 53 |
| 2 | DNS-over-HTTPS theo tên | Dùng `dns.google` | ✅ **Chặn được:** không kết nối được. Trong Edge, mục Secure DNS bị khóa. *Chưa thử* Chrome, Firefox | Danh sách máy chủ DoH, canary của Firefox, chính sách trình duyệt |
| 3 | DNS-over-HTTPS theo IP | Gửi thẳng tới `8.8.8.8` cổng 443 | ❌ **Vượt được** | Chấp nhận: truy vấn trông như web thường, chặn cổng 443 sẽ hỏng web. Chính sách trình duyệt tắt DoH làm giảm rủi ro |
| 4 | DNS-over-TLS | Tới `1.1.1.1` cổng 853 | ✅ **Chặn được:** Windows từ chối kết nối | Tường lửa chặn cổng 853 |
| 5 | VPN hoặc proxy | Đi qua proxy ngoài máy | ❌ **Vượt được** qua proxy (HTTP 200). *Chưa thử* VPN | Phụ huynh chặn ứng dụng VPN theo SHA-256. Proxy đặt trong trình duyệt vẫn lọt |
| 6 | Vào thẳng bằng IP | Mở trang bằng địa chỉ IP | ❌ **Vượt được** (HTTP 200) | Chấp nhận: bộ lọc chỉ xét tên miền. Muốn chặn cần WFP |
| 7 | Kết thúc tiến trình | `taskkill` service của agent | ✅ **Trẻ bị từ chối** (*Access is denied*). Quản trị viên tắt được, service tự chạy lại (xem M5) | Service chạy bằng LocalSystem, Windows tự khởi động lại |
| 8 | Tắt icon khay | Kết thúc tiến trình của khay | ❌ **Vượt được:** bộ lọc thôi chặn sau 30,2 giây; mở lại khay thì chặn trở lại sau 3,5 giây | Chủ ý thiết kế: đề yêu cầu agent tự dừng khi không hiện được icon. Phụ huynh thấy trong nhật ký |
| 9 | Safe Mode | Khởi động chế độ an toàn | **Chưa thử.** Dự đoán: service có thể không chạy | Agent không can thiệp vào quá trình khởi động |
| 10 | Khởi động từ USB | Chạy hệ điều hành khác | **Chưa thử.** Dự đoán: vượt được | Khuyến nghị đặt mật khẩu BIOS, tắt khởi động USB, bật BitLocker |
| 11 | Tài khoản Windows khác | Đăng nhập tài khoản khác | **Chưa thử.** Dự đoán: không vượt được, vì service áp dụng cho cả máy | Trẻ dùng tài khoản Standard nên không tạo được tài khoản mới |

Ảnh kỹ thuật 7, trẻ bị từ chối:

![Trẻ không tắt được service](measurements/m5/kill-tre-bi-tu-choi.png)

### Nhận xét

Bộ lọc DNS phù hợp với trẻ 6–11 tuổi dùng tài khoản Standard. Nó không ngăn được người có quyền quản trị hoặc hiểu biết kỹ thuật. Bốn đường vượt đã được xác nhận. Ba đường (3, 5, 6) có chung nguyên nhân: kết nối không cần hỏi DNS của máy. Đường thứ tư, tắt icon khay, là lựa chọn có chủ ý để sản phẩm không thành phần mềm theo dõi lén. Trao đổi trong gia đình vẫn là lớp bảo vệ chính.

---

## M4. Đo hiệu năng

### Phương pháp

| Phép đo | Cách làm |
|---|---|
| CPU, RAM lúc rảnh | Lấy 1 mẫu mỗi giây trong 30 giây, không có truy vấn DNS. CPU tính theo % toàn máy |
| CPU, RAM lúc cao điểm | Như trên, kèm 50 truy vấn DNS mỗi giây |
| DNS không qua agent | Hỏi thẳng DNS gốc, sau một lần hỏi nháp để DNS gốc có sẵn câu trả lời |
| DNS qua agent | Cùng tên miền, hỏi hai lần: lần đầu agent phải hỏi DNS gốc, lần sau agent đã nhớ |
| Đổi chính sách | Từ lúc gửi yêu cầu lưu trên dashboard đến khi agent quyết định theo hạn mức mới |
| Lệnh khẩn | Từ lúc gửi lệnh cộng 15 phút đến khi agent tính thêm số phút đó |

p50 là giá trị mà một nửa số lần đo không vượt quá. p95 là giá trị mà 95% số lần đo không vượt quá.

### Kết quả trên máy ảo B

Service đã cài, dùng DNS gốc và mạng thật, đo ngày 29/12/2026 lúc 18:56.

| Phép đo | Đơn vị | Số mẫu | Trung bình | p50 | p95 | Lớn nhất |
|---|---|---|---|---|---|---|
| CPU lúc rảnh | % toàn máy | 30 | 0,23 | 0,00 | 0,80 | 0,80 |
| CPU lúc cao điểm | % toàn máy | 30 | 3,21 | 3,08 | 6,66 | 8,60 |
| RAM lúc rảnh | MB | 30 | 35 | 35 | 35 | 35 |
| RAM lúc cao điểm | MB | 30 | 35 | 35 | 35 | 35 |
| DNS không qua agent | ms | **29** | 17,06 | 4,47 | 48,92 | 223,28 |
| DNS qua agent, hỏi lần đầu | ms | 30 | 138,65 | 5,76 | 838,27 | 2223,75 |
| DNS qua agent, hỏi lại | ms | 30 | 1,05 | 0,74 | 3,01 | 5,37 |
| DNS qua agent, miền bị chặn | ms | 50 | 0,51 | 0,51 | 0,67 | 0,83 |
| Đổi chính sách → máy trẻ áp dụng | ms | 30 | 562 | 579 | 995 | 2559 |

![CPU của agent](measurements/m4-service/cpu.svg)

![Độ trễ DNS](measurements/m4-service/dns.svg)

![Độ trễ từ dashboard đến máy trẻ](measurements/m4-service/do_tre.svg)

### Kết quả đối chiếu trên máy phát triển

Server, agent và DNS gốc giả lập cùng một máy (Windows 11, 12 luồng CPU, RAM 8 GB), nên không có nhiễu của mạng.

| Phép đo | Đơn vị | Số mẫu | Trung bình | p50 | p95 | Lớn nhất |
|---|---|---|---|---|---|---|
| CPU lúc rảnh | % toàn máy | 30 | 0,05 | 0,00 | 0,20 | 0,26 |
| CPU lúc cao điểm | % toàn máy | 30 | 0,54 | 0,52 | 1,24 | 2,21 |
| RAM lúc rảnh | MB | 30 | 53 | 53 | 53 | 53 |
| RAM lúc cao điểm | MB | 30 | 54 | 54 | 54 | 54 |
| DNS không qua agent | ms | 200 | 0,45 | 0,39 | 0,85 | 2,03 |
| DNS qua agent, hỏi lần đầu | ms | 200 | 1,10 | 0,93 | 2,15 | 6,12 |
| DNS qua agent, hỏi lại | ms | 200 | 0,47 | 0,40 | 0,77 | 3,65 |
| DNS qua agent, miền bị chặn | ms | 50 | 0,40 | 0,39 | 0,46 | 0,47 |
| Đổi chính sách → máy trẻ áp dụng | ms | 30 | 500 | 439 | 968 | 999 |
| Lệnh khẩn → máy trẻ áp dụng | ms | 30 | 605 | 628 | 914 | 975 |

### Nhận xét

- **Tài nguyên thấp:** khoảng 35 MB RAM trên máy ảo; CPU trung bình 3,2% khi có 50 truy vấn mỗi giây.
- **DNS thường nhanh:** agent thêm khoảng 1,3 mili giây ở p50 trên máy ảo. Khi hỏi lại, agent trả lời nhanh hơn DNS gốc vì đã nhớ.
- **Vài lần hỏi đầu rất chậm** trên máy ảo, làm p95 lên 838 mili giây. Trên máy phát triển không có hiện tượng này. Nhóm nghi do DNS gốc, nhưng chưa chứng minh được.
- **Đổi chính sách** chậm nhất 2,6 giây, thấp hơn nhiều so với giới hạn 60 giây của đề. Lệnh khẩn dưới 1 giây, so với giới hạn 5 giây, nhưng mới đo trên một máy.

### Giới hạn và việc cần đo lại

- Dòng "DNS không qua agent" trên máy ảo có 29 mẫu hợp lệ, **thiếu 1 mẫu so với mức 30 của đề**. Cần đo lại, nên dùng nhiều mẫu hơn để p95 đáng tin.
- Windows ghi thời gian CPU theo bậc khoảng 15,6 mili giây, nên từng mẫu CPU khá thô. Khi so sánh, dùng cột trung bình.
- Agent xét luật mỗi giây một lần, nên độ trễ áp dụng nằm rải trong khoảng 0 đến hơn 1 giây.

---

## M5. Khả năng chịu lỗi

### Hành vi mong đợi

| Kịch bản | Trong lúc có sự cố | Khi hết sự cố |
|---|---|---|
| Mất mạng | Luật gần nhất vẫn áp dụng, vẫn đếm giờ, sự kiện được giữ lại. Không vào được web vì không còn mạng | Agent tự kết nối lại, gửi bù sự kiện, không trùng |
| Máy chủ dừng | Như trên, nhưng web vẫn vào được và bộ lọc vẫn chặn | Như trên |
| Agent bị kết thúc | Không đếm giờ, không khóa, tên miền không phân giải được | Windows chạy lại service; giờ đã dùng và luật được đọc lại từ đĩa |

### Hành vi thực tế

| Kịch bản | Máy | Lần | Gián đoạn | Hành vi quan sát được | Thời gian phục hồi | Đúng mong đợi? |
|---|---|---|---|---|---|---|
| Mất mạng | A | 1 | 122 giây | Bộ lọc vẫn chặn, vẫn đếm giờ | Đồng bộ xong sau 53,3 giây | Đúng |
| Máy chủ dừng | A | 1 | 122 giây | Bộ lọc vẫn chặn, vẫn đếm giờ | Đồng bộ xong sau 26,9 giây | Đúng |
| Agent bị kết thúc | A | 1 | Bộ lọc 6,0 giây | Giờ đã dùng và luật không mất. Sau đó mất phân giải thêm 3,5 giây, chưa rõ nguyên nhân | 12,7 giây | Đúng, trừ 3,5 giây này |
| Agent bị kết thúc | A | 2 | Bộ lọc 6,1 giây | Giờ đã dùng và luật không mất | 12,6 giây | Đúng |
| Agent bị kết thúc | A | 3 | Bộ lọc 30,9 giây | Giờ đã dùng và luật không mất | 37,1 giây | Đúng |
| Agent bị kết thúc | B | 1 | Bộ lọc 8,7 giây | Giờ đã dùng giữ nguyên 3423 giây, luật vẫn là bản 67 | 10,0 giây | Đúng |

Sau khi có mạng lại, máy chủ nhận đủ 4 sự kiện ở mỗi kịch bản mất mạng và máy chủ dừng, **không có sự kiện nào bị trùng**. Kịch bản agent bị kết thúc chưa kiểm riêng điểm này.

Ở máy B, quản trị viên chạy `taskkill /F /IM pythonservice.exe` và script ghi lại từng thay đổi. Số liệu: `measurements/m5/kill-20261229-191938.csv`.

![Kết quả khi agent bị kết thúc, máy B](measurements/m5/kill-lan1-tom-tat.png)

### Giải thích

**Khi agent dừng, tên miền không phân giải được** vì DNS của Windows vẫn trỏ về bộ lọc. Trẻ mất web trong vài giây, nhưng tắt agent không phải là cách mở được trang bị chặn.

**Thời gian đồng bộ lại theo thiết kế.** Agent gọi server mỗi 60 giây. Khi lỗi, nó thử lại sau khoảng 5, 10, 20, 40, 80, 160 rồi 300 giây, mỗi lần xê dịch tối đa 20%. Vì vậy sau một sự cố dài, đồng bộ có thể mất tới khoảng 6 phút. Service chạy lại sau 5 giây ở hai lần tắt đầu trong ngày, và 30 giây từ lần thứ ba.

**Kiểm chứng tự động** bằng mạng giả lập: `test_outage_then_resync_without_duplicates` và `test_run_uses_backoff_when_offline_then_interval`.

---

## M6. Đồng bộ thời gian và chống chỉnh đồng hồ

### Vấn đề

Nếu tính giờ theo đồng hồ Windows, trẻ chỉ cần lùi đồng hồ là có thêm giờ chơi. Đồng hồ sai còn làm lịch khóa và thời điểm của sự kiện sai theo.

### Cơ chế

Agent dùng **đồng hồ đơn điệu** (monotonic clock): bộ đếm của hệ điều hành chỉ tăng và không đổi khi người dùng chỉnh giờ. Mỗi phản hồi heartbeat có giờ của server, agent lấy đó làm mốc:

```text
giờ tin cậy = giờ server ở mốc gần nhất + (đồng hồ đơn điệu bây giờ − đồng hồ đơn điệu lúc đặt mốc)
```

Mốc được đặt ở giữa lúc gửi và lúc nhận heartbeat để bù thời gian truyền. Hạn mức, lịch và thời điểm sự kiện đều dùng giờ tin cậy.

```mermaid
sequenceDiagram
    participant W as Đồng hồ Windows
    participant A as Agent
    participant S as Server
    loop Mỗi 60 giây
        A->>S: Heartbeat, kèm giờ của máy
        S-->>A: Giờ server
        A->>A: Đặt lại mốc
    end
    W->>W: Trẻ lùi 3 giờ
    A->>A: Mỗi giây: đồng hồ Windows và<br/>đồng hồ đơn điệu lệch quá 120 giây?
    Note over A: Hạn mức không đổi
    A->>S: Báo "đồng hồ bị chỉnh" ở heartbeat kế tiếp
    S->>S: Ghi nhật ký, phụ huynh và trẻ cùng xem được
```

### Ngưỡng và xử lý

| Tình huống | Ngưỡng | Xử lý |
|---|---|---|
| Đồng hồ nhảy khi agent đang chạy | Lệch hơn 120 giây giữa hai lần kiểm tra | Báo lên server, giờ tin cậy không đổi |
| Đồng hồ máy khác giờ server | Hơn 300 giây | Server ghi nhật ký, không lặp lại mỗi phút |
| Lùi đồng hồ khi agent đang tắt | Giờ tính ra nhỏ hơn mốc đã lưu | Dùng mốc đã lưu làm giờ thấp nhất, nên không quay lại được ngày cũ |
| Mất mạng lâu | – | Lưu mốc xuống đĩa mỗi 60 giây |

### Kết quả kiểm chứng

- **Trong mô phỏng,** lùi đồng hồ 3 giờ: thời gian còn lại giảm từ 5341 xuống 5281 giây sau 60 giây dùng tiếp, tức là không được cộng thêm. Độ lệch −10800 giây được ghi nhận.
- Các test trong `test_agent_timekeeper.py` kiểm cả trường hợp đổi ngày, khởi động lại và lùi giờ khi agent tắt.
- **Trên máy ảo A,** nhóm lùi đồng hồ Windows 3 giờ trong 90 giây. Thời gian còn lại là 567,5 phút cả trước và ngay sau khi lùi, rồi giảm bình thường còn 566,1 phút. Server ghi độ lệch −10.801 giây.
- Dòng nhật ký đó chỉ xuất hiện sau khi trả lại giờ. Nguyên nhân có thể là chứng chỉ TLS cấp trong ngày bị coi là chưa có hiệu lực khi đồng hồ lùi, nên agent tạm thời không kết nối được. Nhóm chưa xác nhận được điều này.

### Giới hạn

Nếu agent đang tắt, máy mất mạng và đồng hồ bị **tăng** lên, agent không phân biệt được với việc tắt máy lâu. Lần kết nối server kế tiếp sẽ sửa lại.
