# M1: Sơ đồ luồng gói tin và bắt gói bằng Wireshark

Tài liệu này mô tả điều xảy ra trên mạng khi trẻ mở một trang bị chặn, và hướng dẫn chụp ảnh bằng chứng trên máy ảo của nhóm.

## 1. Sơ đồ khi trang bị chặn

```mermaid
sequenceDiagram
    participant B as Trình duyệt
    participant S as Stub resolver<br/>(DNS Client của Windows)
    participant P as DNS proxy của agent<br/>127.0.0.1:53
    participant R as Bảng luật<br/>(trong agent)
    participant T as Icon khay
    participant U as DNS gốc<br/>(router)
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

## 2. Sơ đồ quyết định của bộ lọc

```mermaid
flowchart TD
    A[Truy vấn DNS đến 127.0.0.1:53] --> C{Miền khẩn cấp?<br/>trường học, 111, cứu hộ}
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

Riêng `use-application-dns.net` (tên miền Firefox dùng để hỏi có nên bật DoH không) nhận trả lời NXDOMAIN khi bật chặn DoH.

## 3. Chuẩn bị bắt gói

1. Trên máy ảo, cài Wireshark kèm Npcap. Khi cài Npcap, chọn hỗ trợ bắt gói loopback.
2. Service đang chạy, chính sách chặn nhóm Mạng xã hội.
3. Đóng các ứng dụng khác để tệp bắt gói chỉ có truy vấn thử nghiệm.

Truy vấn từ trình duyệt đến agent đi trong nội bộ máy, còn truy vấn từ agent đến DNS gốc đi qua card mạng. Vì vậy cần bắt **cùng lúc hai giao diện**: *Adapter for loopback traffic capture* và *Ethernet* (giữ Ctrl để chọn cả hai).

## 4. Các bước

Bắt đầu bắt gói, đặt bộ lọc hiển thị `udp.port==53`, rồi chạy:

```powershell
ipconfig /flushdns
nslookup www.tiktok.com. 127.0.0.1
nslookup vi.wikipedia.org. 127.0.0.1
nslookup www.google.com. 127.0.0.1
```

Dấu chấm ở cuối tên miền ngăn `nslookup` thử thêm hậu tố mạng. Sau đó mở `www.tiktok.com` bằng trình duyệt để có truy vấn từ stub resolver. Dừng bắt gói và lưu lại.

`nslookup` tự gửi truy vấn, không qua stub resolver, và hỏi trước một câu về `1.0.0.127.in-addr.arpa`. Đó là hành vi bình thường.

## 5. Ảnh cần chụp

| Ảnh | Bộ lọc hiển thị | Cần thấy |
|---|---|---|
| 1. Truy vấn bị chặn | `udp.port==53 && dns.qry.name contains "tiktok"` | Truy vấn từ 127.0.0.1 đến 127.0.0.1 cổng 53; truy vấn của trình duyệt có thể đi từ ::1 đến ::1 |
| 2. Phản hồi bị chặn | Như trên, mở phần *Answers* | `www.tiktok.com: type A, addr 0.0.0.0`, TTL 30, mã trả lời *No error* |
| 3. Không lọt ra ngoài | Như trên, thêm `&& !(ip.addr==127.0.0.1) && !(ipv6.addr==::1)` | Danh sách trống |
| 4. Trang được phép | `udp.port==53 && dns.qry.name contains "wikipedia"` | Bốn gói: đến agent, agent đến DNS gốc, và hai phản hồi. Cặp ở card mạng nằm giữa cặp loopback |
| 5. SafeSearch | `udp.port==53 && dns.qry.name contains "google"` | Phản hồi cho `www.google.com` có CNAME `forcesafesearch.google.com` |

Bộ lọc nghe ở cả `127.0.0.1` và `::1`, nên ảnh 3 phải loại cả hai địa chỉ nội bộ.

Nếu ảnh 3 không trống, trước hết kiểm tra trình duyệt có đang dùng DNS khác không, rồi báo lại nhóm: đó là một phát hiện cho M3. Nếu ảnh 4 chỉ có hai gói loopback, agent đang trả lời từ bộ nhớ đệm; chờ hơn 60 giây rồi hỏi lại.

## 6. Bảng ghi kết quả

| Ảnh | Ngày | Tên tệp ảnh | Đúng như bảng trên? | Ghi chú |
|---|---|---|---|---|
| 1 | | | | |
| 2 | | | | |
| 3 | | | | |
| 4 | | | | |
| 5 | | | | |

Lưu ảnh vào `docs/measurements/m1/`. Khi cần nộp tệp bắt gói, chọn *File → Export Specified Packets → Displayed* để chỉ xuất các gói DNS thử nghiệm, vì tệp gốc có thể chứa lưu lượng khác của máy.
