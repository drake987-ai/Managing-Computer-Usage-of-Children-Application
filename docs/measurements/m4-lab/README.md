# Kết quả đo hiệu năng (M4)

Đo lúc 2026-12-29 08:37. Server và agent chạy tạm trên cùng một máy, DNS gốc giả lập tại chỗ, nên chưa gồm thời gian truyền qua mạng.

Máy đo: Windows 10.0.26300, 12 luồng CPU, RAM 8 GB, Python 3.13.14.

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

![CPU của agent](cpu.svg)

![Độ trễ DNS](dns.svg)

![Độ trễ từ dashboard đến máy trẻ](do_tre.svg)

Số liệu từng mẫu: `mau_do.csv`. Cách đo: `docs/BaoCaoKyThuatMang.pdf` mục M4.
