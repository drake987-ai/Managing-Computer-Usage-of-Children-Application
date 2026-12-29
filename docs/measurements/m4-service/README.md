# Kết quả đo hiệu năng (M4)

Đo lúc 2026-12-29 18:56. Service đã cài trên máy ảo, DNS gốc và mạng thật.

Máy đo: Windows 10.0.19045, 2 luồng CPU, RAM 2 GB, Python 3.13.14.

| Phép đo | Đơn vị | Số mẫu | Trung bình | p50 | p95 | Lớn nhất |
|---|---|---|---|---|---|---|
| CPU lúc rảnh | % toàn máy | 30 | 0,23 | 0,00 | 0,80 | 0,80 |
| CPU lúc cao điểm | % toàn máy | 30 | 3,21 | 3,08 | 6,66 | 8,60 |
| RAM lúc rảnh | MB | 30 | 35 | 35 | 35 | 35 |
| RAM lúc cao điểm | MB | 30 | 35 | 35 | 35 | 35 |
| DNS không qua agent | ms | 29 | 17,06 | 4,47 | 48,92 | 223,28 |
| DNS qua agent, hỏi lần đầu | ms | 30 | 138,65 | 5,76 | 838,27 | 2223,75 |
| DNS qua agent, hỏi lại | ms | 30 | 1,05 | 0,74 | 3,01 | 5,37 |
| DNS qua agent, miền bị chặn | ms | 50 | 0,51 | 0,51 | 0,67 | 0,83 |
| Đổi chính sách → máy trẻ áp dụng | ms | 30 | 562 | 579 | 995 | 2559 |

![CPU của agent](cpu.svg)

![Độ trễ DNS](dns.svg)

![Độ trễ từ dashboard đến máy trẻ](do_tre.svg)

Số liệu từng mẫu: `mau_do.csv`. Cách đo: `docs/BaoCaoKyThuatMang.pdf` mục M4.
