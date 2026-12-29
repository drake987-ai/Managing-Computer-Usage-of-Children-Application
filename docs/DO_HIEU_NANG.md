# Đo hiệu năng (M4)

Tài liệu này mô tả cách nhóm đo tài nguyên agent dùng, độ trễ DNS và độ trễ từ dashboard đến máy trẻ. Mỗi phép đo có ít nhất 30 mẫu.

## 1. Đo trên máy phát triển

```powershell
C:\venvs\ogk-server\Scripts\python.exe -m tools.bench lab
```

Lệnh chạy khoảng 80 giây và ghi kết quả vào `docs/measurements/m4-lab/` (bảng, biểu đồ, số liệu từng mẫu). Nên đóng bớt chương trình khác trước khi đo.

Script dựng một server HTTPS thật và chạy agent thật trong tiến trình riêng, cả hai xóa sau khi đo. Bốn phần sau được thay bằng bản giả để không ảnh hưởng tới máy đang dùng: khóa màn hình, cài đặt DNS của Windows, tường lửa và việc đóng chương trình.

## 2. Đo trên máy ảo

Chạy khi service đã cài, đã ghép đôi và icon khay đang hiện. `--upstream` là địa chỉ DNS gốc của máy, xem bằng `python -m service dns status`.

```powershell
python -m tools.bench service --upstream <DNS gốc> --server https://<IP server>:8443 --ca-cert ca.pem --email <email phụ huynh> --child-id <số>
```

Script hỏi mật khẩu phụ huynh và không lưu lại. Nếu bỏ `--server`, phần đo từ dashboard được bỏ qua. Kết quả nằm ở `docs/measurements/m4-service/`.

Phần đo chính sách lưu 30 phiên bản mới, mỗi lần tăng hoặc trả lại quota 1 phút, và kết thúc bằng quota ban đầu. Nhật ký thay đổi sẽ có 30 dòng tương ứng, nên hãy dùng tài khoản demo.

## 3. Phương pháp

| Phép đo | Cách làm |
|---|---|
| CPU, RAM lúc rảnh | Mỗi giây lấy 1 mẫu trong 30 giây. Icon khay hoạt động bình thường, không có truy vấn DNS. CPU tính theo % toàn máy, như Task Manager |
| CPU, RAM lúc cao điểm | Như trên, kèm 50 truy vấn DNS mỗi giây, trộn miền bị chặn và miền được phép |
| DNS không qua agent | Hỏi thẳng DNS gốc. Trước đó hỏi nháp một lần, không tính, để DNS gốc tra xong tên miền; nhờ vậy so sánh với agent mới công bằng |
| DNS qua agent | Cùng tên miền, hỏi qua agent hai lần: lần đầu agent phải hỏi DNS gốc, lần sau agent đã nhớ. Trên máy ảo, script chờ 65 giây sau phần cao điểm để agent quên các tên miền đã hỏi |
| DNS miền bị chặn | Bộ 50 tên miền kiểm thử |
| Đổi chính sách | Từ lúc gửi yêu cầu lưu trên dashboard đến khi quyết định của agent dùng hạn mức mới |
| Lệnh khẩn | Từ lúc gửi lệnh cộng 15 phút đến khi quyết định của agent tính thêm số phút đó (chỉ đo trên máy phát triển) |

Với số liệu trễ, p50 là giá trị mà một nửa số lần đo không vượt quá, p95 là giá trị mà 95% số lần đo không vượt quá.

## 4. Giới hạn cần nêu trong báo cáo

- Windows ghi thời gian CPU theo bậc khoảng 15,6 mili giây, nên từng mẫu CPU một giây khá thô. Khi so sánh, dùng cột trung bình.
- Agent xét luật mỗi giây một lần. Vì vậy độ trễ áp dụng nằm rải trong khoảng 0 đến hơn 1 giây dù lệnh đến gần như ngay lập tức.
- Script hỏi agent mỗi 20 mili giây, nên độ trễ đo được có thể cao hơn thực tế cỡ đó.
- Ở mục 1, server, agent và DNS gốc nằm cùng một máy, nên kết quả chưa gồm mạng. Số "DNS không qua agent" vì thế rất nhỏ; con số đáng dùng là phần chênh lệch do agent thêm vào.
- Agent mặc định của mục 1 chứa một luật chặn theo SHA-256, để tính cả chi phí tính mã của mọi chương trình đang chạy. Lượt tính đầu tiên diễn ra trong 10 giây khởi động và không nằm trong số đo.
