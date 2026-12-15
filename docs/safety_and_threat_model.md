# Threat Model & Nguyên Tắc An Toàn Nghiên Cứu (Rubric NT522)

## 1. Phạm vi & Threat Model
- **Mục tiêu bảo vệ / đánh lừa:** Thu hút và phân loại sớm đối tượng tương tác với dịch vụ SSH/mạng giả lập để chọn phản hồi giữ chân (thu thập thêm IoC/TTP) hoặc cắt sớm phiên nhiễu.
- **Đối tượng tấn công trong mô hình:** Trình quét tự động, công cụ brute-force, bot phát tán mã độc, kẻ tấn công thao tác tay và tác nhân tự hành dựa trên LLM.
- **Giới hạn đã biết:** Chính sách mô phỏng ở giai đoạn đầu dùng tham số chuyển trạng thái do nhóm thiết lập (được ghi rõ tách biệt với số liệu chạy thực tế trên Cowrie sandbox).

## 2. Quy tắc An toàn Bắt buộc
1. **Cô lập mạng tuyệt đối (`host-only`):** Mọi thử nghiệm sinh lưu lượng và phản hồi thích ứng chỉ chạy giữa các máy ảo nội bộ trong lab `t15-lab`, không mở cổng ra Internet hay mạng trường.
2. **Không phát tán / thực thi mã độc thật:** Kịch bản thử tải file trong lab chỉ dùng tệp giả vô hại (benign dummy payload); không lưu hoặc đẩy mẫu nhị phân độc hại lên Git.
3. **Bảo vệ dữ liệu & quyền riêng tư:** Băm một chiều (`SHA-256` kèm salt cục bộ) toàn bộ địa chỉ IP trong bước tiền xử lý và loại bỏ hoàn toàn IP khỏi vector đặc trưng học máy.
4. **Khôi phục sạch:** Luôn chụp snapshot trạng thái sạch của VM `t15-lab` trước mỗi đợt chạy thực nghiệm.
